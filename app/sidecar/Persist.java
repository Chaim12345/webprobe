// Persist.java: MontoyaApi.persistence(). extensionData() is a
// PersistedObject kept in WebProbe's project file (every change is sent to
// WebProbe, which saves it with the project and hands it back on load);
// preferences() is a per-extension JSON file in WebProbe's user config
// directory (~/.config/webprobe/extension-preferences/<name>.json).

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.persistence.PersistedList;
import burp.api.montoya.persistence.PersistedObject;
import burp.api.montoya.persistence.Persistence;
import burp.api.montoya.persistence.Preferences;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.ListIterator;
import java.util.Objects;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

final class Persist {
    private Persist() {}

    /** Proxy -> its store (proxies compare by identity). */
    private static final Map<Object, Store> STORES = java.util.Collections.synchronizedMap(new java.util.WeakHashMap<>());

    /** Guards every store and persisted list: the bridge's lanes (and the
     *  main loop restoring a project) may use them at the same time. */
    static final Object LOCK = new Object();

    /** Directory for preferences files (from WebProbe), or null. */
    static Path prefsDir;

    /** One store: kind ("String", "HttpRequestList", "ChildObject" ...) ->
     *  key -> value. Values: String, Boolean, Byte, Short, Integer, Long,
     *  byte[] (ByteArray), HttpRequest, HttpResponse, HttpRequestResponse,
     *  List of those, Store (child object). */
    static final class Store {
        final Map<String, Map<String, Object>> kinds = new TreeMap<>();
        /** Where this store is stored as a child object. */
        final List<Owner> owners = new ArrayList<>();
        /** Set on a root only (M5, #635, ADR 0004): each change anywhere under
         *  it goes to WebProbe as one delta frame, fire-and-forget. */
        java.util.function.Consumer<String> deltaSink;
        /** The frame family a root's deltas use ("persist" for extension data,
         *  "prefs" for preferences) and, for preferences, the file they go to. */
        String frame = "persist";
        String fileKey;

        /** One change, as a delta frame at every place this store sits under a
         *  root: toJson writes a child held under two keys twice, so both
         *  copies change. A detached or replaced child reaches no root. */
        void delta(String op, String kind, String key, java.util.function.Supplier<String> rest) {
            java.util.ArrayDeque<String> path = new java.util.ArrayDeque<>();
            Set<Store> on = java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>());
            up(path, on, root -> {
                StringBuilder b = new StringBuilder("{\"type\":\"").append(root.frame).append('.').append(op).append('"');
                if (root.fileKey != null) b.append(",\"file\":").append(Wire.Json.esc(root.fileKey));
                b.append(",\"path\":[");
                int i = 0;
                for (String p : path) b.append(i++ > 0 ? "," : "").append(Wire.Json.esc(p));
                b.append("],\"kind\":").append(Wire.Json.esc(kind)).append(",\"key\":").append(Wire.Json.esc(key));
                // Inside a value, a store on this path is written as {}, as in toJson.
                WRITING.get().addAll(on);
                try { b.append(rest.get()); } finally { WRITING.get().removeAll(on); }
                root.deltaSink.accept(b.append('}').toString());
            });
        }

        /** Walks to every root above this store, keeping the keys passed. */
        private void up(java.util.ArrayDeque<String> path, Set<Store> on, java.util.function.Consumer<Store> atRoot) {
            if (!on.add(this)) return;
            if (deltaSink != null) atRoot.accept(this);
            else for (Owner o : owners) {
                if (o.store.get(o.kind, o.key) != this) continue;
                path.addFirst(o.key);
                o.store.up(path, on, atRoot);
                path.removeFirst();
            }
            on.remove(this);
        }

        // As Burp 2026.7 (qa/burp-captures-2026-12-09/montoya-persist): a
        // null key is the key "null", a null value keeps its key, each kind's
        // keys are a hash set (in hash order) and a copy, a child object or
        // list is stored by reference (so later changes to it show).

        Object get(String kind, String key) {
            synchronized (LOCK) {
                Map<String, Object> m = kinds.get(kind);
                return m == null ? null : m.get(String.valueOf(key));
            }
        }

        void put(String kind, String key, Object v) {
            key = String.valueOf(key);
            synchronized (LOCK) {
                hold(v, new Owner(this, kind, key));
                kinds.computeIfAbsent(kind, k -> new HashMap<>()).put(key, v);
                delta("put", kind, key, () -> ",\"value\":" + value(v));
            }
        }

        void delete(String kind, String key) {
            key = String.valueOf(key);
            synchronized (LOCK) {
                Map<String, Object> m = kinds.get(kind);
                if (m != null && m.containsKey(key)) { m.remove(key); delta("delete", kind, key, () -> ""); }
            }
        }

        Set<String> keys(String kind) {
            synchronized (LOCK) {
                Map<String, Object> m = kinds.get(kind);
                return m == null ? new HashSet<>() : new HashSet<>(m.keySet());
            }
        }
    }

    static final Store ROOT = new Store();
    static final PersistedObject EXTENSION_DATA = object(ROOT);

    /** `getHttpRequestList` -> ("get", "HttpRequestList"). */
    private static String[] split(String method) {
        for (String verb : new String[] { "get", "set", "delete" }) {
            if (method.startsWith(verb) && method.length() > verb.length() && Character.isUpperCase(method.charAt(verb.length()))) {
                return new String[] { verb, method.substring(verb.length()) };
            }
        }
        if (method.endsWith("Keys")) {
            String k = method.substring(0, method.length() - 4);
            return new String[] { "keys", Character.toUpperCase(k.charAt(0)) + k.substring(1) };
        }
        return null;
    }

    /** A PersistedObject (or Preferences) over a store. */
    static PersistedObject object(Store s) {
        return (PersistedObject) store(s, PersistedObject.class);
    }

    static Object store(Store s, Class<?> iface) {
        InvocationHandler h = (proxy, m, args) -> {
            Object[] a = args == null ? new Object[0] : args;
            if (m.getDeclaringClass() == Object.class) {
                switch (m.getName()) {
                    case "hashCode": return System.identityHashCode(proxy);
                    case "equals": return proxy == a[0];
                    default: return proxy.getClass().getName() + "@" + Integer.toHexString(System.identityHashCode(proxy));
                }
            }
            String[] op = split(m.getName());
            if (op == null) throw Api.unsupported(iface.getSimpleName(), m.getName());
            String kind = op[1];
            switch (op[0]) {
                case "get": {
                    Object v = s.get(kind, (String) a[0]);
                    if (v instanceof Store child) return object(child);
                    if (v instanceof byte[] b) return Messages.bytes(b.clone());
                    if (v instanceof Backing b) return new PList<>(b);
                    if (v instanceof HttpRequest q) return copy(q);
                    return v;
                }
                case "set": {
                    Object v = a[1];
                    if (v instanceof PersistedObject po) v = storeOf(po);
                    else if (v instanceof ByteArray ba) v = ba.getBytes();
                    else if (kind.endsWith("List") && v != null) {
                        if (!(v instanceof PList<?> pl)) throw new IllegalArgumentException("List must be created by the Montoya API");
                        v = pl.b;
                    }
                    s.put(kind, (String) a[0], v);
                    return null;
                }
                case "delete": s.delete(kind, (String) a[0]); return null;
                default: {
                    Set<String> ks = s.keys(kind);
                    if (s == ROOT && kind.equals("ChildObject")) ks.removeAll(Set.of(PANELS_KEY, COLLABORATOR_KEY));
                    return ks;
                }
            }
        };
        Object o = Proxy.newProxyInstance(Persist.class.getClassLoader(), new Class<?>[] { iface }, h);
        STORES.put(o, s);
        return o;
    }


    /** The store behind a PersistedObject made here. */
    static Store storeOf(PersistedObject po) {
        Store s = STORES.get(po);
        if (s == null) throw new IllegalArgumentException("not a PersistedObject made by WebProbe (use PersistedObject.persistedObject())");
        return s;
    }

    static Persistence persistence() {
        return Api.obj()
                .on("extensionData", a -> EXTENSION_DATA)
                .on("preferences", a -> preferences())
                .as(Persistence.class);
    }

    // ------------------------------------------------------------ lists

    /** A new, empty PersistedList (PersistedList.persisted*List()). */
    static <T> PersistedList<T> list() {
        return new PList<>(new Backing());
    }

    /** Where a child object or list is stored, so a change to it reaches there. */
    record Owner(Store store, String kind, String key) {}

    /** Note where a child object or list is now stored, once per place: a
     *  second entry would send each of its list edits twice. */
    static void hold(Object v, Owner o) {
        List<Owner> owners = v instanceof Store s ? s.owners : v instanceof Backing b ? b.owners : null;
        if (owners != null && !owners.contains(o)) owners.add(o);
    }

    /** A list's values, shared by every PersistedList over it and by the
     *  stores that hold it. ByteArray elements are kept as byte[] copies.
     *  Every in-place edit is told to WebProbe as one "list" delta (M5). */
    static final class Backing extends ArrayList<Object> {
        final List<Owner> owners = new ArrayList<>();

        private void edited(java.util.function.Supplier<String> edit) {
            for (Owner o : owners) if (o.store.get(o.kind, o.key) == this) o.store.delta("list", o.kind, o.key, edit);
        }

        /** `removed` values at `at` became the `added` ones now there. */
        void spliced(int at, int removed, int added) {
            edited(() -> ",\"op\":\"splice\",\"at\":" + at + ",\"remove\":" + removed + ",\"values\":" + value(subList(at, at + added)));
        }

        /** The values at these (old, ascending) indices are gone. */
        void dropped(List<Integer> at) { edited(() -> ",\"op\":\"drop\",\"at\":" + at); }

        /** The value now at i was at order[i]. */
        void reordered(Integer[] order) { edited(() -> ",\"op\":\"order\",\"order\":" + Arrays.toString(order)); }

        @Override public boolean equals(Object o) { return this == o; }
        @Override public int hashCode() { return System.identityHashCode(this); }
    }

    static Object in(Object v) { return v instanceof ByteArray ba ? ba.getBytes() : v; }

    static Object out(Object v) {
        if (v instanceof byte[] b) return Messages.bytes(b.clone());
        return v;
    }

    static boolean same(Object stored, Object o) {
        if (stored instanceof byte[] b) return o instanceof ByteArray ba ? Arrays.equals(b, ba.getBytes()) : o instanceof byte[] x && Arrays.equals(b, x);
        return Objects.equals(stored, o);
    }

    static int hash(Object stored) { return stored instanceof byte[] b ? Arrays.hashCode(b) : Objects.hashCode(stored); }

    /** What toArray() gives, as in Burp: the list's own element holders, not
     *  the values (so new ArrayList<>(list) holds them too); each prints as
     *  its value and equals only another holder of an equal value. */
    static final class Node {
        final Object v;
        Node(Object v) { this.v = v; }
        @Override public String toString() { Object o = out(v); return String.valueOf(o); }
        @Override public boolean equals(Object o) { return o instanceof Node n && same(v, n.v instanceof byte[] b ? Messages.bytes(b) : n.v); }
        @Override public int hashCode() { return hash(v); }
    }

    /** A PersistedList as Burp 2026.7's (burp.Zby5 and its kin): a view over
     *  a shared Backing. listIterator, subList and an iterator's remove are
     *  not supported; sort calls its comparator even
     *  when it is null; equals takes any Collection in iteration order;
     *  toString is Object's, over the content hash. */
    static final class PList<T> implements PersistedList<T> {
        final Backing b;
        PList(Backing b) { this.b = b; }

        private int find(Object o, boolean last) {
            synchronized (LOCK) {
                if (last) { for (int i = b.size() - 1; i >= 0; i--) if (same(b.get(i), o)) return i; }
                else { for (int i = 0; i < b.size(); i++) if (same(b.get(i), o)) return i; }
                return -1;
            }
        }

        @Override public int size() { synchronized (LOCK) { return b.size(); } }
        @Override public boolean isEmpty() { return size() == 0; }
        @Override public boolean contains(Object o) { return find(o, false) >= 0; }
        @Override public int indexOf(Object o) { return find(o, false); }
        @Override public int lastIndexOf(Object o) { return find(o, true); }
        @SuppressWarnings("unchecked")
        @Override public T get(int i) { synchronized (LOCK) { return (T) out(b.get(i)); } }
        @SuppressWarnings("unchecked")
        @Override public T set(int i, T v) { synchronized (LOCK) { Object old = b.set(i, in(v)); b.spliced(i, 1, 1); return (T) out(old); } }
        @Override public boolean add(T v) { synchronized (LOCK) { b.add(in(v)); b.spliced(b.size() - 1, 0, 1); return true; } }
        @Override public void add(int i, T v) { synchronized (LOCK) { b.add(i, in(v)); b.spliced(i, 0, 1); } }
        @SuppressWarnings("unchecked")
        @Override public T remove(int i) { synchronized (LOCK) { Object old = b.remove(i); b.spliced(i, 1, 0); return (T) out(old); } }
        @Override public boolean remove(Object o) { synchronized (LOCK) { int i = find(o, false); if (i < 0) return false; b.remove(i); b.spliced(i, 1, 0); return true; } }
        @Override public boolean containsAll(Collection<?> c) { for (Object o : c) if (!contains(o)) return false; return true; }
        @Override public boolean addAll(Collection<? extends T> c) { return addAll(size(), c); }
        @Override public boolean addAll(int i, Collection<? extends T> c) {
            synchronized (LOCK) { List<Object> xs = new ArrayList<>(); for (T v : c) xs.add(in(v)); boolean r = b.addAll(i, xs); if (r) b.spliced(i, 0, xs.size()); return r; }
        }
        @Override public boolean removeAll(Collection<?> c) { return removeIf(c, true); }
        @Override public boolean retainAll(Collection<?> c) { return removeIf(c, false); }
        private boolean removeIf(Collection<?> c, boolean ifIn) {
            synchronized (LOCK) {
                List<Integer> gone = new ArrayList<>();
                int[] at = { 0 };
                // ArrayList tests each value once, in order.
                boolean r = b.removeIf(x -> {
                    boolean drop = !ifIn;
                    for (Object o : c) if (same(x, o)) { drop = ifIn; break; }
                    if (drop) gone.add(at[0]);
                    at[0]++;
                    return drop;
                });
                if (r) b.dropped(gone);
                return r;
            }
        }
        @SuppressWarnings("unchecked")
        @Override public void sort(Comparator<? super T> c) {
            synchronized (LOCK) {
                // Sort positions, not values, so the edit can be sent as the new order.
                Object[] was = b.toArray();
                Integer[] order = new Integer[was.length];
                for (int i = 0; i < order.length; i++) order[i] = i;
                Arrays.sort(order, (x, y) -> c.compare((T) out(was[x]), (T) out(was[y])));
                for (int i = 0; i < order.length; i++) b.set(i, was[order[i]]);
                b.reordered(order);
            }
        }
        @Override public void clear() { synchronized (LOCK) { int n = b.size(); b.clear(); if (n > 0) b.spliced(0, n, 0); } }
        @Override public Iterator<T> iterator() {
            List<Object> snap;
            synchronized (LOCK) { snap = new ArrayList<>(b); }
            Iterator<Object> it = snap.iterator();
            return new Iterator<T>() {
                public boolean hasNext() { return it.hasNext(); }
                @SuppressWarnings("unchecked") public T next() { return (T) out(it.next()); }
                public void remove() { throw new UnsupportedOperationException("remove"); }
            };
        }
        @Override public Object[] toArray() { synchronized (LOCK) { Object[] a = new Object[b.size()]; for (int i = 0; i < a.length; i++) a[i] = new Node(b.get(i)); return a; } }
        @SuppressWarnings("unchecked")
        @Override public <A> A[] toArray(A[] a) {
            synchronized (LOCK) {
                int n = b.size();
                A[] r = a.length >= n ? a : (A[]) java.lang.reflect.Array.newInstance(a.getClass().getComponentType(), n);
                for (int i = 0; i < n; i++) r[i] = (A) out(b.get(i));
                if (r.length > n) r[n] = null;
                return r;
            }
        }
        @Override public ListIterator<T> listIterator() { throw new UnsupportedOperationException(); }
        @Override public ListIterator<T> listIterator(int i) { throw new UnsupportedOperationException(); }
        @Override public List<T> subList(int from, int to) { throw new UnsupportedOperationException(); }
        @Override public boolean equals(Object o) {
            if (!(o instanceof Collection<?> c)) return false;
            synchronized (LOCK) {
                if (c.size() != b.size()) return false;
                Iterator<?> it = c.iterator();
                for (Object x : b) { Object y = it.next(); if (!(y instanceof Node n ? same(x, out(n.v)) : same(x, y))) return false; }
                return true;
            }
        }
        @Override public int hashCode() { synchronized (LOCK) { int h = 1; for (Object x : b) h = 31 * h + hash(x); return h; } }
        @Override public String toString() { return getClass().getName() + "@" + Integer.toHexString(hashCode()); }
    }

    /** A request as stored: Burp hands back a new object each time. */
    static HttpRequest copy(HttpRequest q) {
        return (HttpRequest) Messages.request(Messages.rawOf(q), q.httpService() == null ? null : Messages.svcOf(q.httpService()), null, HttpRequest.class);
    }

    // ------------------------------------------------------------ JSON for WebProbe's project file

    static String toJson(Store s) {
        synchronized (LOCK) { return value(s); }
    }

    private static String toJsonLocked(Store s) {
        StringBuilder b = new StringBuilder("{");
        int k = 0;
        for (Map.Entry<String, Map<String, Object>> kind : s.kinds.entrySet()) {
            if (kind.getValue().isEmpty()) continue;
            b.append(k++ > 0 ? "," : "").append(Wire.Json.esc(kind.getKey())).append(":{");
            int j = 0;
            for (Map.Entry<String, Object> e : kind.getValue().entrySet()) {
                b.append(j++ > 0 ? "," : "").append(Wire.Json.esc(e.getKey())).append(':').append(value(e.getValue()));
            }
            b.append('}');
        }
        return b.append('}').toString();
    }

    /** Stores being written: a child object that contains itself is written
     *  as an empty object where it repeats, so a cycle cannot stop a save. */
    private static final ThreadLocal<java.util.Set<Store>> WRITING = ThreadLocal.withInitial(() -> java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>()));

    private static String value(Object v) {
        if (v instanceof Store s) {
            if (!WRITING.get().add(s)) return "{}";
            try { return toJsonLocked(s); } finally { WRITING.get().remove(s); }
        }
        if (v instanceof String str) return Wire.Json.esc(str);
        if (v instanceof Boolean || v instanceof Number) return String.valueOf(v);
        if (v instanceof byte[] b) return Wire.Json.esc(Wire.b64(b));
        if (v instanceof ByteArray ba) return Wire.Json.esc(Wire.b64(ba.getBytes()));
        if (v instanceof HttpRequest q) return message(q, null);
        if (v instanceof HttpResponse r) return Wire.Json.esc(Wire.b64(Messages.rawOf(r)));
        if (v instanceof HttpRequestResponse rr) return message(rr.request(), rr.response());
        if (v instanceof List<?> l) {
            StringBuilder b = new StringBuilder("[");
            for (int i = 0; i < l.size(); i++) b.append(i > 0 ? "," : "").append(value(l.get(i)));
            return b.append(']').toString();
        }
        return "null";
    }

    private static String message(HttpRequest q, HttpResponse r) {
        // A request built from bytes alone has no service (as in Burp).
        HttpService svc = q.httpService();
        return "{\"request\":" + Wire.Json.esc(Wire.b64(Messages.rawOf(q))) + ",\"host\":" + Wire.Json.esc(svc == null ? "" : svc.host()) + ",\"port\":" + (svc == null ? 80 : svc.port())
                + ",\"secure\":" + (svc != null && svc.secure()) + (r == null ? "" : ",\"response\":" + Wire.Json.esc(Wire.b64(Messages.rawOf(r)))) + "}";
    }

    /** Replace a store's contents with saved JSON (the same store object, so
     *  references the extension holds see the restored data). */
    @SuppressWarnings("unchecked")
    static void fromJson(Store s, Map<String, Object> json) {
        synchronized (LOCK) { fromJsonLocked(s, json); }
    }

    @SuppressWarnings("unchecked")
    private static void fromJsonLocked(Store s, Map<String, Object> json) {
        s.kinds.clear();
        if (json == null) return;
        for (Map.Entry<String, Object> kind : json.entrySet()) {
            Map<String, Object> vals = new HashMap<>();
            for (Map.Entry<String, Object> e : ((Map<String, Object>) kind.getValue()).entrySet()) {
                Object v = restore(kind.getKey(), e.getValue());
                hold(v, new Owner(s, kind.getKey(), e.getKey()));
                vals.put(e.getKey(), v);
            }
            s.kinds.put(kind.getKey(), vals);
        }
    }

    @SuppressWarnings("unchecked")
    private static Object restore(String kind, Object v) {
        if (v == null) return null;
        if (kind.endsWith("List") && v instanceof List<?> l) {
            Backing out = new Backing();
            String one = kind.substring(0, kind.length() - 4);
            for (Object x : l) out.add(in(restore(one, x)));
            return out;
        }
        switch (kind) {
            case "ChildObject": { Store c = new Store(); fromJson(c, (Map<String, Object>) v); return c; }
            case "String": case "Boolean": return v;
            case "Byte": return ((Number) v).byteValue();
            case "Short": return ((Number) v).shortValue();
            case "Integer": return ((Number) v).intValue();
            case "Long": return ((Number) v).longValue();
            case "ByteArray": return Wire.unb64((String) v);
            case "HttpResponse": return Messages.response(Wire.unb64((String) v), null, HttpResponse.class);
            case "HttpRequest": case "HttpRequestResponse": {
                Map<String, Object> m = (Map<String, Object>) v;
                HttpRequestResponse rr = Ui.pair(m);
                return kind.equals("HttpRequest") ? rr.request() : rr;
            }
            default: return v;
        }
    }

    // ------------------------------------------------------------ settings panels

    /** The project's settings-panel values sit under this child-object key
     *  of the extension's data, which extensionData() does not list. */
    static final String PANELS_KEY = "\u0000settingsPanels";

    static Store projectSettings(String panel) {
        return child(child(ROOT, PANELS_KEY), panel);
    }

    /** What the extension's Collaborator clients need after a reload or a
     *  restart (#1856), under a child-object key extensionData() does not
     *  list either: a child for each client's secret key, with the custom
     *  data ("" for none) of each payload id, and the server's address. */
    static final String COLLABORATOR_KEY = "\u0000collaborator";

    static Store collaborator() { return child(ROOT, COLLABORATOR_KEY); }

    /** What {@link #collaborator} has under `key`, or null. Unlike it, a
     *  look adds nothing to the project. */
    static Object savedCollaborator(String kind, String key) {
        return ROOT.get("ChildObject", COLLABORATOR_KEY) instanceof Store s ? s.get(kind, key) : null;
    }

    /** The child object under `key`, made when it is not there. */
    static Store child(Store parent, String key) {
        synchronized (LOCK) {
            if (parent.get("ChildObject", key) instanceof Store s) return s;
            Store made = new Store();
            parent.put("ChildObject", key, made);
            return made;
        }
    }

    private static final Map<String, Store> USER_PANELS = new java.util.concurrent.ConcurrentHashMap<>();

    /** A user-settings panel's values: a file of their own beside the
     *  extension's preferences, written by WebProbe from delta frames. */
    static Store userSettings(String panel) {
        return USER_PANELS.computeIfAbsent(panel, k -> {
            Store s = new Store();
            Path file = prefsFile();
            if (file == null) return s;
            String base = file.getFileName().toString();
            Path own = file.resolveSibling(base.substring(0, base.length() - 5) + ".settings-" + k.replaceAll("[^A-Za-z0-9._ -]", "_") + ".json");
            if (Files.isRegularFile(own)) {
                try {
                    @SuppressWarnings("unchecked")
                    Map<String, Object> json = (Map<String, Object>) Wire.Json.parseExact(Files.readString(own, StandardCharsets.UTF_8));
                    fromJson(s, json);
                } catch (Exception e) {
                    Logs.error("[bridge] could not read settings " + own + ": " + e);
                }
            }
            s.frame = "prefs";
            s.fileKey = own.getFileName().toString();
            s.deltaSink = Wire::send;
            return s;
        });
    }

    // ------------------------------------------------------------ preferences

    private static Preferences prefs;

    static synchronized Preferences preferences() {
        if (prefs != null) return prefs;
        Store s = new Store();
        Path file = prefsFile();
        if (file != null && Files.isRegularFile(file)) {
            try {
                @SuppressWarnings("unchecked")
                Map<String, Object> json = (Map<String, Object>) Wire.Json.parseExact(Files.readString(file, StandardCharsets.UTF_8));
                fromJson(s, json);
            } catch (Exception e) {
                Logs.error("[bridge] could not read preferences " + file + ": " + e);
            }
        }
        // M5 (#635, ADR 0004): WebProbe owns the file. Each change goes to it
        // as one prefs.put / prefs.delete frame; this side never writes.
        if (file != null) {
            s.frame = "prefs";
            s.fileKey = file.getFileName().toString();
            s.deltaSink = Wire::send;
        }
        prefs = (Preferences) store(s, Preferences.class);
        return prefs;
    }

    /** Per extension: the name it gave itself, else its jar's file name. */
    private static Path prefsFile() {
        if (prefsDir == null) return null;
        String key = Bridge.name.isEmpty() ? Path.of(Bridge.jarPath).getFileName().toString() : Bridge.name;
        return prefsDir.resolve(key.replaceAll("[^A-Za-z0-9._ -]", "_") + ".json");
    }
}
