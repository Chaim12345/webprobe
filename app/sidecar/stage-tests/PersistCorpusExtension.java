// Montoya persistence value types against Burp 2026.7.1 (#635): runs the
// golden corpus (qa/burp-captures-2026-12-09/montoya-persist/PersistCorpus.java,
// kept identical below) and logs one "pcorpus" line per call. Compiled by the
// ext_host tests.

import burp.api.montoya.persistence.PersistedList;
import burp.api.montoya.persistence.PersistedObject;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.core.ByteArray;
import java.util.*;
import java.util.function.Consumer;
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

public class PersistCorpusExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Persist corpus");
        PersistCorpus.run(l -> api.logging().logToError("pcorpus " + l));
        api.logging().logToError("pcorpus done");
    }
}


class PersistCorpus {
    interface Call { Object call() throws Exception; }

    static String show(Object o) {
        if (o == null) return "null";
        if (o instanceof ByteArray b) return "bytes[" + b.length() + "]" + b;
        if (o instanceof HttpRequest r) return "req{" + r.method() + " " + r.path() + " svc=" + r.httpService() + "}";
        if (o instanceof HttpResponse r) return "resp{" + r.statusCode() + " " + r.bodyToString() + "}";
        if (o instanceof HttpRequestResponse rr) return "rr{" + show(rr.request()) + "," + show(rr.response()) + "}";
        if (o instanceof Collection<?> c) { List<String> s = new ArrayList<>(); for (Object x : c) s.add(show(x)); return o.getClass().getSimpleName().startsWith("Persisted") || o instanceof PersistedList<?> ? "plist" + s : "coll" + s; }
        if (o instanceof PersistedObject p) return "pobj";
        return String.valueOf(o);
    }

    /** A list's toString: Burp's lists keep Object.toString, whose hex is the
     *  list's (content) hash; the class name differs between products. */
    static String shape(Object o) {
        String s = String.valueOf(o);
        return s.matches("[\\w.$]+@[0-9a-f]+") ? "object@" + s.substring(s.indexOf('@') + 1) + (s.endsWith("@" + Integer.toHexString(o.hashCode())) ? "=hash" : "") : "text:" + s;
    }

    static void one(Consumer<String> out, String name, Call c) {
        String r;
        try { r = show(c.call()); } catch (Throwable e) {
            String m = e.getMessage();
            r = "throws " + e.getClass().getSimpleName() + (m == null || e instanceof NullPointerException ? "" : ": " + m);
        }
        out.accept(name + " = " + r.replace("\n", "\\n").replace("\r", "\\r"));
    }

    static <T> SortedSet<String> sorted(Set<String> s) { return s == null ? null : new TreeSet<>(s); }

    public static void run(Consumer<String> out) {
        PersistedObject o = PersistedObject.persistedObject();
        HttpRequest rq = HttpRequest.httpRequest(burp.api.montoya.http.HttpService.httpService("qa.test", 8080, false), "GET /p?a=1 HTTP/1.1\r\nHost: qa.test:8080\r\n\r\n");
        HttpResponse rs = HttpResponse.httpResponse("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        one(out, "empty.stringKeys", () -> o.stringKeys());
        one(out, "empty.getString", () -> o.getString("missing"));
        one(out, "empty.getBoolean", () -> o.getBoolean("missing"));
        one(out, "empty.getInteger", () -> o.getInteger("missing"));
        one(out, "empty.getLong", () -> o.getLong("missing"));
        one(out, "empty.getShort", () -> o.getShort("missing"));
        one(out, "empty.getByte", () -> o.getByte("missing"));
        one(out, "empty.getByteArray", () -> o.getByteArray("missing"));
        one(out, "empty.getChildObject", () -> o.getChildObject("missing"));
        one(out, "empty.getStringList", () -> o.getStringList("missing"));
        one(out, "empty.getHttpRequest", () -> o.getHttpRequest("missing"));
        one(out, "empty.childObjectKeys", () -> o.childObjectKeys());
        one(out, "empty.toString.isObjectDefault", () -> o.toString().contains("@"));
        // Values, then their keys.
        one(out, "setString", () -> { o.setString("s2", "two"); o.setString("s1", "one"); o.setString("s3", ""); return null; });
        one(out, "getString", () -> o.getString("s1") + "|" + o.getString("s3"));
        one(out, "stringKeys", () -> o.stringKeys());
        one(out, "stringKeys.sorted", () -> sorted(o.stringKeys()));
        one(out, "setString.null", () -> { o.setString("s2", null); return o.getString("s2") + " keys=" + sorted(o.stringKeys()); });
        one(out, "setString.nullKey", () -> { o.setString(null, "x"); return o.getString(null); });
        one(out, "setBoolean", () -> { o.setBoolean("b", true); o.setBoolean("f", false); return o.getBoolean("b") + "," + o.getBoolean("f") + " keys=" + sorted(o.booleanKeys()); });
        one(out, "setInteger", () -> { o.setInteger("i", -7); o.setInteger("max", Integer.MAX_VALUE); return o.getInteger("i") + "," + o.getInteger("max") + " keys=" + sorted(o.integerKeys()); });
        one(out, "setLong", () -> { o.setLong("l", Long.MIN_VALUE); return o.getLong("l") + " keys=" + sorted(o.longKeys()); });
        one(out, "setShort", () -> { o.setShort("sh", (short) -3); return o.getShort("sh") + " keys=" + sorted(o.shortKeys()); });
        one(out, "setByte", () -> { o.setByte("by", (byte) 200); return o.getByte("by") + " keys=" + sorted(o.byteKeys()); });
        one(out, "setByteArray", () -> { o.setByteArray("ba", ByteArray.byteArray("ab\u0000c")); return show(o.getByteArray("ba")) + " keys=" + sorted(o.byteArrayKeys()); });
        one(out, "setByteArray.empty", () -> { o.setByteArray("bae", ByteArray.byteArray(new byte[0])); return o.getByteArray("bae"); });
        one(out, "setHttpRequest", () -> { o.setHttpRequest("rq", rq); return show(o.getHttpRequest("rq")) + " same=" + (o.getHttpRequest("rq") == rq) + " keys=" + sorted(o.httpRequestKeys()); });
        one(out, "setHttpResponse", () -> { o.setHttpResponse("rs", rs); return show(o.getHttpResponse("rs")) + " keys=" + sorted(o.httpResponseKeys()); });
        one(out, "setHttpRequestResponse", () -> { o.setHttpRequestResponse("rr", HttpRequestResponse.httpRequestResponse(rq, rs)); return show(o.getHttpRequestResponse("rr")) + " keys=" + sorted(o.httpRequestResponseKeys()); });
        one(out, "sameKeyOtherTypes", () -> { o.setInteger("s1", 5); return o.getString("s1") + "," + o.getInteger("s1") + " strings=" + sorted(o.stringKeys()) + " ints=" + sorted(o.integerKeys()); });
        one(out, "getAsWrongType", () -> o.getInteger("b"));
        // Child objects.
        one(out, "setChildObject", () -> { PersistedObject c = PersistedObject.persistedObject(); c.setString("in", "child"); o.setChildObject("c", c); return o.getChildObject("c").getString("in") + " same=" + (o.getChildObject("c") == c) + " keys=" + sorted(o.childObjectKeys()); });
        one(out, "childIsSameInstance", () -> { PersistedObject c = PersistedObject.persistedObject(); o.setChildObject("c2", c); c.setString("late", "v"); return o.getChildObject("c2").getString("late"); });
        one(out, "deleteChildObject", () -> { o.deleteChildObject("c2"); return o.getChildObject("c2") + " keys=" + sorted(o.childObjectKeys()); });
        // Deletes.
        one(out, "deleteString", () -> { o.deleteString("s1"); return o.getString("s1") + " keys=" + sorted(o.stringKeys()); });
        one(out, "deleteMissing", () -> { o.deleteString("nope"); return sorted(o.stringKeys()); });
        one(out, "deleteBoolean", () -> { o.deleteBoolean("b"); return sorted(o.booleanKeys()); });
        // Lists.
        PersistedList<String> sl = PersistedList.persistedStringList();
        one(out, "list.empty", () -> sl.size() + " " + sl.isEmpty() + " " + shape(sl));
        one(out, "list.add", () -> { sl.add("x"); sl.add("y"); sl.add(null); sl.add("x"); return sl.size() + " " + new ArrayList<>(sl); });
        one(out, "list.get", () -> sl.get(1) + "," + sl.get(2));
        one(out, "list.getOut", () -> sl.get(9));
        one(out, "list.contains", () -> sl.contains("y") + "," + sl.contains(null) + "," + sl.indexOf("x") + "," + sl.lastIndexOf("x"));
        one(out, "list.set", () -> sl.set(0, "z") + " " + new ArrayList<>(sl));
        one(out, "list.remove", () -> sl.remove(1) + " " + sl.remove("x") + " " + new ArrayList<>(sl));
        one(out, "list.toString", () -> shape(sl));
        one(out, "list.equals", () -> sl.equals(new ArrayList<>(sl)) + "," + new ArrayList<>(sl).equals(sl) + "," + (sl.hashCode() == new ArrayList<>(sl).hashCode()));
        one(out, "list.clear", () -> { sl.clear(); return sl.size() + " " + shape(sl); });
        one(out, "setStringList", () -> { PersistedList<String> l = PersistedList.persistedStringList(); l.add("a"); o.setStringList("sl", l); l.add("b"); return show(o.getStringList("sl")) + " same=" + (o.getStringList("sl") == l) + " keys=" + sorted(o.stringListKeys()); });
        one(out, "setStringList.plainList", () -> { o.setStringList("pl", null); return o.getStringList("pl"); });
        PersistedList<Boolean> bl = PersistedList.persistedBooleanList();
        one(out, "boolList", () -> { bl.add(true); bl.add(false); o.setBooleanList("bl", bl); return show(o.getBooleanList("bl")) + " keys=" + sorted(o.booleanListKeys()); });
        PersistedList<Integer> il = PersistedList.persistedIntegerList();
        one(out, "intList", () -> { il.add(3); il.add(-1); o.setIntegerList("il", il); return show(o.getIntegerList("il")) + " keys=" + sorted(o.integerListKeys()); });
        PersistedList<ByteArray> bal = PersistedList.persistedByteArrayList();
        one(out, "byteArrayList", () -> { bal.add(ByteArray.byteArray("q")); o.setByteArrayList("bal", bal); return show(o.getByteArrayList("bal")) + " keys=" + sorted(o.byteArrayListKeys()); });
        PersistedList<HttpRequest> rql = PersistedList.persistedHttpRequestList();
        one(out, "requestList", () -> { rql.add(rq); o.setHttpRequestList("rql", rql); return show(o.getHttpRequestList("rql")) + " keys=" + sorted(o.httpRequestListKeys()); });
        one(out, "deleteStringList", () -> { o.deleteStringList("sl"); return o.getStringList("sl") + " keys=" + sorted(o.stringListKeys()); });
        one(out, "list.addAll", () -> { PersistedList<String> l = PersistedList.persistedStringList(); l.addAll(List.of("a", "b", "c")); l.add(1, "ins"); return new ArrayList<>(l) + " sub=" + l.subList(1, 3); });
        one(out, "list.iterator.remove", () -> { PersistedList<String> l = PersistedList.persistedStringList(); l.addAll(List.of("a", "b")); Iterator<String> it = l.iterator(); it.next(); it.remove(); return new ArrayList<>(l); });
        one(out, "list.class.isPersisted", () -> sl instanceof PersistedList);
        one(out, "list.isJavaList", () -> (Object) sl instanceof java.util.List);
        one(out, "list.add.index", () -> { PersistedList<String> l = PersistedList.persistedStringList(); l.add("a"); l.add(0, "b"); return show(l); });
        one(out, "list.removeAll", () -> { PersistedList<String> l = PersistedList.persistedStringList(); l.add("a"); l.add("b"); return l.removeAll(List.of("a")) + " " + show(l); });
        one(out, "list.stream", () -> { PersistedList<String> l = PersistedList.persistedStringList(); l.add("a"); l.add("b"); return l.stream().map(String::toUpperCase).toList(); });
        one(out, "list.subList", () -> { PersistedList<String> l = PersistedList.persistedStringList(); l.add("a"); l.add("b"); l.add("c"); return l.subList(1, 3); });
        one(out, "list.listIterator", () -> { PersistedList<String> l = PersistedList.persistedStringList(); l.add("a"); return l.listIterator().next(); });
        one(out, "list.toArray", () -> { PersistedList<String> l = PersistedList.persistedStringList(); l.add("a"); return Arrays.toString(l.toArray()); });
        one(out, "list.sort", () -> { PersistedList<String> l = PersistedList.persistedStringList(); l.add("b"); l.add("a"); l.sort(null); return show(l); });
        one(out, "object.equals", () -> PersistedObject.persistedObject().equals(PersistedObject.persistedObject()));
        one(out, "object.hash.equal", () -> PersistedObject.persistedObject().hashCode() == PersistedObject.persistedObject().hashCode());
        one(out, "object.setChild.self", () -> { PersistedObject s = PersistedObject.persistedObject(); s.setChildObject("me", s); return s.getChildObject("me") == s; });
        one(out, "object.setChild.null", () -> { PersistedObject s = PersistedObject.persistedObject(); s.setChildObject("n", null); return s.getChildObject("n") + " keys=" + s.childObjectKeys(); });
        one(out, "object.keysMutable", () -> { PersistedObject s = PersistedObject.persistedObject(); s.setString("k", "v"); s.stringKeys().remove("k"); return s.getString("k") + " keys=" + s.stringKeys(); });
        one(out, "object.setByteArray.null", () -> { PersistedObject s = PersistedObject.persistedObject(); s.setByteArray("b", null); return s.getByteArray("b") + " keys=" + s.byteArrayKeys(); });
        one(out, "object.nullKey", () -> { PersistedObject s = PersistedObject.persistedObject(); s.setString(null, "x"); return s.getString("null") + " keys=" + s.stringKeys(); });
        one(out, "object.selfChild.read", () -> { PersistedObject s = PersistedObject.persistedObject(); s.setString("k", "v"); s.setChildObject("me", s); PersistedObject c = s.getChildObject("me"); return c.getString("k") + " childKeys=" + c.childObjectKeys() + " after=" + s.getString("k"); });
        one(out, "object.childMove", () -> { PersistedObject a = PersistedObject.persistedObject(), b = PersistedObject.persistedObject(), c = PersistedObject.persistedObject(); c.setString("k", "v"); a.setChildObject("x", c); b.setChildObject("y", c); c.setString("k", "w"); return a.getChildObject("x").getString("k") + "," + b.getChildObject("y").getString("k"); });
        one(out, "object.childReplace", () -> { PersistedObject a = PersistedObject.persistedObject(), c = PersistedObject.persistedObject(); a.setChildObject("x", c); a.setChildObject("x", PersistedObject.persistedObject()); c.setString("k", "late"); return a.getChildObject("x").getString("k"); });
        one(out, "list.retainAll", () -> { PersistedList<String> l = PersistedList.persistedStringList(); l.add("a"); l.add("b"); return l.retainAll(List.of("a")) + " " + show(l); });
        one(out, "list.addAll.index", () -> { PersistedList<String> l = PersistedList.persistedStringList(); return l.addAll(0, List.of("a")); });
        one(out, "list.containsAll", () -> { PersistedList<String> l = PersistedList.persistedStringList(); l.add("a"); l.add("b"); return l.containsAll(List.of("b", "a")); });
        one(out, "list.toArray.typed", () -> { PersistedList<String> l = PersistedList.persistedStringList(); l.add("a"); return Arrays.toString(l.toArray(new String[0])); });
        one(out, "list.toArray.elementType", () -> { PersistedList<String> l = PersistedList.persistedStringList(); l.add("a"); return l.toArray()[0] instanceof String; });
        one(out, "list.copy.elementType", () -> { PersistedList<String> l = PersistedList.persistedStringList(); l.add("a"); return new ArrayList<Object>(l).get(0) instanceof String; });
        one(out, "list.equals.set", () -> { PersistedList<String> l = PersistedList.persistedStringList(); l.add("a"); return l.equals(Set.of("a")) + "," + l.equals("a"); });
        one(out, "list.sort.cmp", () -> { PersistedList<String> l = PersistedList.persistedStringList(); l.add("b"); l.add("a"); l.sort(Comparator.naturalOrder()); return show(l); });
        one(out, "list.foreign", () -> { PersistedObject s = PersistedObject.persistedObject(); @SuppressWarnings("unchecked") PersistedList<String> f = (PersistedList<String>) java.lang.reflect.Proxy.newProxyInstance(PersistCorpus.class.getClassLoader(), new Class<?>[] { PersistedList.class }, (p, m, a) -> null); s.setStringList("f", f); return s.getStringList("f"); });
        one(out, "list.otherKindAsList", () -> { PersistedObject s = PersistedObject.persistedObject(); s.setIntegerList("il", PersistedList.persistedIntegerList()); return s.getStringList("il"); });
        one(out, "list.intList.contains", () -> { PersistedList<Integer> l = PersistedList.persistedIntegerList(); l.add(3); return l.contains(3) + "," + l.indexOf(3) + "," + l.get(0).getClass().getSimpleName(); });
        one(out, "list.bytesList.contains", () -> { PersistedList<ByteArray> l = PersistedList.persistedByteArrayList(); ByteArray b = ByteArray.byteArray("q"); l.add(b); return l.contains(b) + "," + l.contains(ByteArray.byteArray("q")) + "," + (l.get(0) == b); });
        one(out, "object.byteArrayCopy", () -> { PersistedObject s = PersistedObject.persistedObject(); ByteArray b = ByteArray.byteArray("ab"); s.setByteArray("b", b); b.setByte(0, (byte) 'z'); return s.getByteArray("b") + " same=" + (s.getByteArray("b") == b); });
    }
}
