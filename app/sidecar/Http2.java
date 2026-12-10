// Http2.java: HttpRequest.http2Request(service, headers, body) as Burp 2026.7
// builds it (burp.Zbvc, checked on the golden corpus): the request keeps the
// HTTP/2 header list it was given, and everything else reads an HTTP/1-style
// form of it (request line from :method and :path, Host from :authority,
// cookie headers joined, names capitalised, no :scheme).

import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.requests.MalformedRequestException;

import java.io.ByteArrayOutputStream;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;

final class Http2 {
    private Http2() {}

    record H(String name, String value) {}

    /** What an HTTP/2 request is: its service, header list and body. */
    record State(Messages.Svc svc, List<H> headers, byte[] body) {
        @Override public boolean equals(Object o) {
            return o instanceof State s && Objects.equals(svc, s.svc) && headers.equals(s.headers) && Arrays.equals(body, s.body);
        }
        @Override public int hashCode() { return Objects.hash(svc, headers, Arrays.hashCode(body)); }
    }

    static HttpRequest request(HttpService svc, List<HttpHeader> headers, byte[] body) {
        if (headers == null) throw new IllegalArgumentException("Headers cannot be null");
        List<H> hs = new ArrayList<>();
        for (HttpHeader h : headers) hs.add(new H(h.name(), h.value()));
        return make(new State(svc == null ? null : Messages.svcOf(svc), List.copyOf(hs), body == null ? new byte[0] : body.clone()));
    }

    static String pseudo(List<H> hs, String name) {
        for (H h : hs) if (h.name.equals(name)) return h.value;
        return null;
    }

    static String canonical(String name) {
        StringBuilder b = new StringBuilder(name.length());
        boolean up = true;
        for (char c : name.toCharArray()) {
            b.append(up ? Character.toUpperCase(c) : c);
            up = c == '-';
        }
        return b.toString();
    }

    /** The HTTP/1-style form and where each joined cookie header starts in
     *  the Cookie line's value. */
    record Form(byte[] raw, int cookieValueStart, int[] cookieStarts) {}

    static Form form(State st) {
        String method = pseudo(st.headers, ":method"), path = pseudo(st.headers, ":path");
        if (method == null || path == null) throw new MalformedRequestException("Request is missing the :method or :path pseudo-header");
        StringBuilder t = new StringBuilder(method).append(' ').append(path).append(" HTTP/2\r\n");
        String authority = pseudo(st.headers, ":authority");
        if (authority != null) t.append("Host: ").append(authority).append("\r\n");
        List<String> cookies = new ArrayList<>();
        for (H h : st.headers) if (h.name.equalsIgnoreCase("cookie")) cookies.add(h.value);
        int cookieValueStart = -1;
        int[] starts = new int[cookies.size()];
        boolean cookieDone = false;
        for (H h : st.headers) {
            if (h.name.startsWith(":")) continue;
            if (h.name.equalsIgnoreCase("cookie")) {
                if (cookieDone) continue;
                cookieDone = true;
                t.append("Cookie: ");
                cookieValueStart = t.length();
                int off = 0;
                for (int k = 0; k < cookies.size(); k++) {
                    if (k > 0) { t.append("; "); off += 2; }
                    starts[k] = off;
                    t.append(cookies.get(k));
                    off += cookies.get(k).length();
                }
                t.append("\r\n");
                continue;
            }
            t.append(canonical(h.name)).append(": ").append(h.value).append("\r\n");
        }
        t.append("\r\n");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] head = t.toString().getBytes(StandardCharsets.ISO_8859_1);
        out.writeBytes(head);
        out.writeBytes(st.body);
        return new Form(out.toByteArray(), cookieValueStart, starts);
    }

    static HttpRequest make(State st) {
        Form[] f = new Form[1];
        HttpRequest[] d = new HttpRequest[1];
        java.util.function.Supplier<HttpRequest> del = () -> {
            if (d[0] == null) {
                f[0] = form(st);
                d[0] = (HttpRequest) Messages.request(f[0].raw, st.svc, null, HttpRequest.class);
            }
            return d[0];
        };
        java.util.function.Supplier<List<ParsedHttpParameter>> params = () -> {
            HttpRequest q = del.get();
            byte[] raw = f[0].raw;
            int lineTarget = q.method().length() + 1;
            int bo = BurpHttp.bodyOffset(raw);
            List<ParsedHttpParameter> out = new ArrayList<>();
            for (BurpHttp.P p : BurpHttp.params(raw)) {
                int shift;
                if (p.type == HttpParameterType.URL) shift = lineTarget;
                else if (p.type == HttpParameterType.COOKIE) {
                    int rel = p.ns - f[0].cookieValueStart;
                    int k = 0;
                    for (int s = 0; s < f[0].cookieStarts.length; s++) if (f[0].cookieStarts[s] <= rel) k = s;
                    shift = f[0].cookieValueStart + f[0].cookieStarts[k];
                } else shift = bo;
                out.add(Messages.parsed(new BurpHttp.P(p.type, p.name, p.value, p.ns < 0 ? p.ns : p.ns - shift, p.ne < 0 ? p.ne : p.ne - shift, p.vs - shift, p.ve - shift)));
            }
            return out;
        };
        HttpRequest made = (HttpRequest) Proxy.newProxyInstance(Http2.class.getClassLoader(), new Class<?>[] { HttpRequest.class }, (proxy, m, args) -> {
            Object[] a = args == null ? new Object[0] : args;
            switch (m.getName()) {
                case "headers": {
                    List<HttpHeader> out = new ArrayList<>();
                    for (H h : st.headers) out.add(Messages.header(h.name, h.value));
                    return out;
                }
                case "httpService": return st.svc == null || st.svc.host().isEmpty() ? null : Messages.service(st.svc);
                case "bodyOffset": return 0;
                case "equals":
                    if (a.length == 1) return a[0] != null && st.equals(STATES.get(a[0]));
                    break;
                case "hashCode": if (a.length == 0) return st.hashCode(); break;
                case "url": {
                    String auth = pseudo(st.headers, ":authority");
                    if (auth == null) for (H h : st.headers) if (h.name.equalsIgnoreCase("host")) { auth = h.value; break; }
                    if (auth != null && st.svc != null) return (st.svc.secure() ? "https://" : "http://") + auth + del.get().path();
                    break;
                }
                case "parameters":
                    if (a.length == 0) return params.get();
                    if (a.length == 1) { List<ParsedHttpParameter> o = new ArrayList<>(); for (ParsedHttpParameter p : params.get()) if (p.type() == a[0]) o.add(p); return o; }
                    break;
                case "parameter": {
                    for (ParsedHttpParameter p : params.get()) if (p.name().equals(String.valueOf(a[0])) && (a.length == 1 || p.type() == a[1])) return p;
                    return null;
                }
                case "copyToTempFile": return make(st);
                case "withService": {
                    if (a[0] == null) throw new IllegalArgumentException("service cannot be null");
                    return make(new State(Messages.svcOf((HttpService) a[0]), st.headers, st.body));
                }
                case "withMethod": if (a[0] == null) throw new IllegalArgumentException("Method cannot be null"); return make(set(st, ":method", String.valueOf(a[0])));
                case "withPath": if (a[0] == null) throw new IllegalArgumentException("Path cannot be null"); return make(set(st, ":path", String.valueOf(a[0])));
                case "withBody": return make(new State(st.svc, st.headers, Messages.bodyArg(a[0])));
                case "withAddedHeader": { String[] h = Messages.headerArgs(a); return make(add(st, h[0], h[1])); }
                case "withAddedHeaders": { State s = st; for (Object o : Messages.many(a)) { String[] h = Messages.headerArgs(new Object[] { o }); s = add(s, h[0], h[1]); } return make(s); }
                case "withRemovedHeader": return make(remove(st, a[0] instanceof HttpHeader h ? h.name() : String.valueOf(a[0])));
                case "withRemovedHeaders": { State s = st; for (Object o : Messages.many(a)) s = remove(s, o instanceof HttpHeader h ? h.name() : String.valueOf(o)); return make(s); }
                case "withUpdatedHeader": { String[] h = Messages.headerArgs(a); return make(update(st, h[0], h[1], false)); }
                case "withUpdatedHeaders": { State s = st; for (Object o : Messages.many(a)) { String[] h = Messages.headerArgs(new Object[] { o }); s = update(s, h[0], h[1], false); } return make(s); }
                case "withHeader": { String[] h = Messages.headerArgs(a); return make(update(st, h[0], h[1], true)); }
                default: break;
            }
            Object r;
            try {
                r = m.invoke(del.get(), a);
            } catch (InvocationTargetException e) {
                throw e.getCause();
            }
            if (m.getName().startsWith("with") && r instanceof HttpRequest q) return back(st, f[0], q);
            return r;
        });
        STATES.put(made, st);
        return made;
    }

    private static final java.util.Map<Object, State> STATES = java.util.Collections.synchronizedMap(new java.util.WeakHashMap<>());

    static State set(State st, String name, String value) {
        List<H> hs = new ArrayList<>(st.headers);
        boolean done = false;
        for (int k = 0; k < hs.size(); k++) if (hs.get(k).name.equals(name)) { hs.set(k, new H(name, value)); done = true; break; }
        if (!done) hs.add(0, new H(name, value));
        return new State(st.svc, List.copyOf(hs), st.body);
    }

    static State add(State st, String name, String value) {
        List<H> hs = new ArrayList<>(st.headers);
        hs.add(new H(name, value));
        return new State(st.svc, List.copyOf(hs), st.body);
    }

    static State remove(State st, String name) {
        List<H> hs = new ArrayList<>(st.headers);
        hs.removeIf(h -> h.name.equalsIgnoreCase(name));
        return new State(st.svc, List.copyOf(hs), st.body);
    }

    static State update(State st, String name, String value, boolean addIfMissing) {
        List<H> hs = new ArrayList<>(st.headers);
        for (int k = 0; k < hs.size(); k++) if (hs.get(k).name.equalsIgnoreCase(name)) { hs.set(k, new H(hs.get(k).name, value)); return new State(st.svc, List.copyOf(hs), st.body); }
        if (addIfMissing) hs.add(new H(name, value));
        return new State(st.svc, List.copyOf(hs), st.body);
    }

    /** An edit made on the HTTP/1 form, carried back to the HTTP/2 header list:
     *  the request line gives :method and :path, the body is taken as it is,
     *  and the header list is rebuilt only when the edit changed a header. */
    static HttpRequest back(State st, Form before, HttpRequest q) {
        State s = set(set(st, ":method", q.method()), ":path", q.path());
        HttpRequest old = (HttpRequest) Messages.request(before.raw, st.svc, null, HttpRequest.class);
        List<HttpHeader> was = old.headers(), now = q.headers();
        boolean same = was.size() == now.size();
        for (int k = 0; same && k < was.size(); k++) same = was.get(k).name().equals(now.get(k).name()) && was.get(k).value().equals(now.get(k).value());
        List<H> hs = new ArrayList<>();
        if (same) hs.addAll(s.headers);
        else {
            for (H h : s.headers) if (h.name.startsWith(":")) hs.add(h);
            for (HttpHeader h : now) if (!(h.name().equalsIgnoreCase("host") && pseudo(s.headers, ":authority") != null)) hs.add(new H(h.name().toLowerCase(java.util.Locale.ROOT), h.value()));
        }
        Messages.Svc svc = q.httpService() == null ? st.svc : Messages.svcOf(q.httpService());
        return make(new State(svc, List.copyOf(hs), q.body().getBytes()));
    }
}
