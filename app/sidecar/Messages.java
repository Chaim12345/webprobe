// Messages.java: the Montoya HTTP value types (HttpRequest, HttpResponse,
// HttpHeader, HttpService, ByteArray, parameters, Annotations, ToolSource)
// over raw message bytes. Every with* method returns a new message with the
// edit applied to the bytes; withBody keeps Content-Length right.

import burp.api.montoya.core.Annotations;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.core.Marker;
import burp.api.montoya.core.ToolSource;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

final class Messages {
    private Messages() {}

    static final java.nio.charset.Charset L1 = StandardCharsets.ISO_8859_1;

    // ------------------------------------------------------------ service

    record Svc(String host, int port, boolean secure) {
        String origin() {
            boolean dflt = port == 0 || port == (secure ? 443 : 80);
            return (secure ? "https://" : "http://") + host + (dflt ? "" : ":" + port);
        }
    }

    static HttpService service(Svc s) {
        return Api.obj()
                .on("host", a -> s.host())
                .on("port", a -> s.port())
                .on("secure", a -> s.secure())
                .on("ipAddress", a -> {
                    try { return java.net.InetAddress.getByName(s.host()).getHostAddress(); }
                    catch (Exception e) { throw new IllegalStateException("cannot resolve " + s.host(), e); }
                })
                // burp.Zw6q: host (case-sensitive), port and TLS; NetBeans-style hash.
                .on("equals", a -> a[0] instanceof HttpService h && h.secure() == s.secure() && h.port() == s.port() && s.host().equals(h.host()))
                .on("hashCode", a -> 89 * (89 * (89 * 3 + (s.host() == null ? 0 : s.host().hashCode())) + s.port()) + (s.secure() ? 1 : 0))
                .text(s.origin())
                .as(HttpService.class);
    }

    static Svc svcOf(HttpService h) {
        return h == null ? new Svc("", 80, false) : new Svc(h.host(), h.port(), h.secure());
    }

    /** "https://host:8443" (or a bare host) as a service. */
    static Svc svcFromUrl(String url) {
        String u = url.trim();
        boolean secure = u.toLowerCase(Locale.ROOT).startsWith("https://");
        int i = u.indexOf("://");
        String rest = i >= 0 ? u.substring(i + 3) : u;
        int slash = rest.indexOf('/');
        String auth = slash >= 0 ? rest.substring(0, slash) : rest;
        int colon = auth.lastIndexOf(':');
        if (colon > 0 && !auth.endsWith("]")) {
            return new Svc(auth.substring(0, colon), Integer.parseInt(auth.substring(colon + 1)), secure);
        }
        return new Svc(auth, secure ? 443 : 80, secure);
    }

    // ------------------------------------------------------------ byte arrays and headers

    static ByteArray bytes(byte[] init) {
        byte[][] d = { init };
        Api.Obj o = Api.obj();
        o.on("getByte", a -> d[0][((Number) a[0]).intValue()])
         .on("setByte", a -> { d[0][((Number) a[0]).intValue()] = ((Number) a[1]).byteValue(); return null; })
         .on("length", a -> d[0].length)
         .on("getBytes", a -> d[0].clone())
         .on("copy", a -> bytes(d[0].clone()))
         .on("copyToTempFile", a -> bytes(d[0].clone()))
         .on("subArray", 2, a -> bytes(Arrays.copyOfRange(d[0], ((Number) a[0]).intValue(), ((Number) a[1]).intValue())))
         .on("subArray", 1, a -> {
             burp.api.montoya.core.Range r = (burp.api.montoya.core.Range) a[0];
             return bytes(Arrays.copyOfRange(d[0], r.startIndexInclusive(), r.endIndexExclusive()));
         })
         .on("indexOf", a -> indexOf(d[0], a))
         .on("countMatches", a -> countMatches(d[0], a))
         .on("withAppended", a -> {
             byte[] more = a[0] instanceof ByteArray b ? b.getBytes() : a[0] instanceof String s ? s.getBytes(L1) : (byte[]) a[0];
             byte[] out = Arrays.copyOf(d[0], d[0].length + more.length);
             System.arraycopy(more, 0, out, d[0].length, more.length);
             return bytes(out);
         })
         .on("iterator", a -> {
             List<Byte> l = new ArrayList<>();
             for (byte b : d[0]) l.add(b);
             return l.iterator();
         })
         .on("equals", a -> a[0] instanceof ByteArray b && Arrays.equals(d[0], b.getBytes()))
         .on("hashCode", a -> Arrays.hashCode(d[0]))
         .on("toString", 0, a -> new String(d[0], L1));
        return o.as(ByteArray.class);
    }

    /** A string as Burp turns it into bytes (ByteArray.byteArray(String),
     *  ByteUtils.convertFromString): the low byte of each char, so U+4E2D is
     *  0x2D, not '?' (burp.Zg_d.Zm, checked against Burp 2026.7.1). */
    static byte[] lowBytes(String s) {
        byte[] b = new byte[s.length()];
        for (int i = 0; i < b.length; i++) b[i] = (byte) s.charAt(i);
        return b;
    }

    private static byte[] needle(Object o) {
        if (o == null) throw new IllegalArgumentException("Search term cannot be null");
        return o instanceof ByteArray b ? b.getBytes() : lowBytes(String.valueOf(o));
    }

    /** Burp's ByteArray.indexOf with a range: a from offset below 0, or a
     *  to offset below from or past the end, is an IllegalArgumentException. */
    static int search(byte[] hay, byte[] n, boolean cs, int from, int to) {
        if (from < 0) throw new IllegalArgumentException("Invalid from offset");
        if (to < from || to > hay.length) throw new IllegalArgumentException("Invalid to offset");
        return find(hay, n, cs, from, to);
    }

    /** ByteArray.indexOf, every overload, as burp.Zg_d answers it. */
    static int indexOf(byte[] hay, Object[] a) {
        if (a[0] instanceof Pattern p) {
            if (a.length == 1) {
                java.util.regex.Matcher m = p.matcher(new String(hay, L1));
                return m.find() ? search(hay, lowBytes(m.group()), true, m.start(), hay.length) : -1;
            }
            int from = ((Number) a[1]).intValue(), to = ((Number) a[2]).intValue();
            // Burp passes the to offset as the substring's length here, so a
            // range that does not start at 0 throws once from + to passes the
            // end (StringIndexOutOfBoundsException, as in Burp).
            java.util.regex.Matcher m = p.matcher(new String(hay, from, to, L1));
            return m.find() ? search(hay, lowBytes(m.group()), true, from + m.start(), to) : -1;
        }
        byte[] n = needle(a[0]);
        boolean cs = a.length < 2 || (Boolean) a[1];
        if (a.length >= 4) return search(hay, n, cs, ((Number) a[2]).intValue(), ((Number) a[3]).intValue());
        return search(hay, n, cs, 0, hay.length);
    }

    /** ByteArray.countMatches, every overload: matches do not overlap. */
    static int countMatches(byte[] hay, Object[] a) {
        if (a[0] instanceof Pattern p) {
            String s = a.length == 3
                    ? new String(hay, ((Number) a[1]).intValue(), ((Number) a[2]).intValue() - ((Number) a[1]).intValue(), L1)
                    : new String(hay, L1);
            return (int) p.matcher(s).results().count();
        }
        byte[] n = needle(a[0]);
        boolean cs = a.length < 2 || (Boolean) a[1];
        int from = a.length >= 4 ? ((Number) a[2]).intValue() : 0;
        int to = a.length >= 4 ? ((Number) a[3]).intValue() : hay.length;
        int count = 0;
        // Burp loops forever on an empty search term; WebProbe counts none.
        while (n.length > 0 && from < to) {
            int at = search(hay, n, cs, from, to);
            if (at < 0) break;
            from = at + n.length;
            count++;
        }
        return count;
    }

    private static byte asciiLower(byte b) {
        return b >= 'A' && b <= 'Z' ? (byte) (b + 32) : b;
    }

    static int find(byte[] hay, byte[] n, boolean caseSensitive, int from, int to) {
        outer:
        for (int i = Math.max(0, from); i + n.length <= Math.min(to, hay.length); i++) {
            for (int k = 0; k < n.length; k++) {
                byte x = hay[i + k], y = n[k];
                // Case-insensitive search folds ASCII letters only, as Burp's does.
                if (x != y && (caseSensitive || asciiLower(x) != asciiLower(y))) continue outer;
            }
            return i;
        }
        return -1;
    }

    static HttpHeader header(String name, String value) {
        return Api.obj()
                .on("name", a -> name)
                .on("value", a -> value)
                .on("equals", a -> a[0] instanceof HttpHeader h && name.equals(h.name()) && java.util.Objects.equals(value, h.value()))
                .on("hashCode", a -> java.util.Objects.hash(name, value))
                .text(name + ": " + value)
                .as(HttpHeader.class);
    }

    /** HttpHeader.httpHeader(line) as Burp parses it (burp.Zs7t): split at the
     *  first colon, drop one space after it, and keep the line as toString. */
    static HttpHeader headerLine(String line) {
        int c = line.indexOf(':');
        int v = c != -1 && c + 1 < line.length() && line.charAt(c + 1) == ' ' ? c + 2 : c + 1;
        String name = c == -1 ? line : line.substring(0, c);
        String value = c == -1 ? "" : line.substring(v);
        return Api.obj()
                .on("name", a -> name)
                .on("value", a -> value)
                .on("equals", a -> a[0] instanceof HttpHeader h && name.equals(h.name()) && java.util.Objects.equals(value, h.value()))
                .on("hashCode", a -> java.util.Objects.hash(name, value))
                .text(line)
                .as(HttpHeader.class);
    }

    /** "Name: value" as a header. */
    static HttpHeader header(String line) {
        int c = line.indexOf(':');
        return c < 0 ? header(line.trim(), "") : header(line.substring(0, c).trim(), line.substring(c + 1).trim());
    }

    // ------------------------------------------------------------ raw messages

    /** A parsed HTTP message: first line, header lines, body. */
    static final class Raw {
        String first;
        final List<String[]> headers = new ArrayList<>();
        byte[] body;

        static Raw parse(byte[] b) {
            Raw r = new Raw();
            int end = -1, sep = 0;
            for (int i = 0; i + 1 < b.length; i++) {
                if (b[i] == '\n' && b[i + 1] == '\n') { end = i; sep = 2; break; }
                if (i + 3 < b.length && b[i] == '\r' && b[i + 1] == '\n' && b[i + 2] == '\r' && b[i + 3] == '\n') { end = i; sep = 4; break; }
            }
            String head = new String(b, 0, end < 0 ? b.length : end, L1);
            r.body = end < 0 ? new byte[0] : Arrays.copyOfRange(b, end + sep, b.length);
            String[] lines = head.split("\r?\n", -1);
            r.first = lines.length > 0 ? lines[0] : "";
            for (int i = 1; i < lines.length; i++) {
                String l = lines[i];
                if (l.isEmpty()) continue;
                int c = l.indexOf(':');
                r.headers.add(c < 0 ? new String[] { l, "" } : new String[] { l.substring(0, c), l.substring(c + 1).trim() });
            }
            return r;
        }

        byte[] build() {
            StringBuilder s = new StringBuilder(first);
            for (String[] h : headers) s.append("\r\n").append(h[0]).append(": ").append(h[1]);
            s.append("\r\n\r\n");
            byte[] head = s.toString().getBytes(L1);
            byte[] out = Arrays.copyOf(head, head.length + body.length);
            System.arraycopy(body, 0, out, head.length, body.length);
            return out;
        }

        int bodyOffset(byte[] b) { return b.length - body.length; }

        String value(String name) {
            for (String[] h : headers) if (h[0].equalsIgnoreCase(name)) return h[1];
            return null;
        }

        void set(String name, String value, boolean addIfMissing) {
            boolean found = false;
            for (String[] h : headers) if (h[0].equalsIgnoreCase(name)) { h[1] = value; found = true; }
            if (!found && addIfMissing) headers.add(new String[] { name, value });
        }

        void remove(String name) { headers.removeIf(h -> h[0].equalsIgnoreCase(name)); }

        /** A new body, with Content-Length following it (added unless the
         *  message is chunked or had neither a length nor a body). */
        void setBody(byte[] nb) {
            boolean chunked = value("Transfer-Encoding") != null && value("Transfer-Encoding").toLowerCase(Locale.ROOT).contains("chunked");
            if (chunked) remove("Transfer-Encoding");
            if (value("Content-Length") != null || nb.length > 0 || chunked) set("Content-Length", String.valueOf(nb.length), true);
            body = nb;
        }

        List<HttpHeader> headerList() {
            List<HttpHeader> l = new ArrayList<>();
            for (String[] h : headers) l.add(header(h[0], h[1]));
            return l;
        }
    }

    @SuppressWarnings("unchecked")
    static List<Object> many(Object[] a) {
        if (a.length == 1 && a[0] instanceof List<?> l) return (List<Object>) l;
        if (a.length == 1 && a[0] instanceof Object[] arr) return Arrays.asList(arr);
        return Arrays.asList(a);
    }

    static String[] headerArgs(Object[] a) {
        if (a.length >= 2) return new String[] { String.valueOf(a[0]), String.valueOf(a[1]) };
        HttpHeader h = (HttpHeader) a[0];
        return new String[] { h.name(), h.value() };
    }

    static byte[] bodyArg(Object o) {
        return o instanceof ByteArray b ? b.getBytes() : String.valueOf(o).getBytes(L1);
    }

    /** The message methods requests and responses share. */
    static void common(Api.Obj o, byte[] raw, Raw r) {
        o.on("headers", a -> r.headerList())
         .on("header", a -> { String v = r.value(String.valueOf(a[0])); return v == null ? null : header(headerName(r, String.valueOf(a[0])), v); })
         .on("headerValue", a -> r.value(String.valueOf(a[0])))
         .on("hasHeader", 1, a -> a[0] instanceof HttpHeader h ? h.value().equals(r.value(h.name())) : r.value(String.valueOf(a[0])) != null)
         .on("hasHeader", 2, a -> String.valueOf(a[1]).equals(r.value(String.valueOf(a[0]))))
         .on("httpVersion", a -> version(r))
         .on("bodyOffset", a -> r.bodyOffset(raw))
         .on("body", a -> bytes(r.body.clone()))
         .on("bodyToString", a -> new String(r.body, L1))
         .on("markers", a -> List.of())
         .on("toByteArray", a -> bytes(raw.clone()))
         .on("contains", a -> a[0] instanceof Pattern p ? p.matcher(new String(raw, L1)).find()
                 : find(raw, String.valueOf(a[0]).getBytes(L1), (Boolean) a[1], 0, raw.length) >= 0)
         .on("toString", 0, a -> new String(raw, L1));
    }

    private static String headerName(Raw r, String want) {
        for (String[] h : r.headers) if (h[0].equalsIgnoreCase(want)) return h[0];
        return want;
    }

    private static String version(Raw r) {
        String[] p = r.first.split(" ");
        if (r.first.startsWith("HTTP/")) return p[0];
        return p.length >= 3 ? p[2] : "HTTP/1.1";
    }

    // ------------------------------------------------------------ requests

    /** An HttpRequest (or a subtype: InterceptedRequest,
     *  HttpRequestToBeSent) over `raw`; `extra` adds the subtype's methods. */
    /** HttpRequest.withDefaultHeaders: Burp adds, in this order, every header
     *  of its browser-like default set and then "Connection: close" (burp.Zbvg
     *  .withDefaultHeaders over burp.Zijx.Zo(), values read from the running
     *  build 51467 with re/tools/RuntimeStatics). A header the request already
     *  has is not replaced: each one is added after the existing headers. */
    static final String[][] DEFAULT_HEADERS = {
        { "Cache-Control", "max-age=0" },
        { "Sec-Ch-Ua", "\"Google Chrome\";v=\"150\", \"Not=A?Brand\";v=\"8\", \"Chromium\";v=\"150\"" },
        { "Sec-Ch-Ua-Mobile", "?0" },
        { "Sec-Ch-Ua-Platform", "\"Linux\"" },
        { "Accept-Language", "en-US;q=0.9,en;q=0.8" },
        { "User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36" },
        { "Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7" },
        { "Sec-Fetch-Site", "none" },
        { "Sec-Fetch-Mode", "navigate" },
        { "Sec-Fetch-User", "?1" },
        { "Sec-Fetch-Dest", "document" },
        { "Accept-Encoding", "gzip, deflate, br" },
        { "Connection", "close" },
    };

    static Object request(byte[] raw, Svc svc, Api.Obj extra, Class<?> iface) {
        return request(raw, svc, extra, iface, List.of());
    }

    /** As above with Burp's marker list, which every edit keeps (burp.Zbvg). */
    static Object request(byte[] raw, Svc svc, Api.Obj extra, Class<?> iface, List<Marker> ms) {
        Raw r = Raw.parse(raw);
        Api.Obj o = Api.obj();
        common(o, raw, r);
        BurpHttp.Line l = new BurpHttp.Line(raw);
        String method = BurpHttp.text(raw, 0, l.methodEnd);
        String target = BurpHttp.text(raw, l.targetStart, l.targetEnd);
        String version = BurpHttp.text(raw, l.versionStart, l.versionEnd);
        String path = BurpHttp.path(target);
        int q = path.indexOf('?');
        String noQuery = q < 0 ? path : path.substring(0, q);
        int bo = BurpHttp.bodyOffset(raw);
        byte[] body = Arrays.copyOfRange(raw, bo, raw.length);
        List<ParsedHttpParameter>[] cache = new List[1];
        java.util.function.Supplier<List<ParsedHttpParameter>> all = () -> {
            if (cache[0] == null) {
                List<ParsedHttpParameter> ps = new ArrayList<>();
                for (BurpHttp.P p : BurpHttp.params(raw)) ps.add(parsed(p));
                cache[0] = java.util.Collections.unmodifiableList(ps);
            }
            return cache[0];
        };
        boolean noService = svc == null || svc.host().isEmpty();
        o.on("httpService", a -> noService ? null : service(svc))
         .on("url", a -> {
             if (target.contains("://")) { int h = target.indexOf('#'); return h < 0 ? target : target.substring(0, h); }
             return (noService ? "" : svc.origin()) + path;
         })
         .on("method", a -> method)
         .on("path", a -> path)
         .on("query", a -> q < 0 ? "" : path.substring(q + 1))
         .on("pathWithoutQuery", a -> noQuery)
         .on("fileExtension", a -> BurpHttp.fileExtension(noQuery))
         .on("httpVersion", a -> version)
         .on("bodyOffset", a -> bo)
         .on("body", a -> bytes(body.clone()))
         .on("bodyToString", a -> new String(body, L1))
         .on("contentType", a -> Enum.valueOf(burp.api.montoya.http.message.ContentType.class,
                 BurpHttp.montoyaContentType(BurpHttp.bodyKind(raw, BurpHttp.contentTypeLine(raw, BurpHttp.headers(raw)), bo))))
         .on("parameters", 0, a -> all.get())
         .on("parameters", 1, a -> only(all.get(), (HttpParameterType) a[0]))
         .on("hasParameters", 0, a -> !all.get().isEmpty())
         .on("hasParameters", 1, a -> !only(all.get(), (HttpParameterType) a[0]).isEmpty())
         .on("parameter", 1, a -> first(all.get(), String.valueOf(a[0]), null))
         .on("parameter", 2, a -> first(all.get(), String.valueOf(a[0]), (HttpParameterType) a[1]))
         .on("parameterValue", 1, a -> { ParsedHttpParameter p = first(all.get(), String.valueOf(a[0]), null); return p == null ? null : p.value(); })
         .on("parameterValue", 2, a -> { ParsedHttpParameter p = first(all.get(), String.valueOf(a[0]), (HttpParameterType) a[1]); return p == null ? null : p.value(); })
         .on("hasParameter", 2, a -> first(all.get(), String.valueOf(a[0]), (HttpParameterType) a[1]) != null)
         .on("hasParameter", 1, a -> {
             burp.api.montoya.http.message.params.HttpParameter want = (burp.api.montoya.http.message.params.HttpParameter) a[0];
             for (ParsedHttpParameter p : all.get()) {
                 if (p.type() == want.type() && p.name().equals(want.name()) && p.value().equals(want.value())) return true;
             }
             return false;
         })
         .on("copyToTempFile", a -> request(raw, svc, null, HttpRequest.class, ms))
         .on("withService", a -> {
             if (a[0] == null) throw new IllegalArgumentException("service cannot be null");
             return request(raw, svcOf((HttpService) a[0]), null, HttpRequest.class, ms);
         })
         .on("withPath", a -> {
             if (a[0] == null) throw new IllegalArgumentException("Path cannot be null");
             return request(BurpHttp.splice(raw, l.targetStart, l.targetEnd, String.valueOf(a[0])), svc, null, HttpRequest.class, ms);
         })
         .on("withMethod", a -> {
             if (a[0] == null) throw new IllegalArgumentException("Method cannot be null");
             return request(BurpHttp.splice(raw, 0, l.methodEnd, String.valueOf(a[0])), svc, null, HttpRequest.class, ms);
         })
         .on("withHeader", a -> {
             String[] h = headerArgs(a);
             boolean exact = false;
             for (BurpHttp.H x : BurpHttp.headers(raw)) if (x.name.equals(h[0])) exact = true;
             return request(exact ? BurpHttp.setHeader(raw, h[0], h[1], false) : BurpHttp.addHeader(raw, h[0], h[1]), svc, null, HttpRequest.class, ms);
         })
         .on("withAddedHeader", a -> { String[] h = headerArgs(a); return request(BurpHttp.addHeader(raw, h[0], h[1]), svc, null, HttpRequest.class, ms); })
         .on("withAddedHeaders", a -> {
             byte[] out = raw;
             for (Object h : many(a)) { String[] p = headerArgs(new Object[] { h }); out = BurpHttp.addHeader(out, p[0], p[1]); }
             return request(out, svc, null, HttpRequest.class, ms);
         })
         .on("withDefaultHeaders", a -> {
             byte[] out = raw;
             for (String[] h : DEFAULT_HEADERS) out = BurpHttp.addHeader(out, h[0], h[1]);
             return request(out, svc, null, HttpRequest.class, ms);
         })
         .on("withUpdatedHeader", a -> { String[] h = headerArgs(a); return request(BurpHttp.setHeader(raw, h[0], h[1], false), svc, null, HttpRequest.class, ms); })
         .on("withUpdatedHeaders", a -> {
             byte[] out = raw;
             for (Object h : many(a)) { String[] p = headerArgs(new Object[] { h }); out = BurpHttp.setHeader(out, p[0], p[1], false); }
             return request(out, svc, null, HttpRequest.class, ms);
         })
         .on("withRemovedHeader", a -> request(BurpHttp.removeHeader(raw, a[0] instanceof HttpHeader h ? h.name() : String.valueOf(a[0])), svc, null, HttpRequest.class, ms))
         .on("withRemovedHeaders", a -> {
             byte[] out = raw;
             for (Object h : many(a)) out = BurpHttp.removeHeader(out, h instanceof HttpHeader hh ? hh.name() : String.valueOf(h));
             return request(out, svc, null, HttpRequest.class, ms);
         })
         .on("withBody", a -> request(BurpHttp.setBody(raw, bodyArg(a[0])), svc, null, HttpRequest.class, ms))
         .on("withParameter", a -> request(editParams(raw, many(a), 's'), svc, null, HttpRequest.class, ms))
         .on("withAddedParameters", a -> request(editParams(raw, many(a), 'a'), svc, null, HttpRequest.class, ms))
         .on("withUpdatedParameters", a -> request(editParams(raw, many(a), 'u'), svc, null, HttpRequest.class, ms))
         .on("withRemovedParameters", a -> request(editParams(raw, many(a), 'r'), svc, null, HttpRequest.class, ms))
         .on("withTransformationApplied", a -> request(BurpHttp.toggle(raw), svc, null, HttpRequest.class, ms))
         .on("withMarkers", a -> request(raw, svc, null, HttpRequest.class, markersArg(a)))
         .on("markers", a -> ms)
         .state(new Msg(raw, noService ? null : svc, ms))
         .on("equals", a -> a[0] != null && Api.stateOf(a[0]) instanceof Msg m && m.request && m.equals(new Msg(raw, noService ? null : svc, ms)))
         .on("hashCode", a -> new Msg(raw, noService ? null : svc, ms).hashCode())
         .text(new String(raw, L1));
        if (extra != null) o.impl.putAll(extra.impl);
        return Api.make(new Class<?>[] { iface }, o);
    }

    static ParsedHttpParameter parsed(BurpHttp.P p) {
        return Api.obj()
                .on("type", a -> p.type)
                .on("name", a -> p.name)
                .on("value", a -> p.value)
                .on("nameOffsets", a -> Ui.range(p.ns, p.ne))
                .on("valueOffsets", a -> Ui.range(p.vs, p.ve))
                .state(p)
                .on("equals", a -> a[0] != null && Api.stateOf(a[0]) instanceof BurpHttp.P q && q.type == p.type && java.util.Objects.equals(q.name, p.name)
                        && java.util.Objects.equals(q.value, p.value) && q.ns == p.ns && q.ne == p.ne && q.vs == p.vs && q.ve == p.ve)
                .on("hashCode", a -> java.util.Objects.hash(p.type, p.name, p.value, p.ns, p.ne, p.vs, p.ve))
                .text("ParsedHttpParameter{type=" + p.type + ", name='" + p.name + "', value='" + p.value + "'}")
                .as(ParsedHttpParameter.class);
    }

    private static List<ParsedHttpParameter> only(List<ParsedHttpParameter> ps, HttpParameterType t) {
        List<ParsedHttpParameter> out = new ArrayList<>();
        for (ParsedHttpParameter p : ps) if (p.type() == t) out.add(p);
        return out;
    }

    private static ParsedHttpParameter first(List<ParsedHttpParameter> ps, String name, HttpParameterType t) {
        for (ParsedHttpParameter p : ps) if (p.name().equals(name) && (t == null || p.type() == t)) return p;
        return null;
    }

    /** Add ('a'), update ('u'), set ('s': update, or add when absent) or
     *  remove ('r') parameters one by one, then fix Content-Length. */
    static byte[] editParams(byte[] raw, List<Object> params, char mode) {
        byte[] out = raw;
        for (Object x : params) {
            burp.api.montoya.http.message.params.HttpParameter p = (burp.api.montoya.http.message.params.HttpParameter) x;
            switch (mode) {
                case 'a': out = BurpHttp.addParam(out, p.type(), p.name(), p.value()); break;
                case 'u': out = BurpHttp.updateParam(out, p.type(), p.name(), p.value()); break;
                case 'r': out = BurpHttp.removeParam(out, p.type(), p.name()); break;
                default:
                    out = BurpHttp.find(out, p.type(), p.name()) != null
                            ? BurpHttp.updateParam(out, p.type(), p.name(), p.value())
                            : BurpHttp.addParam(out, p.type(), p.name(), p.value());
            }
        }
        return BurpHttp.fixContentLength(out);
    }

    private static String pathOf(String absolute) {
        int i = absolute.indexOf("://");
        int slash = absolute.indexOf('/', i + 3);
        return slash < 0 ? "/" : absolute.substring(slash);
    }

    interface Edit { void apply(Raw r); }

    private static Raw copy(Raw r) {
        Raw c = new Raw();
        c.first = r.first;
        for (String[] h : r.headers) c.headers.add(new String[] { h[0], h[1] });
        c.body = r.body.clone();
        return c;
    }

    private static Object editReq(Raw r, Svc svc, Edit e) {
        Raw c = copy(r);
        e.apply(c);
        return request(c.build(), svc, null, HttpRequest.class);
    }

    private static Object withFirst(Raw r, Svc svc, String first) {
        Raw c = copy(r);
        c.first = first;
        return request(c.build(), svc, null, HttpRequest.class);
    }

    /** An HttpParameter value (HttpParameter.urlParameter(..) etc.). */
    static burp.api.montoya.http.message.params.HttpParameter parameter(String name, String value, HttpParameterType type) {
        return Api.obj()
                .on("name", a -> name)
                .on("value", a -> value)
                .on("type", a -> type)
                // burp.Zpv7: any HttpParameter with the same name, value and type.
                .on("equals", a -> a[0] instanceof burp.api.montoya.http.message.params.HttpParameter h && name.equals(h.name())
                        && java.util.Objects.equals(value, h.value()) && type == h.type())
                .on("hashCode", a -> java.util.Objects.hash(name, value, type))
                .text(name + "=" + value)
                .as(burp.api.montoya.http.message.params.HttpParameter.class);
    }

    // ------------------------------------------------------------ responses

    static Object response(byte[] raw, Api.Obj extra, Class<?> iface) {
        return response(raw, extra, iface, List.of());
    }

    /** As above with Burp's marker list: status-line, body and temp-file
     *  edits keep it; header edits start a new empty list (burp.Ziwz). */
    static Object response(byte[] raw, Api.Obj extra, Class<?> iface, List<Marker> ms) {
        Raw r = Raw.parse(raw);
        Api.Obj o = Api.obj();
        common(o, raw, r);
        BurpHttp.Status st = new BurpHttp.Status(raw);
        int bo = BurpHttp.bodyOffset(raw);
        byte[] body = Arrays.copyOfRange(raw, bo, raw.length);
        short stated = BurpHttp.statedMime(raw);
        short[] inferred = { -1 };
        java.util.function.Supplier<Short> inf = () -> {
            if (inferred[0] < 0) inferred[0] = BurpHttp.inferredMime(raw, bo, stated);
            return inferred[0];
        };
        List<burp.api.montoya.http.message.Cookie>[] jar = new List[1];
        java.util.function.Supplier<List<burp.api.montoya.http.message.Cookie>> cookies = () -> {
            if (jar[0] == null) {
                List<burp.api.montoya.http.message.Cookie> cs = new ArrayList<>();
                for (BurpHttp.SetCookie c : BurpHttp.setCookies(raw)) cs.add(cookie(c));
                jar[0] = java.util.Collections.unmodifiableList(cs);
            }
            return jar[0];
        };
        java.util.function.Function<String, burp.api.montoya.http.message.Cookie> named = n -> {
            for (burp.api.montoya.http.message.Cookie c : cookies.get()) if (c.name().equals(n)) return c;
            return null;
        };
        o.on("statusCode", a -> st.code())
         .on("reasonPhrase", a -> st.reason)
         .on("httpVersion", a -> st.version)
         .on("bodyOffset", a -> bo)
         .on("body", a -> bytes(body.clone()))
         .on("bodyToString", a -> new String(body, L1))
         .on("cookies", a -> cookies.get())
         .on("cookie", a -> named.apply(String.valueOf(a[0])))
         .on("cookieValue", a -> { burp.api.montoya.http.message.Cookie c = named.apply(String.valueOf(a[0])); return c == null ? null : c.value(); })
         .on("hasCookie", a -> {
             if (a[0] instanceof burp.api.montoya.http.message.Cookie want) {
                 for (burp.api.montoya.http.message.Cookie c : cookies.get()) {
                     if (c.name().equals(want.name()) && c.value().equals(want.value())
                             && java.util.Objects.equals(c.domain(), want.domain()) && java.util.Objects.equals(c.path(), want.path())) return true;
                 }
                 return false;
             }
             return named.apply(String.valueOf(a[0])) != null;
         })
         .on("statedMimeType", a -> mime(stated))
         .on("inferredMimeType", a -> mime(inf.get()))
         .on("mimeType", a -> mime(stated != 0 ? stated : inf.get()))
         .on("isStatusCodeClass", a -> ((burp.api.montoya.http.message.StatusCodeClass) a[0]).contains(st.code()))
         .on("copyToTempFile", a -> response(raw, null, HttpResponse.class, ms))
         .on("withStatusCode", a -> response(BurpHttp.statusLine(raw, st.version, String.valueOf(((Number) a[0]).intValue()), st.reason), null, HttpResponse.class, ms))
         .on("withReasonPhrase", a -> response(BurpHttp.statusLine(raw, st.version, st.status, String.valueOf(a[0])), null, HttpResponse.class, ms))
         .on("withHttpVersion", a -> response(BurpHttp.statusLine(raw, String.valueOf(a[0]), st.status, st.reason), null, HttpResponse.class, ms))
         .on("withAddedHeader", a -> { String[] h = headerArgs(a); return response(BurpHttp.addHeader(raw, h[0], h[1]), null, HttpResponse.class); })
         .on("withAddedHeaders", a -> {
             byte[] out = raw;
             for (Object h : many(a)) { String[] p = headerArgs(new Object[] { h }); out = BurpHttp.addHeader(out, p[0], p[1]); }
             return response(out, null, HttpResponse.class);
         })
         .on("withUpdatedHeader", a -> { String[] h = headerArgs(a); return response(BurpHttp.setHeaderExact(raw, h[0], h[1]), null, HttpResponse.class); })
         .on("withUpdatedHeaders", a -> {
             byte[] out = raw;
             for (Object h : many(a)) { String[] p = headerArgs(new Object[] { h }); out = BurpHttp.setHeaderExact(out, p[0], p[1]); }
             return response(out, null, HttpResponse.class);
         })
         .on("withRemovedHeader", a -> response(BurpHttp.removeHeaderExact(raw, a[0] instanceof HttpHeader h ? h.name() : String.valueOf(a[0])), null, HttpResponse.class))
         .on("withRemovedHeaders", a -> {
             byte[] out = raw;
             for (Object h : many(a)) out = BurpHttp.removeHeaderExact(out, h instanceof HttpHeader hh ? hh.name() : String.valueOf(h));
             return response(out, null, HttpResponse.class);
         })
         .on("withBody", a -> response(raw.length == 0 ? bodyArg(a[0]) : BurpHttp.setBody(raw, bodyArg(a[0])), null, HttpResponse.class, ms))
         .on("withMarkers", a -> response(raw, null, HttpResponse.class, markersArg(a)))
         .on("markers", a -> ms)
         .state(new Msg(raw, ms))
         .on("equals", a -> a[0] != null && Api.stateOf(a[0]) instanceof Msg m && !m.request && m.equals(new Msg(raw, ms)))
         .on("hashCode", a -> new Msg(raw, ms).hashCode())
         .onP("attributes", (self, proxy, a) -> VariationAnalysis.attributes((HttpResponse) proxy, a))
         .onP("keywordCounts", (self, proxy, a) -> KeywordAnalysis.keywordCounts((HttpResponse) proxy, a))
         .text(new String(raw, L1));
        if (extra != null) o.impl.putAll(extra.impl);
        return Api.make(new Class<?>[] { iface }, o);
    }

    private static burp.api.montoya.http.message.MimeType mime(short code) {
        return Enum.valueOf(burp.api.montoya.http.message.MimeType.class, BurpHttp.mimeName(code));
    }

    private static burp.api.montoya.http.message.Cookie cookie(BurpHttp.SetCookie c) {
        return Api.obj()
                .on("name", a -> c.name)
                .on("value", a -> c.value)
                .on("domain", a -> null)
                .on("path", a -> c.path)
                .on("expiration", a -> java.util.Optional.ofNullable(c.expires))
                .text(c.name + "=" + c.value)
                .as(burp.api.montoya.http.message.Cookie.class);
    }

    private static int parseInt(String s, int dflt) {
        try { return Integer.parseInt(s.trim()); } catch (NumberFormatException e) { return dflt; }
    }

    private static Object editResp(Raw r, Edit e) {
        Raw c = copy(r);
        e.apply(c);
        return response(c.build(), null, HttpResponse.class);
    }

    /** The bytes of any HttpRequest / HttpResponse (ours or another
     *  implementation's). */
    static byte[] rawOf(Object message) {
        if (message instanceof HttpRequest q) return q.toByteArray().getBytes();
        if (message instanceof HttpResponse p) return p.toByteArray().getBytes();
        return null;
    }

    /** The value a request or response compares by: bytes, service and
     *  markers (burp.Zbvg / Ziwz equals). */
    static final class Msg {
        final boolean request;
        final byte[] raw;
        final Svc svc;
        final List<Marker> ms;

        Msg(byte[] raw, Svc svc, List<Marker> ms) { this.request = true; this.raw = raw; this.svc = svc; this.ms = ms; }
        Msg(byte[] raw, List<Marker> ms) { this.request = false; this.raw = raw; this.svc = null; this.ms = ms; }

        @Override public boolean equals(Object x) {
            return x instanceof Msg m && m.request == request && Arrays.equals(m.raw, raw) && java.util.Objects.equals(m.svc, svc) && java.util.Objects.equals(m.ms, ms);
        }

        @Override public int hashCode() { return java.util.Objects.hash(request, Arrays.hashCode(raw), svc, ms); }
    }

    /** withMarkers(List) or withMarkers(Marker...): Burp keeps a null list and
     *  copies an array with List.of (which refuses null entries). */
    @SuppressWarnings("unchecked")
    static List<Marker> markersArg(Object[] a) {
        if (a.length == 1 && a[0] instanceof Marker[] arr) return List.of(arr);
        if (a.length == 1 && (a[0] == null || a[0] instanceof List)) return (List<Marker>) a[0];
        List<Marker> out = new ArrayList<>();
        for (Object x : a) out.add((Marker) x);
        return List.copyOf(out);
    }

    static HttpRequestResponse requestResponse(HttpRequest req, HttpResponse resp, Annotations ann) {
        return requestResponse(req, resp, ann, null);
    }

    /** burp.Zxoe: every accessor tolerates a missing request or response;
     *  contains() also searches the notes; the annotations object is shared. */
    /** Burp's TimingData (burp.Zgcw) from the host's {"sent": epoch ms,
     *  "start": ns, "end": ns}: a duration nobody measured is null, and no
     *  timing at all is null (burp.Zgcw.Zh). As on a Proxy history item,
     *  the durations are whole milliseconds. */
    static burp.api.montoya.http.handler.TimingData timing(Object t) {
        return timing(t, true);
    }

    /** A history item's timing is built from whole milliseconds (burp.Ziv6);
     *  a message an extension sent keeps the measured nanoseconds (burp.Zgcw
     *  over the exchange's own timer). */
    static burp.api.montoya.http.handler.TimingData timing(Object t, boolean wholeMillis) {
        if (!(t instanceof java.util.Map<?, ?> m)) return null;
        long unit = wholeMillis ? 1_000_000L : 1L;
        long sent = (long) Wire.num(m.get("sent"));
        Long start = m.get("start") == null ? null : (long) Wire.num(m.get("start")) / unit * unit;
        Long end = m.get("end") == null ? null : (long) Wire.num(m.get("end")) / unit * unit;
        if (start == null && end == null && sent == 0L) return null;
        long sNs = start == null ? -2147483648L : start, eNs = end == null ? -2147483648L : end;
        return Api.obj()
                .on("timeBetweenRequestSentAndStartOfResponse", a -> start == null ? null : java.time.Duration.ofNanos(start))
                .on("timeBetweenRequestSentAndEndOfResponse", a -> end == null ? null : java.time.Duration.ofNanos(end))
                .on("timeRequestSent", a -> java.time.ZonedDateTime.ofInstant(java.time.Instant.ofEpochMilli(sent), java.time.ZoneId.systemDefault()))
                .on("equals", a -> a[0] instanceof burp.api.montoya.http.handler.TimingData o
                        && java.util.Objects.equals(o.timeBetweenRequestSentAndStartOfResponse(), start == null ? null : java.time.Duration.ofNanos(start))
                        && java.util.Objects.equals(o.timeBetweenRequestSentAndEndOfResponse(), end == null ? null : java.time.Duration.ofNanos(end))
                        && o.timeRequestSent().toInstant().toEpochMilli() == sent)
                .on("hashCode", a -> java.util.Objects.hash(java.util.Objects.hash(sNs, eNs, sent), false))
                .text("TimingData{nanoSecondsBetweenRequestSentAndStartOfResponse=" + sNs + ", nanoSecondsBetweenRequestSentAndEndOfResponse=" + eNs
                        + ", timeRequestSentMillis=" + sent + ", isLoadedFromProjectFile=false}")
                .as(burp.api.montoya.http.handler.TimingData.class);
    }

    static HttpRequestResponse requestResponse(HttpRequest req, HttpResponse resp, Annotations ann, burp.api.montoya.http.handler.TimingData timing) {
        Object[] key = { req, resp, ann, timing };
        return Api.obj()
                .on("request", a -> req)
                .on("response", a -> resp)
                .on("hasResponse", a -> resp != null)
                .on("httpService", a -> req == null ? null : req.httpService())
                .on("annotations", a -> ann)
                .on("url", a -> req == null ? null : req.url())
                .on("contentType", a -> req == null ? burp.api.montoya.http.message.ContentType.UNKNOWN : req.contentType())
                .on("statusCode", a -> resp == null ? (short) -1 : resp.statusCode())
                .on("timingData", a -> java.util.Optional.ofNullable(timing))
                .on("requestMarkers", a -> req == null ? java.util.Collections.emptyList() : req.markers())
                .on("responseMarkers", a -> resp == null ? java.util.Collections.emptyList() : resp.markers())
                .on("contains", a -> {
                    if (a.length == 1) {
                        Pattern p = (Pattern) a[0];
                        return ann != null && ann.notes() != null && p != null && p.matcher(ann.notes()).find()
                                || req != null && req.contains(p) || resp != null && resp.contains(p);
                    }
                    String s = (String) a[0];
                    boolean cs = (Boolean) a[1];
                    String n = ann == null ? null : ann.notes();
                    boolean inNotes = n != null && s != null && (cs ? n.contains(s) : n.toLowerCase(Locale.UK).contains(s.toLowerCase(Locale.UK)));
                    return inNotes || req != null && req.contains(s, cs) || resp != null && resp.contains(s, cs);
                })
                .on("copyToTempFile", a -> requestResponse(req == null ? null : req.copyToTempFile(), resp == null ? null : resp.copyToTempFile(),
                        ann == null ? null : annotations(ann.notes(), ann.highlightColor()), timing))
                .on("withAnnotations", a -> requestResponse(req, resp, (Annotations) a[0], timing))
                .on("withRequestMarkers", a -> requestResponse(req == null ? null : req.withMarkers(markersArg(a)), resp, ann, timing))
                .on("withResponseMarkers", a -> requestResponse(req, resp == null ? null : resp.withMarkers(markersArg(a)), ann, timing))
                .state(key)
                .on("equals", a -> a[0] != null && Api.stateOf(a[0]) instanceof Object[] k && k.length == 4 && a[0] instanceof HttpRequestResponse
                        && java.util.Objects.equals(k[0], req) && java.util.Objects.equals(k[1], resp) && java.util.Objects.equals(k[2], ann) && java.util.Objects.equals(k[3], timing))
                .on("hashCode", a -> java.util.Objects.hash(req, resp, ann, timing))
                .on("toString", 0, a -> "HttpRequestResponse{httpRequest=" + req + ", httpResponse=" + resp + ", messageAnnotations=" + ann + "}")
                .as(HttpRequestResponse.class);
    }

    // ------------------------------------------------------------ annotations and tools

    /** burp.Zmwp: a null note becomes "" when made, but setNotes(null) keeps
     *  null; a null colour is kept and counts as a highlight. Compared by value. */
    static Annotations annotations(String notes, HighlightColor color) {
        return new Ann(notes == null ? "" : notes, color);
    }

    static final class Ann implements Annotations {
        private String notes;
        private HighlightColor color;

        Ann(String notes, HighlightColor color) { this.notes = notes; this.color = color; }

        @Override public String notes() { return notes; }
        @Override public boolean hasNotes() { return notes != null && !notes.isEmpty(); }
        @Override public boolean hasHighlightColor() { return color != HighlightColor.NONE; }
        @Override public void setNotes(String n) { notes = n; }
        @Override public HighlightColor highlightColor() { return color; }
        @Override public void setHighlightColor(HighlightColor c) { color = c; }
        @Override public Annotations withNotes(String n) { return annotations(n, color); }
        @Override public Annotations withHighlightColor(HighlightColor c) { return annotations(notes, c); }
        @Override public boolean equals(Object x) { return x instanceof Ann a && java.util.Objects.equals(a.notes, notes) && a.color == color; }
        @Override public int hashCode() { return java.util.Objects.hash(notes, color); }
        @Override public String toString() { return "Annotations{comment='" + notes + "', highlightColor=" + color + "}"; }
    }

    static ToolSource tool(String name) {
        ToolType t;
        try { t = ToolType.valueOf(name.toUpperCase(Locale.ROOT)); } catch (Exception e) { t = ToolType.EXTENSIONS; }
        ToolType type = t;
        return Api.obj()
                .on("toolType", a -> type)
                .on("isFromTool", a -> {
                    for (Object x : many(a)) if (x == type) return true;
                    return false;
                })
                .text(type.toolName())
                .as(ToolSource.class);
    }
}
