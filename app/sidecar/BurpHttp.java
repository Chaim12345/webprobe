import burp.api.montoya.http.message.params.HttpParameterType;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/** Burp's HTTP message model over raw bytes: how Burp 2026.7 frames a
 *  message, finds its parameters (with offsets into the whole message) and
 *  edits it in place. Clean-room port of the behaviour of burp.Zhjs (the
 *  parameter tokenizer), burp.Zpf_.Zx (the query range), burp.Zxb0 and
 *  burp.Zwz4.ZN (body content type) and the request/response editors behind
 *  burp.Zbvg / burp.Ziwz, checked against the golden corpus in
 *  qa/burp-captures-2026-12-09/montoya-http. Bytes map to chars one to one
 *  (ISO-8859-1), as in Burp. */
final class BurpHttp {
    private BurpHttp() {}

    static final Charset L1 = StandardCharsets.ISO_8859_1;

    // ------------------------------------------------------------ framing

    /** Start of the body: after the first CRLFCRLF or LFLF; the length when
     *  the header block never ends. */
    static int bodyOffset(byte[] b) {
        for (int i = 0; i < b.length; i++) {
            if (b[i] != '\n') continue;
            if (i + 1 < b.length && b[i + 1] == '\n') return i + 2;
            if (i + 2 < b.length && b[i + 1] == '\r' && b[i + 2] == '\n') return i + 3;
        }
        return b.length;
    }

    /** End of the first line (index of its CR or LF), or the length. */
    static int firstLineEnd(byte[] b) {
        for (int i = 0; i < b.length; i++) {
            if (b[i] == '\n') return i > 0 && b[i - 1] == '\r' ? i - 1 : i;
        }
        return b.length;
    }

    /** One header line: name, value, and where the line sits. */
    static final class H {
        final String name, value;
        /** Line start, end of the line's text, start of the next line. */
        final int start, end, next, valueStart;
        H(String name, String value, int start, int end, int next, int valueStart) {
            this.name = name; this.value = value; this.start = start; this.end = end; this.next = next; this.valueStart = valueStart;
        }
    }

    static List<H> headers(byte[] b) {
        List<H> out = new ArrayList<>();
        int bo = bodyOffset(b);
        int i = 0;
        while (i < b.length && b[i] != '\n') i++;
        i++;
        while (i < bo) {
            int s = i, e = i;
            while (e < b.length && b[e] != '\n') e++;
            int next = Math.min(e + 1, b.length);
            int te = e > s && b[e - 1] == '\r' ? e - 1 : e;
            if (te > s) {
                String line = new String(b, s, te - s, L1);
                int c = line.indexOf(':');
                if (c < 0) {
                    out.add(new H(line, "", s, te, next, te));
                } else {
                    int vs = c + 1;
                    while (vs < line.length() && (line.charAt(vs) == ' ' || line.charAt(vs) == '\t')) vs++;
                    out.add(new H(line.substring(0, c), line.substring(vs).strip(), s, te, next, s + vs));
                }
            }
            i = next;
        }
        return out;
    }

    static H header(List<H> hs, String name) {
        for (H h : hs) if (h.name.equalsIgnoreCase(name)) return h;
        return null;
    }

    static byte[] splice(byte[] b, int s, int e, String with) {
        byte[] w = with.getBytes(L1);
        byte[] out = new byte[b.length - (e - s) + w.length];
        System.arraycopy(b, 0, out, 0, s);
        System.arraycopy(w, 0, out, s, w.length);
        System.arraycopy(b, e, out, s + w.length, b.length - e);
        return out;
    }

    static String text(byte[] b, int s, int e) {
        return new String(b, s, e - s, L1);
    }

    // ------------------------------------------------------------ requests

    /** The request line's three space-separated fields. */
    static final class Line {
        final int methodEnd, targetStart, targetEnd, versionStart, versionEnd, lineEnd;
        Line(byte[] b) {
            lineEnd = firstLineEnd(b);
            int i = 0;
            while (i < lineEnd && b[i] != ' ') i++;
            methodEnd = i;
            targetStart = Math.min(i + 1, lineEnd);
            int j = targetStart;
            while (j < lineEnd && b[j] != ' ') j++;
            targetEnd = j;
            versionStart = Math.min(j + 1, lineEnd);
            int k = versionStart;
            while (k < lineEnd && b[k] != ' ') k++;
            versionEnd = k;
        }
    }

    /** The request target as a path: an absolute URL loses its scheme and
     *  authority, and any fragment is dropped. */
    static String path(String target) {
        String p = target;
        int sch = p.indexOf("://");
        if (sch > 0 && p.indexOf('/') > sch) {
            int slash = p.indexOf('/', sch + 3);
            p = slash < 0 ? "/" : p.substring(slash);
        }
        int h = p.indexOf('#');
        return h < 0 ? p : p.substring(0, h);
    }

    static String fileExtension(String noQuery) {
        String last = noQuery.substring(noQuery.lastIndexOf('/') + 1);
        int dot = last.lastIndexOf('.');
        return dot < 0 ? "" : last.substring(dot + 1);
    }

    /** burp.Zpf_.Zx: the query of the request line, from its '?' to the
     *  first byte at or below space (or a '#'); null before a '#' or LF. */
    static int[] queryRange(byte[] b) {
        for (int i = 0; i < b.length; i++) {
            if (b[i] == '\n' || b[i] == '#') return null;
            if (b[i] == '?') {
                for (int j = i + 1; j < b.length; j++) {
                    if ((b[j] <= 32 && b[j] >= 0) || b[j] == '#') return new int[] { i, j };
                }
                return new int[] { i, b.length };
            }
        }
        return null;
    }

    /** A parsed parameter, offsets into the whole message. */
    static final class P {
        final HttpParameterType type;
        final String name, value;
        final int ns, ne, vs, ve;
        P(HttpParameterType type, String name, String value, int ns, int ne, int vs, int ve) {
            this.type = type; this.name = name; this.value = value; this.ns = ns; this.ne = ne; this.vs = vs; this.ve = ve;
        }
    }

    /** Body kinds of burp.Zwz4. */
    enum Kind { URL_ENCODED, MULTIPART, COOKIES, XML, SER_AMF, JSON, SOAP11, SOAP12, NONE }

    /** The Content-Type header line, as Burp finds it (first header whose
     *  line starts with "content-type:", any case). */
    static String contentTypeLine(byte[] b, List<H> hs) {
        for (H h : hs) {
            String line = text(b, h.start, h.end);
            if (line.regionMatches(true, 0, "Content-Type:", 0, 13)) return line;
        }
        return null;
    }

    /** burp.Zhjs.ZF: the body's kind from its first and last non-space
     *  bytes, then from the Content-Type value; URL-encoded otherwise. */
    static Kind bodyKind(byte[] b, String ctLine, int bo) {
        if (bo == b.length) return Kind.NONE;
        int s = bo, e = b.length - 1;
        while (s < b.length && b[s] <= 32) s++;
        while (e > s && b[e] <= 32) e--;
        if (e > s) {
            if (b[s] == '<' && b[e] == '>') return Kind.XML;
            if ((b[s] == '{' && b[e] == '}') || (b[s] == '[' && b[e] == ']')) return Kind.JSON;
        }
        if (ctLine == null) return Kind.URL_ENCODED;
        Kind k = kindOf(ctLine.substring(13).strip());
        return k == Kind.NONE ? Kind.URL_ENCODED : k;
    }

    /** burp.Zwz4.ZN. */
    static Kind kindOf(String v) {
        String l = v.toLowerCase();
        if (l.startsWith("application/x-www-form-urlencoded")) return Kind.URL_ENCODED;
        if (l.startsWith("application/x-amf")) return Kind.SER_AMF;
        if (l.contains("multipart")) return Kind.MULTIPART;
        if (l.endsWith("json") || l.contains("json;")) return Kind.JSON;
        if (l.endsWith("xml") || l.contains("xml;")) return Kind.XML;
        return Kind.NONE;
    }

    /** Montoya's ContentType name for a body kind (burp.Zci2.ZJ). */
    static String montoyaContentType(Kind k) {
        switch (k) {
            case URL_ENCODED: return "URL_ENCODED";
            case MULTIPART: return "MULTIPART";
            case XML: return "XML";
            case JSON: return "JSON";
            case SER_AMF: return "AMF";
            case NONE: return "NONE";
            default: return "UNKNOWN";
        }
    }

    /** Every parameter of a request in Burp's order: URL, cookies, body. */
    static List<P> params(byte[] b) {
        List<P> out = new ArrayList<>();
        int[] q = queryRange(b);
        if (q != null) urlEncoded(b, q[0] + 1, q[1], HttpParameterType.URL, out);
        List<H> hs = headers(b);
        for (H h : hs) if (h.name.equalsIgnoreCase("Cookie")) cookies(b, h.valueStart, h.end, out);
        int bo = bodyOffset(b);
        String ct = contentTypeLine(b, hs);
        switch (bodyKind(b, ct, bo)) {
            case URL_ENCODED: urlEncoded(b, bo, b.length, HttpParameterType.BODY, out); break;
            case MULTIPART: multipart(b, bo, b.length, ct, out); break;
            case XML: xml(b, bo, b.length, out); break;
            case JSON: new Json(b, bo, b.length, out).run(); break;
            default: break;
        }
        return out;
    }

    private static boolean ctl(byte c) { return c < 32 && c >= 0; }

    /** The URL-encoded tokenizer (burp.Zhjs.Zp, URL_ENCODED). */
    static void urlEncoded(byte[] b, int start, int end, HttpParameterType type, List<P> out) {
        int i = start;
        while (i < end) {
            int ns = i, eq = -1, vs = -1, ve = -1;
            boolean amp = false;
            while (i < end) {
                if (ns == i && (b[i] == '\n' || b[i] == '\r')) { ns++; i++; continue; }
                if (b[i] == '=') { eq = i; break; }
                if (b[i] == '&') { amp = true; eq = i; vs = i; ve = i; break; }
                if (ctl(b[i])) break;
                i++;
            }
            if (eq == -1) {
                eq = i; vs = i; ve = i;
            } else if (!amp) {
                vs = i + 1;
                ve = -1;
                while (i < end) {
                    if (b[i] == '&' || ctl(b[i])) { ve = i; break; }
                    i++;
                }
                if (ve == -1) ve = end;
            }
            if (eq > ns) out.add(new P(type, text(b, ns, eq), text(b, vs, ve), ns, eq, vs, ve));
            i = ve + 1;
        }
    }

    /** The cookie tokenizer (burp.Zhjs.Zp, COOKIES). */
    static void cookies(byte[] b, int start, int end, List<P> out) {
        int i = start;
        while (i < end) {
            int ns = i, eq = -1;
            while (i < end) {
                if (b[i] == '=') { eq = i; break; }
                if (ctl(b[i])) break;
                i++;
            }
            if (eq == -1 || eq == ns) return;
            int vs = i + 1, ve = -1;
            while (i < end) {
                if (b[i] == ';' || ctl(b[i])) { ve = i; break; }
                i++;
            }
            if (ve == -1) ve = end;
            out.add(new P(HttpParameterType.COOKIE, text(b, ns, eq), text(b, vs, ve), ns, eq, vs, ve));
            while (i < end && (b[i] <= 32 || b[i] == ';')) i++;
            if (i == end) return;
        }
    }

    static int indexOf(byte[] b, byte c, int from, int to) {
        for (int i = Math.max(0, from); i < to && i < b.length; i++) if (b[i] == c) return i;
        return -1;
    }

    static int indexOf(byte[] b, byte[] n, boolean caseSensitive, int from, int to) {
        outer:
        for (int i = Math.max(0, from); i + n.length <= to && i + n.length <= b.length; i++) {
            for (int k = 0; k < n.length; k++) {
                byte x = b[i + k], y = n[k];
                if (x != y && (caseSensitive || Character.toLowerCase((char) (x & 0xff)) != Character.toLowerCase((char) (y & 0xff)))) continue outer;
            }
            return i;
        }
        return -1;
    }

    /** The boundary out of what follows "boundary=": a quoted one without
     *  its quotes, either without the parameters behind it. */
    private static String boundary(String rest) {
        rest = rest.trim();
        if (rest.startsWith("\"")) {
            int close = rest.indexOf('"', 1);
            return close < 0 ? rest.substring(1) : rest.substring(1, close);
        }
        int next = rest.indexOf(';');
        return (next < 0 ? rest : rest.substring(0, next)).trim();
    }

    /** The multipart tokenizer (burp.Zhjs.Zp, MULTIPART). */
    static void multipart(byte[] b, int start, int end, String ct, List<P> out) {
        int bi = ct.indexOf("boundary=");
        if (bi == -1) return;
        byte[] boundary = boundary(ct.substring(bi + 9)).getBytes(L1);
        byte[] nameTag = "name=\"".getBytes(L1), fileTag = "filename=\"".getBytes(L1);
        int i = start;
        while (i < end) {
            i = indexOf(b, nameTag, false, i, end);
            if (i == -1) return;
            int ns = i + 6;
            int ne = indexOf(b, (byte) '"', ns, end);
            if (ne == -1) return;
            i = ne + 1;
            int eol = indexOf(b, (byte) '\n', ns, end);
            if (eol > 0) {
                int f = indexOf(b, fileTag, false, i, eol);
                if (f > 0) {
                    f += 10;
                    int fe = indexOf(b, (byte) '"', f, eol);
                    if (fe > 0) out.add(new P(HttpParameterType.MULTIPART_ATTRIBUTE, "filename", text(b, f, fe), f - 10, f - 2, f, fe));
                }
            }
            boolean blank = false;
            while (i < end) {
                if (b[i] >= 32) blank = false;
                if (b[i] == '\n') {
                    if (blank) break;
                    blank = true;
                }
                i++;
            }
            if (i >= end) return;
            i++;
            int vs = i;
            i = indexOf(b, boundary, true, i, end);
            if (i == -1 || i > end) i = end;
            while (i - 1 > vs && b[i - 1] != '\n' && b[i - 1] != '\r') i--;
            if (i - 1 > vs && b[i - 1] == '\n') i--;
            if (i - 1 >= vs && b[i - 1] == '\r') i--;
            out.add(new P(HttpParameterType.BODY, text(b, ns, ne), text(b, vs, i), ns, ne, vs, i));
        }
    }

    /** The XML parameters (burp.Zhjs.Zp, XML over burp.Zxul's tokens):
     *  every attribute of a start tag, the text of an element whose text is
     *  not blank, and an empty element written as a start and end tag. */
    static void xml(byte[] b, int start, int end, List<P> out) {
        String tag = null;
        int prev = -1;
        int i = start;
        while (i < end) {
            int type, ts = i, te;
            if (b[i] == '<') {
                int gt = indexOf(b, (byte) '>', i + 1, end);
                te = gt < 0 ? end : gt + 1;
                if (i + 1 < end && (b[i + 1] == '!' || b[i + 1] == '?')) {
                    if (i + 3 < end && b[i + 1] == '!' && b[i + 2] == '-' && b[i + 3] == '-') {
                        int c = indexOf(b, "-->".getBytes(L1), true, i + 4, end);
                        te = c < 0 ? end : c + 3;
                    } else if (i + 8 < end && text(b, i, i + 9).equals("<![CDATA[")) {
                        int c = indexOf(b, "]]>".getBytes(L1), true, i + 9, end);
                        te = c < 0 ? end : c + 3;
                    }
                    type = 2;
                } else if (i + 1 < end && b[i + 1] == '/') {
                    type = 1;
                } else {
                    int ce = gt < 0 ? end : gt;
                    boolean self = ce > i && b[ce - 1] == '/';
                    type = self ? 4 : 0;
                    int n = i + 1;
                    while (n < ce && b[n] > 32 && b[n] != '/' && b[n] != '>') n++;
                    tag = text(b, i + 1, n);
                    attributes(b, n, self ? ce - 1 : ce, out);
                }
            } else {
                int lt = indexOf(b, (byte) '<', i, end);
                te = lt < 0 ? end : lt;
                type = 3;
                String t = text(b, ts, te);
                if (!t.trim().isEmpty()) out.add(new P(HttpParameterType.XML, tag == null ? "" : tag, t, -1, -1, ts, te));
            }
            if (type == 1 && prev == 0) out.add(new P(HttpParameterType.XML, tag == null ? "" : tag, "", -1, -1, ts, ts));
            prev = type;
            i = te;
        }
    }

    private static void attributes(byte[] b, int i, int end, List<P> out) {
        while (i < end) {
            while (i < end && b[i] <= 32 && b[i] >= 0) i++;
            int ns = i;
            while (i < end && b[i] != '=' && !(b[i] <= 32 && b[i] >= 0)) i++;
            int ne = i;
            while (i < end && b[i] <= 32 && b[i] >= 0) i++;
            if (i >= end || b[i] != '=' || ne == ns) { i++; continue; }
            i++;
            while (i < end && b[i] <= 32 && b[i] >= 0) i++;
            if (i >= end) return;
            byte q = b[i];
            int vs, ve;
            if (q == '"' || q == '\'') {
                vs = i + 1;
                ve = indexOf(b, q, vs, end);
                if (ve < 0) return;
                i = ve + 1;
            } else {
                vs = i;
                while (i < end && !(b[i] <= 32 && b[i] >= 0)) i++;
                ve = i;
            }
            out.add(new P(HttpParameterType.XML_ATTRIBUTE, text(b, ns, ne), text(b, vs, ve), ns, ne, vs, ve));
        }
    }

    /** The JSON parameters (burp.Zcyy): every scalar member or array
     *  element, named by its member key (array elements share their key;
     *  elements outside any member are unnamed, at 0..0). A string's value
     *  is its raw text between the quotes. Malformed input keeps what was
     *  found before the error. */
    static final class Json {
        final byte[] b; final int end; final List<P> out; int i;
        Json(byte[] b, int start, int end, List<P> out) { this.b = b; this.i = start; this.end = end; this.out = out; }

        void run() {
            try {
                ws();
                // Only an object or array at the top yields parameters.
                if (i < end && (b[i] == '{' || b[i] == '[')) value("", 0, 0);
            } catch (RuntimeException | StackOverflowError malformed) {
                // Burp keeps the parameters found before the error. A body
                // nested too deeply to walk ends the same way.
            }
        }

        void ws() { while (i < end && b[i] <= 32 && b[i] >= 0) i++; }

        void value(String name, int ns, int ne) {
            ws();
            if (i >= end) throw new IllegalStateException();
            byte c = b[i];
            if (c == '{') { i++; object(); return; }
            if (c == '[') { i++; array(name, ns, ne); return; }
            int vs, ve;
            if (c == '"') {
                vs = i + 1;
                ve = stringEnd(vs);
                i = ve + 1;
            } else {
                vs = i;
                while (i < end && b[i] != ',' && b[i] != '}' && b[i] != ']' && !(b[i] <= 32 && b[i] >= 0)) i++;
                ve = i;
                if (ve == vs) throw new IllegalStateException();
            }
            out.add(new P(HttpParameterType.JSON, name, text(b, vs, ve), ns, ne, vs, ve));
        }

        int stringEnd(int from) {
            int j = from;
            while (j < end && b[j] != '"') j += b[j] == '\\' ? 2 : 1;
            if (j >= end) throw new IllegalStateException();
            return j;
        }

        void object() {
            ws();
            if (i < end && b[i] == '}') { i++; return; }
            while (true) {
                ws();
                if (i >= end || b[i] != '"') throw new IllegalStateException();
                int ns = i + 1, ne = stringEnd(ns);
                i = ne + 1;
                ws();
                if (i >= end || b[i] != ':') throw new IllegalStateException();
                i++;
                value(text(b, ns, ne), ns, ne);
                ws();
                if (i < end && b[i] == ',') { i++; continue; }
                if (i < end && b[i] == '}') { i++; return; }
                throw new IllegalStateException();
            }
        }

        void array(String name, int ns, int ne) {
            ws();
            if (i < end && b[i] == ']') { i++; return; }
            while (true) {
                value(name, ns, ne);
                ws();
                if (i < end && b[i] == ',') { i++; continue; }
                if (i < end && b[i] == ']') { i++; return; }
                throw new IllegalStateException();
            }
        }
    }

    // ------------------------------------------------------------ request edits

    static byte[] fixContentLength(byte[] b) {
        List<H> hs = headers(b);
        H cl = header(hs, "Content-Length");
        if (cl == null) return b;
        return splice(b, cl.valueStart, cl.end, String.valueOf(b.length - bodyOffset(b)));
    }

    /** Insert a header line after the last header. */
    static byte[] addHeader(byte[] b, String name, String value) {
        if (b.length == 0) throw new ArrayIndexOutOfBoundsException(-1);
        int bo = bodyOffset(b);
        if (bo >= 2 && b[bo - 1] == '\n' && b[bo - 2] == '\r' && bo >= 4 && b[bo - 3] == '\n') return splice(b, bo - 2, bo - 2, name + ": " + value + "\r\n");
        if (bo >= 2 && b[bo - 1] == '\n' && b[bo - 2] == '\n') return splice(b, bo - 1, bo - 1, name + ": " + value + "\n");
        return splice(b, bo, bo, "\r\n" + name + ": " + value);
    }

    static H headerExact(List<H> hs, String name) {
        for (H h : hs) if (h.name.equals(name)) return h;
        return null;
    }

    /** Response header edits match the name exactly (Burp leaves
     *  "content-type" alone in a response with "Content-Type"). */
    static byte[] setHeaderExact(byte[] b, String name, String value) {
        H h = headerExact(headers(b), name);
        return h == null ? b : splice(b, h.start, h.end, name + ": " + value);
    }

    static byte[] removeHeaderExact(byte[] b, String name) {
        H h = headerExact(headers(b), name);
        return h == null ? b : splice(b, h.start, h.next, "");
    }

    static byte[] setHeader(byte[] b, String name, String value, boolean add) {
        H h = header(headers(b), name);
        if (h != null) return splice(b, h.start, h.end, name + ": " + value);
        return add ? addHeader(b, name, value) : b;
    }

    static byte[] removeHeader(byte[] b, String name) {
        H h = header(headers(b), name);
        return h == null ? b : splice(b, h.start, h.next, "");
    }

    /** withBody: the new body, Content-Length updated or (for a body that
     *  is not empty) added. */
    static byte[] setBody(byte[] b, byte[] body) {
        int bo = bodyOffset(b);
        byte[] head = java.util.Arrays.copyOf(b, bo);
        byte[] out = new byte[bo + body.length];
        System.arraycopy(head, 0, out, 0, bo);
        System.arraycopy(body, 0, out, bo, body.length);
        if (header(headers(out), "Content-Length") != null) return fixContentLength(out);
        if (body.length > 0) return fixContentLengthAdd(out);
        return out;
    }

    private static byte[] fixContentLengthAdd(byte[] b) {
        int len = b.length - bodyOffset(b);
        return addHeader(b, "Content-Length", String.valueOf(len));
    }

    static String joined(List<P> ps) {
        StringBuilder s = new StringBuilder();
        for (P p : ps) s.append(s.length() > 0 ? "&" : "").append(p.name).append('=').append(p.value);
        return s.toString();
    }

    // ------------------------------------------------------------ parameter edits

    private static String pair(String n, String v) { return n + "=" + v; }

    /** withAddedParameters, one parameter (burp.Zw2_.Zv). */
    static byte[] addParam(byte[] b, HttpParameterType t, String n, String v) {
        switch (t) {
            case URL: {
                int[] q = queryRange(b);
                if (q != null) return splice(b, q[1], q[1], (q[1] - q[0] > 1 ? "&" : "") + pair(n, v));
                Line l = new Line(b);
                int at = l.targetEnd;
                for (int i = l.targetStart; i < l.targetEnd; i++) if (b[i] == '#') { at = i; break; }
                return splice(b, at, at, "?" + pair(n, v));
            }
            case BODY: {
                List<H> hs = headers(b);
                int bo = bodyOffset(b);
                String ct = contentTypeLine(b, hs);
                Kind k = bodyKind(b, ct, bo);
                if (k == Kind.MULTIPART) {
                    int bi = ct.indexOf("boundary=");
                    if (bi < 0) return b;
                    String boundary = ct.substring(bi + 9).trim();
                    int last = -1, from = bo;
                    byte[] delim = ("--" + boundary).getBytes(L1);
                    for (int f; (f = indexOf(b, delim, true, from, b.length)) >= 0; from = f + 1) last = f;
                    if (last < 0) return b;
                    return splice(b, last, last, "--" + boundary + "\r\nContent-Disposition: form-data; name=\"" + n + "\"\r\n\r\n" + v + "\r\n");
                }
                if (k != Kind.URL_ENCODED && k != Kind.NONE) return b;
                if (bo == b.length) {
                    byte[] out = ct == null ? addHeader(b, "Content-Type", "application/x-www-form-urlencoded") : b;
                    return setBody(out, pair(n, v).getBytes(L1));
                }
                return splice(b, b.length, b.length, "&" + pair(n, v));
            }
            case COOKIE: {
                H c = header(headers(b), "Cookie");
                if (c == null) return addHeader(b, "Cookie", pair(n, v));
                return splice(b, c.end, c.end, (c.end > c.valueStart ? "; " : "") + pair(n, v));
            }
            case JSON: {
                int bo = bodyOffset(b);
                if (bodyKind(b, contentTypeLine(b, headers(b)), bo) != Kind.JSON) return b;
                int e = b.length - 1;
                while (e > bo && b[e] <= 32 && b[e] >= 0) e--;
                if (e < bo || b[e] != '}') return b;
                int s = e - 1;
                while (s > bo && b[s] <= 32 && b[s] >= 0) s--;
                boolean empty = b[s] == '{';
                return splice(b, e, e, (empty ? "" : ",") + "\"" + n + "\":\"" + v + "\"");
            }
            default:
                throw new UnsupportedOperationException();
        }
    }

    static P find(byte[] b, HttpParameterType t, String n) {
        for (P p : params(b)) if (p.type == t && p.name.equals(n)) return p;
        return null;
    }

    /** withUpdatedParameters, one parameter: the first of that name and
     *  type gets the new value as given (not encoded). */
    static byte[] updateParam(byte[] b, HttpParameterType t, String n, String v) {
        if (t == HttpParameterType.XML || t == HttpParameterType.XML_ATTRIBUTE) throw new UnsupportedOperationException();
        P p = find(b, t, n);
        return p == null ? b : splice(b, p.vs, p.ve, v);
    }

    /** withRemovedParameters, one parameter: the first of that name and
     *  type, with the separator after it (or before it, for the last). */
    static byte[] removeParam(byte[] b, HttpParameterType t, String n) {
        P p = find(b, t, n);
        if (p == null) return b;
        return removeAt(b, p);
    }

    static byte[] removeAt(byte[] b, P p) {
        int s = p.ns, e = p.ve;
        if (p.type == HttpParameterType.COOKIE) {
            int le = e;
            while (le < b.length && b[le] != '\r' && b[le] != '\n') le++;
            int k = e;
            while (k < le && (b[k] == ';' || b[k] == ' ')) k++;
            if (k > e && k < le) e = k;
            else while (s > 0 && (b[s - 1] == ' ' || b[s - 1] == ';')) s--;
            return splice(b, s, e, "");
        }
        if (p.type == HttpParameterType.URL || p.type == HttpParameterType.BODY) {
            if (e < b.length && b[e] == '&') e++;
            else if (s > 0 && b[s - 1] == '&') s--;
            byte[] out = splice(b, s, e, "");
            if (p.type == HttpParameterType.URL) {
                int[] q = queryRange(out);
                if (q != null && q[1] - q[0] == 1) out = splice(out, q[0], q[1], "");
            }
            return out;
        }
        return splice(b, s, e, "");
    }

    /** HttpTransformation.TOGGLE_METHOD: a POST's form parameters move to
     *  the query of a GET; any other request becomes a POST whose form body
     *  holds its URL parameters. */
    static byte[] toggle(byte[] b) {
        Line l = new Line(b);
        String method = text(b, 0, l.methodEnd);
        List<P> ps = params(b);
        if (method.equals("POST")) {
            List<P> body = new ArrayList<>();
            for (P p : ps) if (p.type == HttpParameterType.BODY) body.add(p);
            byte[] out = splice(b, 0, l.methodEnd, "GET");
            out = java.util.Arrays.copyOf(out, bodyOffset(out));
            out = removeHeader(removeHeader(out, "Content-Type"), "Content-Length");
            if (!body.isEmpty()) {
                int[] q = queryRange(out);
                String j = joined(body);
                if (q != null) out = splice(out, q[1], q[1], (q[1] - q[0] > 1 ? "&" : "") + j);
                else {
                    Line nl = new Line(out);
                    out = splice(out, nl.targetEnd, nl.targetEnd, "?" + j);
                }
            }
            return out;
        }
        List<P> url = new ArrayList<>();
        for (P p : ps) if (p.type == HttpParameterType.URL) url.add(p);
        byte[] out = b;
        for (int i = url.size() - 1; i >= 0; i--) out = removeAt(out, url.get(i));
        out = splice(out, 0, new Line(out).methodEnd, "POST");
        out = setHeader(out, "Content-Type", "application/x-www-form-urlencoded", true);
        byte[] body = joined(url).getBytes(L1);
        int bo = bodyOffset(out);
        byte[] head = java.util.Arrays.copyOf(out, bo);
        byte[] nb = new byte[bo + body.length];
        System.arraycopy(head, 0, nb, 0, bo);
        System.arraycopy(body, 0, nb, bo, body.length);
        return header(headers(nb), "Content-Length") != null ? fixContentLength(nb) : fixContentLengthAdd(nb);
    }

    // ------------------------------------------------------------ responses

    /** A status line split the way Burp keeps it: the version, status and
     *  reason texts (null when missing). The reason runs to the first CRLF,
     *  or, in a message with LF line ends, up to the byte before the body. */
    static final class Status {
        final String version, status, reason;
        final int lineEnd;
        Status(byte[] b) {
            int nl = firstLineEnd(b);
            int s1 = indexOf(b, (byte) ' ', 0, nl);
            lineEnd = nl;
            // No version before a space: Burp reads no status line at all.
            if (s1 <= 0) { version = null; status = null; reason = null; return; }
            version = text(b, 0, s1);
            int s2 = indexOf(b, (byte) ' ', s1 + 1, nl);
            String code = text(b, s1 + 1, s2 < 0 ? nl : s2);
            if (code.isEmpty()) { status = null; reason = null; return; }
            status = code;
            if (s2 < 0) { reason = null; return; }
            int bo = bodyOffset(b);
            int crlf = -1;
            for (int i = 0; i + 1 < b.length; i++) if (b[i] == '\r' && b[i + 1] == '\n') { crlf = i; break; }
            int le = crlf >= 0 ? crlf : Math.max(0, bo - 1);
            reason = text(b, s2 + 1, Math.max(s2 + 1, le));
        }

        short code() {
            try { return status == null ? 0 : Short.parseShort(status.trim()); } catch (NumberFormatException e) { return 0; }
        }
    }

    /** A new status line from (possibly edited) parts: Burp joins them with
     *  spaces, null parts as empty text, and keeps the rest of the message
     *  (the text "null" when there was none). */
    static byte[] statusLine(byte[] b, String version, String status, String reason) {
        String line = (version == null ? "" : version) + " " + (status == null ? "" : status) + " " + (reason == null ? "" : reason);
        if (b.length == 0) return (line + "\r\nnull").getBytes(L1);
        int nl = firstLineEnd(b);
        return splice(b, 0, nl, line);
    }

    /** Burp's stated MIME type of a Content-Type value (burp.Zh63.Zh). */
    static short statedMime(String ct) {
        if (ct == null) return 0;
        String l = ct.toLowerCase(Locale.ENGLISH);
        if (l.contains("html") && !l.contains("application/vnd")) return 256;
        if (l.contains("json")) return 260;
        if (l.contains("yaml") || l.contains("yml")) return 263;
        if (l.contains("text/event-stream")) return 264;
        if (l.contains("script")) return 259;
        if (l.contains("text/css")) return 258;
        if (l.contains("image")) {
            if (l.contains("jpeg")) return 513;
            if (l.contains("png")) return 515;
            if (l.contains("gif")) return 514;
            if (l.contains("bmp")) return 516;
            if (l.contains("tiff")) return 517;
            if (l.contains("svg")) return 518;
            return 512;
        }
        if (l.contains("text/plain")) return 257;
        if (l.contains("xml")) return 262;
        if (l.contains("text/rtf")) return 261;
        if (l.contains("sound") || l.contains("audio")) return 768;
        if (l.contains("video") || l.contains("application/ogg")) return 769;
        if (l.contains("application/x-shockwave-flash")) return 1026;
        if (l.contains("application/font") || l.startsWith("font/")) {
            if (l.contains("woff2")) return 1537;
            if (l.contains("woff")) return 1536;
        }
        if (l.contains("application")) return 1025;
        return 1;
    }

    /** The stated MIME code over every Content-Type header (the last one
     *  Burp recognises wins). */
    static short statedMime(byte[] b) {
        short code = 0;
        for (H h : headers(b)) {
            String line = text(b, h.start, h.end);
            if (line.toLowerCase(Locale.ENGLISH).startsWith("content-type:")) {
                short c = statedMime(line.substring(13).strip());
                if (c != 0) code = c;
            }
        }
        return code;
    }

    /** Montoya's MimeType name for a Burp MIME code (burp.Zci2.Zn). */
    static String mimeName(short code) {
        switch (code) {
            case 0: return "NONE";
            case 256: return "HTML";
            case 257: return "PLAIN_TEXT";
            case 258: return "CSS";
            case 259: return "SCRIPT";
            case 260: return "JSON";
            case 261: return "RTF";
            case 262: return "XML";
            case 263: return "YAML";
            case 512: return "IMAGE_UNKNOWN";
            case 513: return "IMAGE_JPEG";
            case 514: return "IMAGE_GIF";
            case 515: return "IMAGE_PNG";
            case 516: return "IMAGE_BMP";
            case 517: return "IMAGE_TIFF";
            case 518: return "IMAGE_SVG_XML";
            case 768: return "SOUND";
            case 769: return "VIDEO";
            case 1025: return "APPLICATION_UNKNOWN";
            case 1026: return "APPLICATION_FLASH";
            case 1536: return "FONT_WOFF";
            case 1537: return "FONT_WOFF2";
            default: return "UNRECOGNIZED";
        }
    }

    /** A Set-Cookie header as Burp reads it: name and value up to the
     *  first ';', then Path and an Expires date (Max-Age is not read). */
    static final class SetCookie {
        final String name, value, path;
        final java.time.ZonedDateTime expires;
        SetCookie(String name, String value, String path, java.time.ZonedDateTime expires) {
            this.name = name; this.value = value; this.path = path; this.expires = expires;
        }
    }

    static List<SetCookie> setCookies(byte[] b) {
        List<SetCookie> out = new ArrayList<>();
        for (H h : headers(b)) {
            if (!h.name.equalsIgnoreCase("Set-Cookie")) continue;
            String[] parts = h.value.split(";");
            // Nothing but semicolons.
            if (parts.length == 0) continue;
            String first = parts[0].trim();
            int eq = first.indexOf('=');
            String name = eq < 0 ? first : first.substring(0, eq).trim();
            String value = eq < 0 ? "" : first.substring(eq + 1).trim();
            String path = null;
            java.time.ZonedDateTime exp = null;
            for (int i = 1; i < parts.length; i++) {
                String a = parts[i].trim();
                int e = a.indexOf('=');
                String k = (e < 0 ? a : a.substring(0, e)).trim().toLowerCase(Locale.ROOT);
                String v = e < 0 ? "" : a.substring(e + 1).trim();
                if (k.equals("path")) path = v;
                else if (k.equals("expires")) {
                    try {
                        exp = java.time.ZonedDateTime.parse(v, java.time.format.DateTimeFormatter.RFC_1123_DATE_TIME);
                    } catch (RuntimeException bad) {
                        exp = null;
                    }
                }
            }
            out.add(new SetCookie(name, value, path, exp));
        }
        return out;
    }

    // ------------------------------------------------------------ inferred MIME

    /** burp.Zh63: the inferred MIME type is the sniffed one, except that a
     *  stated text type (plain, script, CSS) wins over a sniffed text type. */
    static short inferredMime(byte[] b, int bo, short stated) {
        short sniffed = MimeSniff.sniff(b, bo);
        if (!textish(stated)) return sniffed;
        return !textish(sniffed) ? sniffed : stated;
    }

    private static boolean textish(short c) { return c == 257 || c == 259 || c == 258; }
}
