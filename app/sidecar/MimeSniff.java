import java.util.List;
import java.util.Locale;

/** Burp's content sniffer for an HTTP body (clean-room port of the
 *  behaviour of burp.Zmby and the rules it runs), checked against Burp
 *  2026.7.1 on a corpus of bodies. Returns Burp's MIME code: 0 for an empty
 *  or blank body, 1 when nothing is recognised. */
final class MimeSniff {
    /** Out-of-range reads end the sniff with "unrecognised", as in Burp. */
    private static final class Out extends RuntimeException {
        Out() { super(null, null, false, false); }
    }

    private final byte[] b;
    private final int n;
    /** Control bytes counted, the count's limit, and the bytes sniffed. */
    private int controls, limit, length;
    private boolean commentsSeen, wordSeen;

    private MimeSniff(byte[] b) { this.b = b; this.n = b.length; }

    private byte at(int i) {
        if (i < 0 || i >= n) throw new Out();
        return b[i];
    }

    static short sniff(byte[] body, int offset) {
        if (Native.LOADED) {
            int code = Native.sniff(body, offset);
            if (code >= 0) return (short) code;
        }
        MimeSniff s = new MimeSniff(body);
        int[] pos = { offset };
        try {
            short r = s.start(pos);
            if (r != 1) return r;
            r = s.binary(pos[0]);
            if (r != 1) return r;
            r = s.textFirst(pos);
            if (r != 1) return r;
            return s.textSecond(pos[0]);
        } catch (RuntimeException e) {
            return 1;
        }
    }

    // ---- start: blank check, byte-order mark, control-byte count (burp.Zmb7)

    private short start(int[] pos) {
        if (n == pos[0]) return 0;
        length = n - pos[0];
        int bom = bom(pos[0]);
        if (bom > 0) pos[0] += bom;
        limit = 10 + n / 100;
        int c = 0;
        for (int i = pos[0]; i < n; i++) {
            byte x = b[i];
            if (x < 32 && x != 9 && x != 10 && x != 13) c++;
            if (c >= 10 + n / 100) break;
        }
        controls = c;
        return 1;
    }

    private int bom(int p) {
        if (prefix(p, new byte[] { -17, -69, -65 }, false)) return 3;
        if (prefix(p, new byte[] { -2, -1, 0, 0 }, false)) return 4;
        if (prefix(p, new byte[] { -1, -2, 0, 0 }, false)) return 4;
        if (prefix(p, new byte[] { -2, -1 }, false)) return 2;
        if (prefix(p, new byte[] { -1, -2 }, false)) return 2;
        return 0;
    }

    private boolean noControls() { return controls == 0; }
    private boolean fewControls() { return controls < limit; }
    private boolean someBinary() { return controls > 0 && length > 5; }

    // ---- byte helpers (burp.Zf46)

    /** The pattern at p; when not case-sensitive, the input byte is lower-cased. */
    private boolean prefix(int p, byte[] pat, boolean caseSensitive) {
        if (pat.length > n - p) return false;
        for (int k = 0; k < pat.length; k++) {
            byte x = b[p + k];
            if (!caseSensitive) x = lower(x);
            if (x != pat[k]) return false;
        }
        return true;
    }

    private static byte lower(byte x) { return x >= 'A' && x <= 'Z' ? (byte) (x + 32) : x; }

    private boolean exact(int p, byte[] pat) {
        for (int k = 0; k < pat.length; k++) if (at(p + k) != pat[k]) return false;
        return true;
    }

    /** First index of the pattern in [from, to), ignoring case if asked. */
    private int find(byte[] pat, boolean ignoreCase, int from, int to) {
        int end = Math.min(to, n);
        outer:
        for (int i = Math.max(from, 0); i + pat.length <= end; i++) {
            for (int k = 0; k < pat.length; k++) {
                byte x = b[i + k], y = pat[k];
                if (ignoreCase ? lower(x) != lower(y) : x != y) continue outer;
            }
            return i;
        }
        return -1;
    }

    private int indexOf(byte c, int from, int to) {
        int end = Math.min(to, n);
        for (int i = from; i < end; i++) if (b[i] == c) return i;
        return -1;
    }

    private static byte[] a(String s) { return s.getBytes(java.nio.charset.StandardCharsets.ISO_8859_1); }

    // ---- binary magic numbers (burp.Zwgu)

    private static final byte[][] MAGIC = { { -1, -40 }, a("GIF"), { -119, 'P', 'N', 'G' }, a("BM"), { 'I', 'I', 'B', 0 }, { 'M', 'M', 0, 'B' }, a("FWS"), a("CWS"), a("wOFF"), a("wOF2") };
    private static final short[] MAGIC_CODE = { 513, 514, 515, 516, 517, 517, 1026, 1026, 1536, 1537 };

    private short binary(int p) {
        if (!someBinary()) return 1;
        for (int k = 0; k < MAGIC.length; k++) {
            if (prefix(p, MAGIC[k], true)) {
                short c = MAGIC_CODE[k];
                if (c == 513 && !(n >= 2 && b[n - 2] == -1 && b[n - 1] == -39)) return 1;
                return c;
            }
        }
        return 1;
    }

    // ---- skippers

    /** Whitespace (any byte at or below space) from p. */
    private int ws(int p) {
        int k = 0;
        while (p + k < n && b[p + k] <= 32) k++;
        return k;
    }

    private int lineComment(int p) {
        if (p < n && b[p] == '/' && at(p + 1) == '/') {
            commentsSeen = true;
            int i = p + 2;
            while (i < n && b[i] != '\n') i++;
            return i - p;
        }
        return 0;
    }

    private int blockComment(int p) {
        if (p < n && b[p] == '/' && at(p + 1) == '*') {
            commentsSeen = true;
            int i = p + 2;
            while (i < n - 1 && (b[i] != '*' || b[i + 1] != '/')) i++;
            return i + 2 - p;
        }
        return 0;
    }

    private static final byte[] HC_OPEN = a("<!--"), HC_CLOSE = a("-->");

    private int htmlComment(int p) {
        if (n - p > 4 && exact(p, HC_OPEN)) {
            int e = find(HC_CLOSE, false, p + 4, n);
            if (e != -1) {
                e += 3;
                e += ws(e);
                if (e < n) return e - p - 1;
            }
            return 1;
        }
        return 0;
    }

    /** Comments (// and /* *\/) and whitespace (burp.Zps9). */
    private int skipComments(int p) {
        int i = p;
        while (i < n - 1) {
            i += lineComment(i);
            i += blockComment(i);
            if (i < n && b[i] > 32) break;
            if (i < n - 1) i++;
        }
        i += ws(i);
        return i - p;
    }

    private static final byte[] XML_DECL = a("<?xml");

    /** An XML declaration and the whitespace after it (burp.Zwjp). */
    private int xmlDecl(int p) {
        if (prefix(p, XML_DECL, false)) {
            int gt = indexOf((byte) '>', p, n);
            if (gt > 0) {
                int i = gt + 1;
                i += ws(i);
                return i - p;
            }
        }
        return 0;
    }

    // ---- first group (burp.Zxjd, first list)

    private short textFirst(int[] pos) {
        pos[0] += skipComments(pos[0]);
        short r;
        // Only comments and whitespace: script when there were comments.
        if (pos[0] == n && commentsSeen) return 259;
        if ((r = htmlCommentOnly(pos[0])) != 1) return r;
        if (pos[0] == n) return 0;
        if (n - pos[0] > 5 && exact(pos[0], a("{\\rtf"))) return 261;
        if (prefix(pos[0], XML_DECL, false) && !(find(a("<!doctype html"), true, pos[0], n) > 0)) return 262;
        pos[0] += xmlDecl(pos[0]);
        if ((r = doctypeHtml(pos[0])) != 1) return r;
        if ((r = doctypeXml(pos[0])) != 1) return r;
        if (prefix(pos[0], a("<html"), false) || prefix(pos[0], a("<head"), false)) return 256;
        if (prefix(pos[0], a("@import"), false)) return 258;
        if (prefix(pos[0], a("<cross-domain-policy>"), false)) return 262;
        return 1;
    }

    /** A body that is one HTML comment (after an optional XML declaration):
     *  XML with the declaration, HTML without (burp.Zenc). */
    private short htmlCommentOnly(int p) {
        int q = p + skipComments(p);
        q += xmlDecl(q);
        q += skipComments(q);
        if (!(q + 4 < n && exact(q, HC_OPEN))) return 1;
        int r = q + 1;
        if (!(r + 3 < n)) return 1;
        int e = find(HC_CLOSE, false, r, n);
        if (e < 0) return 1;
        int f = e + 3;
        if (f + skipComments(f) != n) return 1;
        int s = p + skipComments(p);
        return xmlDecl(s) > 0 ? (short) 262 : (short) 256;
    }

    private static final byte[] DOCTYPE = a("<!doctype"), HTML = a("html"), SYSTEM = a("SYSTEM"), PUBLIC = a("PUBLIC");

    private boolean doctypeAhead(int p) {
        int q = p + xmlDecl(p);
        q += skipComments(q);
        return prefix(q, DOCTYPE, false);
    }

    private int afterDoctype(int p) {
        int d = find(DOCTYPE, true, p, n);
        int q = d + DOCTYPE.length;
        return q + skipComments(q);
    }

    private boolean htmlAt(int p) { return find(HTML, true, p, p + HTML.length) >= 0; }

    private int afterWord(int p) {
        int i = p;
        while (i < n && b[i] > 32 && b[i] != '>') i++;
        return i + skipComments(i);
    }

    /** <!doctype html ...> or a PUBLIC doctype naming html (burp.Zrl2). */
    private short doctypeHtml(int p) {
        if (!doctypeAhead(p)) return 1;
        int q = afterDoctype(p);
        if (htmlAt(q)) return 256;
        int w = afterWord(q);
        if (find(PUBLIC, true, w, w + PUBLIC.length) >= 0) {
            int s = w + PUBLIC.length;
            s += skipComments(s);
            int quote = indexOf((byte) '"', s + 1, n);
            if (find(HTML, true, s, s + quote) >= 0) return 256;
        }
        return 1;
    }

    /** Another doctype with SYSTEM or PUBLIC: XML (burp.Zrlp). */
    private short doctypeXml(int p) {
        if (!doctypeAhead(p)) return 1;
        int q = afterDoctype(p);
        if (htmlAt(q)) return 1;
        int w = afterWord(q);
        if (find(SYSTEM, true, w, w + SYSTEM.length) >= 0 || find(PUBLIC, true, w, w + PUBLIC.length) >= 0) return 262;
        return 1;
    }

    // ---- second group (burp.Zxjd, second list), only with few control bytes

    private static final List<byte[]> HTML_TAGS = List.of(a("<html"), a("<head"), a("<title"), a("<body"), a("<div"), a("<img"), a("<meta"), a("<script"), a("<a href"), a("<font"), a("<table"));
    private static final java.util.Set<String> HTML_NAMES = java.util.Set.of("html", "script", "div", "head", "body", "span", "title", "a", "meta", "p", "link", "style", "img", "table", "form", "iframe", "frame", "frameset", "noframes", "input");

    private short textSecond(int p) {
        if (!fewControls()) return 1;
        short r;
        if ((r = scan(p)) != 1) return r;
        if (find(a("<rss"), true, p, n) >= 0) return 262;
        if ((r = singleElement(p)) != 1) return r;
        for (byte[] t : HTML_TAGS) if (find(t, true, p, n) >= 0) return 256;
        if (commentsSeen) return 259;
        if (noControls()) return 257;
        return 1;
    }

    private int commentsAt(int p) {
        int k = 0;
        k += lineComment(p + k);
        k += blockComment(p + k);
        k += htmlComment(p + k);
        return k;
    }

    /** Walk the text up to the first tag, looking for script, CSS or JSON
     *  at each position (burp.Zu7m). */
    private short scan(int start) {
        int p = start;
        while (p < n - 1) {
            int here = p;
            p += commentsAt(here);
            if (here < n && b[here] == '<' && at(here + 1) != '!') break;
            short r;
            if ((r = script(p)) != 1) return r;
            if (wordSeen) {
                int q = p + ws(p);
                if (q < n && b[q] == '{') return 258;
            }
            if ((r = json(p)) != 1) return r;
            byte c = at(here);
            if (!wordSeen && (Character.isLetter(c) || c == '*')) wordSeen = true;
            p++;
        }
        return 1;
    }

    private static final byte[][] SCRIPT_WORDS = { a("function"), a("document."), a("for "), a("var ") };

    private short script(int p) {
        if (n - p > 4 && exact(p, a("try"))) {
            int q = p + 3;
            q += ws(q);
            if (q < n && b[q] == '{') return 259;
        }
        for (byte[] w : SCRIPT_WORDS) if (prefix(p, w, true)) return 259;
        if (wordSeen) {
            int q = p + ws(p);
            if (q < n && (b[q] == '=' || b[q] == '(')) return 259;
        }
        return 1;
    }

    // ---- JSON (burp.Zhpj)

    private int skip(int p) { return p + wsAll(p); }

    /** Whitespace in the JSON checks: tab, LF, CR and space only. */
    private int wsAll(int p) {
        int k = 0;
        for (int i = p; i < n; i++) {
            byte x = b[i];
            if (x == 9 || x == 10 || x == 13 || x == 32) k++;
            else break;
        }
        return k;
    }

    private short json(int start) {
        int p = skip(start);
        if (!(p + 1 < n)) return 1;
        if (jsonObject(p)) return 260;
        return jsonArray(p);
    }

    private boolean jsonObject(int p) {
        if (at(skip(p)) != '{') return false;
        return objectKey(p + 1) || emptyObject(p + 1);
    }

    private boolean emptyObject(int p) {
        int q = skip(p);
        return q < n && b[q] == '}';
    }

    private boolean colonAt(int p) {
        int q = skip(p);
        return q < n && b[q] == ':';
    }

    private boolean quoteAt(int p) {
        int q = skip(p);
        return q < n && b[q] == '"' && at(q - 1) != '\\';
    }

    private boolean objectKey(int p) {
        int i = skip(p);
        while (i < n && (Character.isLetter(b[i]) || Character.isDigit(b[i]) || b[i] == '$')) i++;
        if (colonAt(i)) return true;
        int q = skip(p);
        if (!quoteAt(q)) return false;
        int j = skip(q + 1);
        while (j < n && !quoteAt(j)) j++;
        return colonAt(j + 1);
    }

    private short jsonArray(int p) {
        if (at(skip(p)) != '[') return 1;
        int[] cur = { skip(p + 1) };
        while (cur[0] < n) {
            int before = cur[0];
            if (!arrayStep(cur)) return 1;
            if (cur[0] == before) return at(skip(cur[0])) == ']' ? (short) 260 : (short) 1;
        }
        return 1;
    }

    /** One pass of the value skippers; false when the input ran out. */
    private boolean arrayStep(int[] cur) {
        // true / false
        if (prefix(cur[0], a("true"), true)) cur[0] += 4;
        if (prefix(cur[0], a("false"), true)) cur[0] += 5;
        if (skip(cur[0]) >= n) return false;
        // null
        if (prefix(cur[0], a("null"), true)) cur[0] += 4;
        if (skip(cur[0]) >= n) return false;
        // { ... }
        cur[0] += bracketed(cur[0], (byte) '{', (byte) '}');
        if (skip(cur[0]) >= n) return false;
        // [ ... ]
        cur[0] += bracketed(cur[0], (byte) '[', (byte) ']');
        if (skip(cur[0]) >= n) return false;
        // number
        cur[0] += number(cur[0]);
        if (skip(cur[0]) >= n) return false;
        // string
        cur[0] += string(cur[0]);
        if (skip(cur[0]) >= n) return false;
        // comma
        int q = cur[0] + wsAll(cur[0]);
        if (at(q) == ',') cur[0] += 1 + wsAll(cur[0] + 1);
        if (skip(cur[0]) >= n) return false;
        return true;
    }

    private int bracketed(int p, byte open, byte close) {
        if (at(p) == open && indexOf(close, p + 1, n) != -1) {
            int len = indexOf(close, p + 1, n) - p + 1;
            return len + wsAll(p + len);
        }
        return 0;
    }

    private int string(int p) {
        if (at(p) == '"') {
            int e = unescapedQuote(p + 1);
            if (e != -1) {
                int len = e - p + 1;
                return len + wsAll(p + len);
            }
        }
        return 0;
    }

    private int unescapedQuote(int from) {
        int e = indexOf((byte) '"', from, n);
        while (e > 0 && b[e - 1] == '\\') e = indexOf((byte) '"', e + 1, n);
        return e;
    }

    private int number(int p) {
        boolean neg = at(p) == '-';
        int[] q = { p };
        if (!numberRun(q, neg)) return 0;
        int len = q[0] - p;
        return len + wsAll(p + len);
    }

    private boolean numberRun(int[] q, boolean neg) {
        if (neg) q[0]++;
        while (q[0] < n) {
            int c = q[0];
            if (Character.isDigit(b[c])) { q[0]++; continue; }
            boolean started = neg ? q[0] > 1 : q[0] > 0;
            if (started && q[0] < n && b[c] == '.') { q[0]++; continue; }
            if (started && q[0] < n && c + 1 < n && (b[c] == 'E' || b[c] == 'e') && (b[c + 1] == '+' || b[c + 1] == '-')) { q[0] += 2; continue; }
            boolean ok = (neg ? q[0] > 1 : q[0] > 0) && q[0] < n;
            if (!ok) return false;
            int r = q[0] + wsAll(q[0]);
            return r < n && (b[r] == ',' || b[r] == ']');
        }
        return false;
    }

    // ---- a single element (burp.Zh16)

    private short singleElement(int p) {
        int s = p;
        while (s < n && b[s] <= 32) s++;
        int e = n - 1;
        while (e > s && b[e] <= 32) e--;
        if (!(s < n && e < n && e >= 0 && b[s] == '<' && b[e] == '>')) return 1;
        s++;
        int gt = indexOf((byte) '>', s, e + 1);
        if (gt == e && at(e - 1) == '/') return 262;
        int nameEnd = s;
        while (nameEnd < e && b[nameEnd] != '>' && b[nameEnd] != ' ') nameEnd++;
        int slash = e;
        while (slash > nameEnd && b[slash] != '/') slash--;
        if (b[slash] != '/') return 1;
        slash++;
        if (nameEnd - s == 0 || nameEnd - s != e - slash) return 1;
        for (int k = 0; k < nameEnd - s; k++) if (b[s + k] != b[slash + k]) return 1;
        String name = new String(b, s, nameEnd - s, java.nio.charset.StandardCharsets.ISO_8859_1).toLowerCase(Locale.ROOT);
        return HTML_NAMES.contains(name) ? (short) 256 : (short) 262;
    }
}
