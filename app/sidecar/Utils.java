// Utils.java: MontoyaApi.utilities() in plain Java: Base64, URL, HTML,
// byte, number, random, compression (gzip, deflate), crypto (the digests
// the JDK has), string and JSON (dotted / indexed paths). Brotli,
// digests the JDK lacks are not supported. shellUtils runs commands as Burp's
// does (Shell); rankingUtils ranks as Burp's ANOMALY ranking (Ranking).

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.utilities.Base64DecodingOptions;
import burp.api.montoya.utilities.Base64EncodingOptions;
import burp.api.montoya.utilities.CompressionType;
import burp.api.montoya.utilities.DigestAlgorithm;
import burp.api.montoya.utilities.HtmlEncoding;
import burp.api.montoya.utilities.Utilities;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.zip.GZIPInputStream;
import java.util.zip.GZIPOutputStream;

final class Utils {
    private Utils() {}

    static final java.nio.charset.Charset L1 = StandardCharsets.ISO_8859_1;

    private static byte[] bytes(Object o) {
        return o instanceof ByteArray b ? b.getBytes() : o instanceof byte[] b ? b : Messages.lowBytes(String.valueOf(o));
    }

    private static boolean has(Object[] a, Object option) {
        for (Object o : Messages.many(new Object[] { a.length > 1 ? a[1] : new Object[0] })) if (o == option) return true;
        return false;
    }

    static Utilities utilities() {
        return Api.obj()
                .on("base64Utils", a -> base64())
                .on("urlUtils", a -> url())
                .on("htmlUtils", a -> html())
                .on("byteUtils", a -> byteUtils())
                .on("numberUtils", a -> numbers())
                .on("randomUtils", a -> random())
                .on("compressionUtils", a -> compression())
                .on("cryptoUtils", a -> crypto())
                .on("stringUtils", a -> strings())
                .on("jsonUtils", a -> Json.utils())
                .on("rankingUtils", a -> Ranking.utils())
                .on("shellUtils", a -> Shell.utils())
                .as(Utilities.class);
    }

    static burp.api.montoya.utilities.Base64Utils base64() {
        Api.Impl enc = a -> {
            Base64.Encoder e = has(a, Base64EncodingOptions.URL) ? Base64.getUrlEncoder() : Base64.getEncoder();
            if (has(a, Base64EncodingOptions.NO_PADDING)) e = e.withoutPadding();
            return e.encodeToString(bytes(a[0]));
        };
        return Api.obj()
                .on("encode", a -> Messages.bytes(((String) enc.call(a)).getBytes(L1)))
                .on("encodeToString", enc)
                // burp.Zb3m: the JDK's strict decoder, the URL one only when asked.
                .on("decode", a -> Messages.bytes((has(a, Base64DecodingOptions.URL) ? Base64.getUrlDecoder() : Base64.getDecoder()).decode(bytes(a[0]))))
                .as(burp.api.montoya.utilities.Base64Utils.class);
    }

    static burp.api.montoya.utilities.URLUtils url() {
        return Api.obj()
                .on("encode", a -> a[0] instanceof ByteArray b ? Messages.bytes(URLEncoder.encode(new String(b.getBytes(), L1), L1).getBytes(L1))
                        : URLEncoder.encode((String) a[0], StandardCharsets.UTF_8))
                .on("decode", a -> a[0] instanceof ByteArray b ? Messages.bytes(URLDecoder.decode(new String(b.getBytes(), L1), L1).getBytes(L1))
                        : URLDecoder.decode((String) a[0], StandardCharsets.UTF_8))
                .as(burp.api.montoya.utilities.URLUtils.class);
    }

    /** The five characters Burp names in every encoding (burp.Zgjf over
     *  net.portswigger.Zam); every other character is its low byte. */
    private static String htmlName(char c) {
        return switch (c) {
            case '"' -> "&quot;";
            case '\'' -> "&apos;";
            case '<' -> "&lt;";
            case '>' -> "&gt;";
            case '&' -> "&amp;";
            default -> null;
        };
    }

    /** The named entities Burp's decoder knows, looked up in lower case: the
     *  HTML 4 Latin-1 set plus apos, with nbsp as a plain space. Extracted
     *  from Burp 2026.7.1 by decoding every HTML 5 entity name in upper, lower
     *  and mixed case (qa/burp-captures-2026-12-09/montoya-utils). */
    private static final java.util.Map<String, Character> HTML_ENTITIES = new java.util.HashMap<>();
    static {
        String t = "aacute=e1 acirc=e2 acute=b4 aelig=e6 agrave=e0 amp=26 apos=27 aring=e5 atilde=e3 auml=e4 brvbar=a6 ccedil=e7 cedil=b8 cent=a2 copy=a9 curren=a4 deg=b0 divide=f7 eacute=e9 ecirc=ea egrave=e8 eth=f0 euml=eb frac12=bd frac14=bc frac34=be gt=3e iacute=ed icirc=ee iexcl=a1 igrave=ec iquest=bf iuml=ef laquo=ab lt=3c macr=af micro=b5 middot=b7 nbsp=20 not=ac ntilde=f1 oacute=f3 ocirc=f4 ograve=f2 ordf=aa ordm=ba oslash=f8 otilde=f5 ouml=f6 para=b6 plusmn=b1 pound=a3 quot=22 raquo=bb reg=ae sect=a7 shy=ad sup1=b9 sup2=b2 sup3=b3 szlig=df thorn=fe times=d7 uacute=fa ucirc=fb ugrave=f9 uml=a8 uuml=fc yacute=fd yen=a5 yuml=ff";
        for (String e : t.split(" ")) {
            int eq = e.indexOf('=');
            HTML_ENTITIES.put(e.substring(0, eq), (char) Integer.parseInt(e.substring(eq + 1), 16));
        }
    }

    /** One entity body (between '&' and ';') as Burp decodes it, or null. A
     *  numeric one keeps the low byte of its value; "&#;" is NUL. */
    private static Character htmlEntity(String body) {
        if (body.startsWith("#")) {
            boolean hex = body.length() > 1 && (body.charAt(1) == 'x' || body.charAt(1) == 'X');
            String digits = body.substring(hex ? 2 : 1);
            int radix = hex ? 16 : 10;
            int low = 0;
            for (char c : digits.toCharArray()) {
                if (c > 0x7f || Character.digit(c, radix) < 0) return null;
                low = low * radix + Character.digit(c, radix) & 0xff;
            }
            return (char) low;
        }
        return HTML_ENTITIES.get(body.toLowerCase(java.util.Locale.ROOT));
    }

    static burp.api.montoya.utilities.HtmlUtils html() {
        return Api.obj()
                .on("encode", a -> {
                    String s = (String) a[0];
                    if (s == null || s.isEmpty()) return s;
                    HtmlEncoding mode = a.length > 1 ? (HtmlEncoding) a[1] : HtmlEncoding.STANDARD;
                    StringBuilder b = new StringBuilder();
                    for (char c : s.toCharArray()) {
                        String named = htmlName(c);
                        switch (mode) {
                            case STANDARD -> b.append(named != null ? named : String.valueOf(c));
                            case ALL_CHARACTERS -> b.append(named != null ? named : "&#" + (c & 0xff) + ";");
                            case ALL_CHARACTERS_DECIMAL -> b.append("&#").append(c & 0xff).append(';');
                            case ALL_CHARACTERS_HEX -> b.append(String.format("&#x%02x;", c & 0xff));
                        }
                    }
                    return b.toString();
                })
                // net.portswigger.Zsh.Zy: entities are replaced in the UTF-8
                // bytes of the input, which come back as ISO-8859-1 text (so a
                // non-ASCII character returns as its UTF-8 bytes, as in Burp).
                .on("decode", a -> {
                    String s = (String) a[0];
                    if (s == null || s.isEmpty()) return s;
                    byte[] in = s.getBytes(StandardCharsets.UTF_8);
                    ByteArrayOutputStream out = new ByteArrayOutputStream(in.length);
                    for (int i = 0; i < in.length; i++) {
                        if (in[i] == '&') {
                            int end = -1;
                            for (int j = i + 1; j < in.length && in[j] != '&' && end < 0; j++) if (in[j] == ';') end = j;
                            Character c = end < 0 ? null : htmlEntity(new String(in, i + 1, end - i - 1, L1));
                            if (c != null) {
                                out.write((byte) c.charValue());
                                i = end;
                                continue;
                            }
                        }
                        out.write(in[i]);
                    }
                    return new String(out.toByteArray(), L1);
                })
                .as(burp.api.montoya.utilities.HtmlUtils.class);
    }

    static burp.api.montoya.utilities.ByteUtils byteUtils() {
        return Api.obj()
                .on("indexOf", a -> {
                    Object[] rest = java.util.Arrays.copyOfRange(a, 1, a.length);
                    if (rest[0] instanceof byte[] n) rest[0] = Messages.bytes(n);
                    return Messages.indexOf((byte[]) a[0], rest);
                })
                .on("countMatches", a -> {
                    Object[] rest = java.util.Arrays.copyOfRange(a, 1, a.length);
                    if (rest[0] instanceof byte[] n) rest[0] = Messages.bytes(n);
                    return Messages.countMatches((byte[]) a[0], rest);
                })
                .on("convertToString", a -> new String((byte[]) a[0], L1))
                .on("convertFromString", a -> Messages.lowBytes((String) a[0]))
                .as(burp.api.montoya.utilities.ByteUtils.class);
    }

    private static String number(String s) {
        if (s == null || s.isEmpty()) throw new IllegalArgumentException("Input cannot be empty: " + s);
        return s;
    }

    static burp.api.montoya.utilities.NumberUtils numbers() {
        Api.Obj o = Api.obj();
        String[] names = { "Binary", "Octal", "Decimal", "Hex" };
        int[] radix = { 2, 8, 10, 16 };
        for (int i = 0; i < 4; i++) {
            for (int j = 0; j < 4; j++) {
                if (i == j) continue;
                int from = radix[i], to = radix[j];
                // burp.Zp9t: a ByteArray is read as a signed two's-complement
                // number; a string is not trimmed, and null or "" is refused.
                o.on("convert" + names[i] + "To" + names[j], a -> {
                    if (a[0] instanceof ByteArray b) {
                        if (b.length() == 0) throw new IllegalArgumentException("Input cannot be empty");
                        return new BigInteger(b.getBytes()).toString(to);
                    }
                    return new BigInteger(number((String) a[0]), from).toString(to);
                });
            }
            int from = radix[i];
            o.on("convert" + names[i], a -> new BigInteger(number((String) a[0]), from).toString((Integer) a[1]));
        }
        return o.as(burp.api.montoya.utilities.NumberUtils.class);
    }

    static burp.api.montoya.utilities.RandomUtils random() {
        SecureRandom rnd = new SecureRandom();
        return Api.obj()
                .on("randomString", a -> {
                    int min = (Integer) a[0], max = a.length == 3 ? (Integer) a[1] : min;
                    Object set = a[a.length - 1];
                    StringBuilder chars = new StringBuilder();
                    if (set instanceof String s) chars.append(s);
                    else for (Object cs : Messages.many(new Object[] { set })) {
                        String n = String.valueOf(cs);
                        if (n.contains("UPPER")) chars.append("ABCDEFGHIJKLMNOPQRSTUVWXYZ");
                        else if (n.contains("LOWER")) chars.append("abcdefghijklmnopqrstuvwxyz");
                        else if (n.contains("DIGIT")) chars.append("0123456789");
                        else chars.append("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~");
                    }
                    if (chars.length() == 0) chars.append("abcdefghijklmnopqrstuvwxyz0123456789");
                    int len = min + (max > min ? rnd.nextInt(max - min + 1) : 0);
                    StringBuilder b = new StringBuilder();
                    for (int i = 0; i < len; i++) b.append(chars.charAt(rnd.nextInt(chars.length())));
                    return b.toString();
                })
                .as(burp.api.montoya.utilities.RandomUtils.class);
    }

    private static byte[] gunzip(byte[] in) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (GZIPInputStream z = new GZIPInputStream(new ByteArrayInputStream(in))) {
            byte[] buf = new byte[4096];
            for (int n; out.size() < 1 << 26 && (n = z.read(buf)) != -1; ) out.write(buf, 0, n); // at most 64 MB
        } catch (java.io.EOFException e) {
            return out.toByteArray();
        } catch (java.io.IOException e) {
            return in;
        }
        return out.toByteArray();
    }

    /** net.portswigger.Zw8.Zv: zlib, then raw deflate, then raw data behind a
     *  78 9C header; the input itself when none of them gives anything. */
    private static byte[] inflateAny(byte[] in) {
        if (in.length == 0) return in;
        byte[] out = inflate(in, false);
        if (out == in) out = inflate(in, true);
        if (out == in) {
            byte[] withHeader = new byte[in.length + 2];
            withHeader[0] = 0x78;
            withHeader[1] = (byte) 0x9c;
            System.arraycopy(in, 0, withHeader, 2, in.length);
            byte[] again = inflate(withHeader, false);
            if (again == withHeader) again = inflate(withHeader, true);
            if (again != withHeader) out = again;
        }
        return out;
    }

    /** net.portswigger.Zw8.ZV: what inflated before an error, or the input
     *  itself when nothing did. */
    private static byte[] inflate(byte[] in, boolean nowrap) {
        if (in.length == 0) return in;
        java.util.zip.Inflater inf = new java.util.zip.Inflater(nowrap);
        inf.setInput(in);
        ByteArrayOutputStream out = new ByteArrayOutputStream(in.length);
        byte[] buf = new byte[1024];
        try {
            while (!inf.finished() && out.size() < 1 << 26) { // at most 64 MB
                int n = inf.inflate(buf);
                if (n == 0) break;
                out.write(buf, 0, n);
            }
        } catch (java.util.zip.DataFormatException e) {
            return out.size() > 0 ? out.toByteArray() : in;
        } finally {
            inf.end();
        }
        return out.toByteArray();
    }

    /** Brotli is decoded by WebProbe's engine (M5, #635): the JDK has none. */
    @SuppressWarnings("unchecked")
    private static byte[] brotli(byte[] in) {
        Map<String, Object> r = (Map<String, Object>) Wire.call("compression.brotli", "{\"data\":\"" + Base64.getEncoder().encodeToString(in) + "\"}");
        return Base64.getDecoder().decode((String) r.get("data"));
    }

    static burp.api.montoya.utilities.CompressionUtils compression() {
        return Api.obj()
                .on("compress", a -> {
                    byte[] in = bytes(a[0]);
                    return Messages.bytes(switch ((CompressionType) a[1]) {
                        case GZIP -> {
                            ByteArrayOutputStream out = new ByteArrayOutputStream();
                            GZIPOutputStream z = new GZIPOutputStream(out);
                            z.write(in);
                            z.finish();
                            yield out.toByteArray();
                        }
                        // Raw deflate (no zlib header), and nothing in, nothing out.
                        case DEFLATE -> {
                            if (in.length == 0) yield in;
                            java.util.zip.Deflater d = new java.util.zip.Deflater(java.util.zip.Deflater.DEFAULT_COMPRESSION, true);
                            d.setInput(in);
                            d.finish();
                            ByteArrayOutputStream out = new ByteArrayOutputStream();
                            byte[] buf = new byte[4096];
                            while (!d.finished()) out.write(buf, 0, d.deflate(buf));
                            d.end();
                            yield out.toByteArray();
                        }
                        default -> throw new UnsupportedOperationException("Compression is only supported when using CompressionType GZIP or DEFLATE");
                    });
                })
                // Burp never throws here: data it cannot decompress comes back
                // unchanged, and a truncated gzip or brotli stream gives what
                // was decoded before the end.
                .on("decompress", a -> {
                    byte[] in = bytes(a[0]);
                    return Messages.bytes(switch ((CompressionType) a[1]) {
                        case GZIP -> gunzip(in);
                        case DEFLATE -> inflateAny(in);
                        default -> brotli(in);
                    });
                })
                .as(burp.api.montoya.utilities.CompressionUtils.class);
    }

    /** The digests the JDK lacks (Burp takes them from BouncyCastle) come from
     *  WebProbe's hash list, the one the Decoder uses (M5, #635). A Haraka
     *  input that is not 32 or 64 bytes is an IllegalStateException, as in Burp. */
    @SuppressWarnings("unchecked")
    private static byte[] hostDigest(String alg, byte[] data) {
        Map<String, Object> r = (Map<String, Object>) Wire.call("crypto.digest",
                "{\"alg\":" + Wire.Json.esc(alg) + ",\"data\":\"" + Base64.getEncoder().encodeToString(data) + "\"}");
        if (r.get("error") != null) throw new IllegalStateException(String.valueOf(r.get("error")));
        return Base64.getDecoder().decode((String) r.get("digest"));
    }

    static burp.api.montoya.utilities.CryptoUtils crypto() {
        return Api.obj()
                .on("generateDigest", a -> {
                    DigestAlgorithm alg = (DigestAlgorithm) a[1];
                    // SHA_256 -> SHA-256, SHA3_256 -> SHA3-256, SHA_512_224 -> SHA-512/224
                    String n = alg.name();
                    String jdk = n.startsWith("SHA_512_") ? "SHA-512/" + n.substring(8) : n.replaceFirst("_", "-");
                    try {
                        return Messages.bytes(MessageDigest.getInstance(jdk).digest(bytes(a[0])));
                    } catch (java.security.NoSuchAlgorithmException e) {
                        return Messages.bytes(hostDigest(n, bytes(a[0])));
                    }
                })
                .as(burp.api.montoya.utilities.CryptoUtils.class);
    }

    static burp.api.montoya.utilities.StringUtils strings() {
        return Api.obj()
                .on("convertAsciiToHexString", a -> {
                    String s = (String) a[0];
                    if (s == null || s.isEmpty()) return s;
                    StringBuilder b = new StringBuilder();
                    for (char c : s.toCharArray()) b.append(String.format("%02x", c & 0xff));
                    return b.toString();
                })
                // net.portswigger.Zam.ZX: two characters at a time through
                // Integer.parseInt(.., 16); a pair that does not parse keeps its
                // first character and moves on by one. When no pair parsed,
                // the input comes back unchanged.
                .on("convertHexStringToAscii", a -> {
                    String s = (String) a[0];
                    if (s == null || s.isEmpty()) return s;
                    StringBuilder b = new StringBuilder();
                    boolean any = false;
                    for (int i = 0; i < s.length(); ) {
                        char c = s.charAt(i);
                        try {
                            c = (char) Integer.parseInt(s.substring(i, i + 2), 16);
                            any = true;
                            i += 2;
                        } catch (RuntimeException e) {
                            i++;
                        }
                        b.append(c);
                    }
                    return any ? b.toString() : s;
                })
                .as(burp.api.montoya.utilities.StringUtils.class);
    }

    /** JsonUtils over paths like `a.b[0].c` (a leading `$.` is allowed). */
    static final class Json {
        static burp.api.montoya.utilities.json.JsonUtils utils() {
            return Api.obj()
                    .on("isValidJson", a -> { try { parse((String) a[0]); return true; } catch (RuntimeException e) { return false; } })
                    .on("read", a -> { Object v = get(parse((String) a[0]), (String) a[1]); return v == null ? null : write(v); })
                    .on("readString", a -> { Object v = get(parse((String) a[0]), (String) a[1]); return v == null ? null : v instanceof String s ? s : write(v); })
                    .on("readBoolean", a -> (Boolean) get(parse((String) a[0]), (String) a[1]))
                    .on("readDouble", a -> { Object v = get(parse((String) a[0]), (String) a[1]); return v == null ? null : ((Number) v).doubleValue(); })
                    .on("readLong", a -> { Object v = get(parse((String) a[0]), (String) a[1]); return v == null ? null : ((Number) v).longValue(); })
                    .on("add", a -> edit((String) a[0], (String) a[1], parse((String) a[2]), true))
                    .on("update", a -> edit((String) a[0], (String) a[1], parse((String) a[2]), false))
                    .on("remove", a -> edit((String) a[0], (String) a[1], REMOVE, false))
                    .as(burp.api.montoya.utilities.json.JsonUtils.class);
        }

        /** What {@link #edit} takes for "no value": null is JSON's null. */
        private static final Object REMOVE = new Object();

        static Object parse(String s) {
            Wire.Json j = new Wire.Json(s);
            // An edit writes the numbers it did not touch as they were.
            j.exact = true;
            j.ws();
            Object v = j.value();
            j.ws();
            if (j.i != s.length()) throw new IllegalArgumentException("trailing data in JSON");
            return v;
        }

        private static List<Object> steps(String path) {
            List<Object> out = new ArrayList<>();
            String p = path.startsWith("$") ? path.substring(1) : path;
            java.util.regex.Matcher m = Pattern.compile("\\.?([^.\\[\\]]+)|\\[(\\d+)\\]").matcher(p);
            while (m.find()) out.add(m.group(2) != null ? (Object) Integer.parseInt(m.group(2)) : m.group(1));
            return out;
        }

        @SuppressWarnings("unchecked")
        static Object get(Object root, String path) {
            Object cur = root;
            for (Object s : steps(path)) {
                if (s instanceof Integer i && cur instanceof List<?> l) cur = i < l.size() ? l.get(i) : null;
                else if (cur instanceof Map<?, ?> m) cur = ((Map<String, Object>) m).get(String.valueOf(s));
                else return null;
            }
            return cur;
        }

        @SuppressWarnings("unchecked")
        static String edit(String json, String path, Object value, boolean add) {
            Object root = ordered(parse(json));
            List<Object> st = steps(path);
            Object cur = root;
            for (int k = 0; k < st.size() - 1; k++) {
                Object s = st.get(k);
                cur = s instanceof Integer i ? ((List<Object>) cur).get(i) : ((Map<String, Object>) cur).get(String.valueOf(s));
            }
            Object last = st.get(st.size() - 1);
            if (cur instanceof List<?> l) {
                List<Object> list = (List<Object>) l;
                int i = (Integer) last;
                if (value == REMOVE) list.remove(i); else if (add) list.add(i, value); else list.set(i, value);
            } else {
                Map<String, Object> map = (Map<String, Object>) cur;
                if (value == REMOVE) map.remove(String.valueOf(last)); else map.put(String.valueOf(last), value);
            }
            return write(root);
        }

        @SuppressWarnings("unchecked")
        private static Object ordered(Object v) {
            if (v instanceof Map<?, ?> m) {
                Map<String, Object> out = new LinkedHashMap<>();
                for (Map.Entry<?, ?> e : m.entrySet()) out.put(String.valueOf(e.getKey()), ordered(e.getValue()));
                return out;
            }
            if (v instanceof List<?> l) {
                List<Object> out = new ArrayList<>();
                for (Object x : l) out.add(ordered(x));
                return out;
            }
            return v;
        }

        static String write(Object v) {
            if (v == null) return "null";
            if (v instanceof String s) return Wire.Json.esc(s);
            if (v instanceof Double d) return d == Math.rint(d) && !Double.isInfinite(d) ? String.valueOf(d.longValue()) : String.valueOf(d);
            if (v instanceof Number || v instanceof Boolean) return String.valueOf(v);
            if (v instanceof Map<?, ?> m) {
                StringBuilder b = new StringBuilder("{");
                int k = 0;
                for (Map.Entry<?, ?> e : m.entrySet()) b.append(k++ > 0 ? "," : "").append(Wire.Json.esc(String.valueOf(e.getKey()))).append(':').append(write(e.getValue()));
                return b.append('}').toString();
            }
            if (v instanceof List<?> l) {
                StringBuilder b = new StringBuilder("[");
                for (int i = 0; i < l.size(); i++) b.append(i > 0 ? "," : "").append(write(l.get(i)));
                return b.append(']').toString();
            }
            return Wire.Json.esc(String.valueOf(v));
        }
    }
}
