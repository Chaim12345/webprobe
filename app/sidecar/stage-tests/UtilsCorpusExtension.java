import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.utilities.*;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;
import java.util.regex.Pattern;

/** Montoya utilities corpus (M5, #635): the same calls run against Burp's
 *  own implementation classes (golden file qa/burp-captures-2026-12-09/
 *  montoya-utils-corpus.txt) and through WebProbe's bridge; the Rust test
 *  compares the two line by line. Random utilities are not included (their
 *  output is random). */
public class UtilsCorpusExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Utils corpus");
        Utilities u = api.utilities();
        List<String> out = new ArrayList<>();
        UtilsCorpus.run(u.htmlUtils(), u.base64Utils(), u.compressionUtils(), u.cryptoUtils(), u.stringUtils(), u.numberUtils(), u.byteUtils(), out::add);
        // The host keeps the last 200 log lines, so five corpus lines go in
        // each message, split by \u0001 (esc() escapes control characters).
        for (int i = 0; i < out.size(); i += 5) {
            api.logging().logToOutput("corpus " + String.join("\u0001", out.subList(i, Math.min(out.size(), i + 5))));
        }
        api.logging().logToOutput("corpus done " + out.size());
    }
}

final class UtilsCorpus {
    interface Call { Object get() throws Throwable; }

    static String esc(Object v) {
        if (v == null) return "null";
        if (v instanceof ByteArray b) return "bytes:" + hex(b.getBytes());
        if (v instanceof byte[] b) return "bytes:" + hex(b);
        String s = String.valueOf(v);
        StringBuilder sb = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            if (c >= 0x20 && c < 0x7f && c != '\\' && c != '"') sb.append(c);
            else sb.append(String.format("\\u%04x", (int) c));
        }
        return sb.append('"').toString();
    }

    static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(String.format("%02x", x & 0xff));
        return sb.toString();
    }

    static void one(Consumer<String> out, String name, Call c) {
        String r;
        try {
            r = esc(c.get());
        } catch (Throwable t) {
            while (t instanceof java.lang.reflect.InvocationTargetException && t.getCause() != null) t = t.getCause();
            r = "throws " + t.getClass().getSimpleName();
        }
        out.accept(name + " => " + r);
    }

    static ByteArray ba(String s) { return ByteArray.byteArray(s); }
    static ByteArray ba(byte[] b) { return ByteArray.byteArray(b); }

    static void run(HtmlUtils html, Base64Utils b64, CompressionUtils comp, CryptoUtils crypto,
                    StringUtils str, NumberUtils num, ByteUtils bytes, Consumer<String> out) {
        String[] htmlIn = { "<a href=\"x\">'&'</a>", "\u00e9 \u00fc \u4e2d \ud83d\ude00", "plain text 123", "\u0000\t\n", "" };
        for (int i = 0; i < htmlIn.length; i++) {
            String s = htmlIn[i];
            one(out, "html.encode[" + i + "]", () -> html.encode(s));
            for (HtmlEncoding e : HtmlEncoding.values()) one(out, "html.encode[" + i + "]." + e, () -> html.encode(s, e));
        }
        String[] htmlDec = { "&lt;&gt;&amp;&quot;&apos;&#39;&#x41;&#65;", "&nbsp;&copy;&eacute;&euro;", "&#x1F600;&#128512;", "&amp;lt;", "&lt", "&#xZZ;", "&#99999999;", "&LT;&Amp;", "a&b;c", "&#0;&#x0;" };
        for (int i = 0; i < htmlDec.length; i++) { String s = htmlDec[i]; one(out, "html.decode[" + i + "]", () -> html.decode(s)); }

        byte[] all = new byte[256];
        for (int i = 0; i < 256; i++) all[i] = (byte) i;
        String[] b64In = { "", "a", "ab", "abc", "hello?>~", "\u00e9" };
        Base64EncodingOptions[][] encOpts = { {}, { Base64EncodingOptions.URL }, { Base64EncodingOptions.NO_PADDING }, { Base64EncodingOptions.URL, Base64EncodingOptions.NO_PADDING } };
        for (int o = 0; o < encOpts.length; o++) {
            Base64EncodingOptions[] opt = encOpts[o];
            one(out, "b64.encode.bytes(all)." + o, () -> b64.encode(ba(all), opt));
            one(out, "b64.encodeToString.bytes(all)." + o, () -> b64.encodeToString(ba(all), opt));
            for (int i = 0; i < b64In.length; i++) {
                String s = b64In[i];
                one(out, "b64.encode.str[" + i + "]." + o, () -> b64.encode(s, opt));
                one(out, "b64.encodeToString.str[" + i + "]." + o, () -> b64.encodeToString(s, opt));
            }
        }
        String[] b64Dec = { "aGVsbG8/Pn4=", "aGVsbG8_Pn4", "aGVsbG8/Pn4", "aGVs bG8=", "aGVs\nbG8=", "!!!", "", "YQ", "YQ=", "YQ===", "w6k=" };
        Base64DecodingOptions[][] decOpts = { {}, { Base64DecodingOptions.URL } };
        for (int o = 0; o < decOpts.length; o++) {
            Base64DecodingOptions[] opt = decOpts[o];
            for (int i = 0; i < b64Dec.length; i++) {
                String s = b64Dec[i];
                one(out, "b64.decode.str[" + i + "]." + o, () -> b64.decode(s, opt));
                one(out, "b64.decode.bytes[" + i + "]." + o, () -> b64.decode(ba(s), opt));
            }
        }

        ByteArray plain = ba("hello hello hello hello \u00e9");
        for (CompressionType t : CompressionType.values()) {
            one(out, "compress." + t, () -> comp.compress(plain, t));
            one(out, "roundtrip." + t, () -> comp.decompress(comp.compress(plain, t), t));
            one(out, "decompress.garbage." + t, () -> comp.decompress(ba("not compressed"), t));
            one(out, "compress.empty." + t, () -> comp.compress(ba(""), t));
        }

        for (DigestAlgorithm d : DigestAlgorithm.values()) {
            one(out, "digest." + d, () -> crypto.generateDigest(ba("abc"), d));
        }
        one(out, "digest.empty.SHA_256", () -> crypto.generateDigest(ba(""), DigestAlgorithm.SHA_256));

        String[] asc = { "AZ az", "\u00e9\u0000", "" };
        for (int i = 0; i < asc.length; i++) { String s = asc[i]; one(out, "str.asciiToHex[" + i + "]", () -> str.convertAsciiToHexString(s)); }
        String[] hx = { "414243", "41 42", "4", "zz", "e9", "", "4G" };
        for (int i = 0; i < hx.length; i++) { String s = hx[i]; one(out, "str.hexToAscii[" + i + "]", () -> str.convertHexStringToAscii(s)); }

        String[] nums = { "1011", "777", "255", "ff", "FF", "-10", " 12 ", "", "0x1f", "12a", "0", "99999999999999999999" };
        String[] names = { "Binary", "Octal", "Decimal", "Hex" };
        for (int i = 0; i < nums.length; i++) {
            String s = nums[i];
            for (String from : names) for (String to : names) {
                if (from.equals(to)) continue;
                String m = "convert" + from + "To" + to;
                one(out, "num." + m + "[" + i + "]", () -> NumberUtils.class.getMethod(m, String.class).invoke(num, s));
            }
            for (int radix : new int[] { 2, 8, 10, 16, 36 }) {
                for (String from : names) {
                    String m = "convert" + from;
                    int r = radix;
                    one(out, "num." + m + "[" + i + "]." + radix, () -> NumberUtils.class.getMethod(m, String.class, int.class).invoke(num, s, r));
                }
            }
        }
        for (String from : new String[] { "Octal", "Decimal", "Hex" }) {
            String m = "convertBinaryTo" + from;
            one(out, "num." + m + "(bytes 1011)", () -> NumberUtils.class.getMethod(m, ByteArray.class).invoke(num, ba("1011")));
        }

        byte[] hay = "Hello hello HELLO world".getBytes(java.nio.charset.StandardCharsets.ISO_8859_1);
        byte[] needle = "hello".getBytes(java.nio.charset.StandardCharsets.ISO_8859_1);
        one(out, "bytes.indexOf", () -> bytes.indexOf(hay, needle));
        one(out, "bytes.indexOf.ci", () -> bytes.indexOf(hay, needle, false));
        one(out, "bytes.indexOf.cs", () -> bytes.indexOf(hay, needle, true));
        one(out, "bytes.indexOf.range", () -> bytes.indexOf(hay, needle, false, 1, 20));
        one(out, "bytes.indexOf.range.oob", () -> bytes.indexOf(hay, needle, false, 5, 99));
        one(out, "bytes.indexOf.pattern", () -> bytes.indexOf(hay, Pattern.compile("w.r")));
        one(out, "bytes.indexOf.pattern.range", () -> bytes.indexOf(hay, Pattern.compile("[Hh]ello"), 1, 23));
        one(out, "bytes.indexOf.empty", () -> bytes.indexOf(hay, new byte[0]));
        one(out, "bytes.count", () -> bytes.countMatches(hay, needle));
        one(out, "bytes.count.ci", () -> bytes.countMatches(hay, needle, false));
        one(out, "bytes.count.cs", () -> bytes.countMatches(hay, needle, true));
        one(out, "bytes.count.range", () -> bytes.countMatches(hay, needle, false, 1, 20));
        one(out, "bytes.count.pattern", () -> bytes.countMatches(hay, Pattern.compile("l+")));
        one(out, "bytes.count.pattern.range", () -> bytes.countMatches(hay, Pattern.compile("l"), 0, 10));
        one(out, "bytes.count.overlap", () -> bytes.countMatches("aaaa".getBytes(), "aa".getBytes()));
        one(out, "bytes.toString", () -> bytes.convertToString(new byte[] { 65, (byte) 0xe9, 0, (byte) 0xff }));
        one(out, "bytes.fromString", () -> bytes.convertFromString("A\u00e9\u4e2d"));
    }
}
