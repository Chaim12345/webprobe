// Montoya ByteArray against Burp 2026.7.1 (#635): runs the golden corpus
// (qa/burp-captures-2026-12-09/montoya-bytes/ByteArrayCorpus.java, kept
// identical below) and logs one "bcorpus" line per result. Compiled by the
// ext_host tests.

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.Range;
import java.util.*;
import java.util.function.Supplier;
import java.util.regex.Pattern;
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

public class ByteArrayCorpusExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("ByteArray corpus");
        for (String l : ByteArrayCorpus.run()) api.logging().logToError("bcorpus " + l);
        api.logging().logToError("bcorpus end");
    }
}

/** Montoya ByteArray corpus: each line is a call and what it gave, or the
 *  exception it threw. Run against Burp's ByteArray (burp.Zg_d, through
 *  Burp's object factory) and through WebProbe's bridge; the outputs must
 *  match line for line. */
final class ByteArrayCorpus {
    static List<String> out;

    static String show(Object v) {
        if (v == null) return "null";
        if (v instanceof ByteArray b) return "BA" + Arrays.toString(b.getBytes());
        if (v instanceof byte[] b) return "bytes" + Arrays.toString(b);
        if (v instanceof String s) return "\"" + s.replace("\\", "\\\\").replace("\n", "\\n").replace("\r", "\\r").replace("\0", "\\0") + "\"";
        return String.valueOf(v);
    }

    static void t(String name, Supplier<Object> f) {
        String r;
        try {
            r = show(f.get());
        } catch (Throwable e) {
            r = e.getClass().getName() + ": " + e.getMessage();
        }
        out.add("ba." + name + " = " + r);
    }

    static ByteArray b(String s) { return ByteArray.byteArray(s); }

    public static List<String> run() {
        out = new ArrayList<>();
        // creation
        t("of.str", () -> b("abc"));
        t("of.str.wide", () -> b("a\u00e9\u4e2d\uffff"));
        t("of.str.empty", () -> b(""));
        t("of.str.null", () -> ByteArray.byteArray((String) null));
        t("of.bytes", () -> ByteArray.byteArray((byte) 1, (byte) -1));
        t("of.bytes.null", () -> ByteArray.byteArray((byte[]) null));
        t("of.ints", () -> ByteArray.byteArray(0, 127, 128, 255, 256, -1, 300, -129));
        t("of.ints.null", () -> ByteArray.byteArray((int[]) null));
        t("of.len", () -> ByteArray.byteArrayOfLength(3));
        t("of.len0", () -> ByteArray.byteArrayOfLength(0));
        t("of.len.neg", () -> ByteArray.byteArrayOfLength(-1));
        t("of.copy.independent", () -> { byte[] src = { 1, 2 }; ByteArray x = ByteArray.byteArray(src); src[0] = 9; return x; });
        t("getBytes.independent", () -> { ByteArray x = b("ab"); x.getBytes()[0] = 'z'; return x; });
        // access
        t("get", () -> b("abc").getByte(1));
        t("get.neg", () -> b("abc").getByte(-1));
        t("get.end", () -> b("abc").getByte(3));
        t("len", () -> b("abc").length());
        t("set.byte", () -> { ByteArray x = b("abc"); x.setByte(0, (byte) 'z'); return x; });
        t("set.int", () -> { ByteArray x = b("abc"); x.setByte(0, 300); return x; });
        t("set.int.neg", () -> { ByteArray x = b("abc"); x.setByte(1, -2); return x; });
        t("set.oob", () -> { ByteArray x = b("abc"); x.setByte(3, 1); return x; });
        t("set.neg", () -> { ByteArray x = b("abc"); x.setByte(-1, 1); return x; });
        t("setBytes.bytes", () -> { ByteArray x = b("abcd"); x.setBytes(1, (byte) 'X', (byte) 'Y'); return x; });
        t("setBytes.ints", () -> { ByteArray x = b("abcd"); x.setBytes(2, 88, 345); return x; });
        t("setBytes.ba", () -> { ByteArray x = b("abcd"); x.setBytes(0, b("ZZ")); return x; });
        t("setBytes.over", () -> { ByteArray x = b("abcd"); x.setBytes(3, b("ZZ")); return x; });
        t("setBytes.at.end", () -> { ByteArray x = b("abcd"); x.setBytes(4, (byte) 1); return x; });
        t("setBytes.empty.at.end", () -> { ByteArray x = b("abcd"); x.setBytes(4, new byte[0]); return x; });
        t("setBytes.neg", () -> { ByteArray x = b("abcd"); x.setBytes(-1, (byte) 1); return x; });
        t("setBytes.null", () -> { ByteArray x = b("abcd"); x.setBytes(0, (ByteArray) null); return x; });
        t("setBytes.nullBytes", () -> { ByteArray x = b("abcd"); x.setBytes(0, (byte[]) null); return x; });
        // sub arrays
        t("sub", () -> b("abcdef").subArray(1, 4));
        t("sub.empty", () -> b("abcdef").subArray(2, 2));
        t("sub.all", () -> b("abcdef").subArray(0, 6));
        t("sub.rev", () -> b("abcdef").subArray(4, 1));
        t("sub.neg", () -> b("abcdef").subArray(-1, 2));
        t("sub.past", () -> b("abcdef").subArray(2, 7));
        t("sub.range", () -> b("abcdef").subArray(Range.range(1, 3)));
        t("sub.range.null", () -> b("abcdef").subArray((Range) null));
        t("sub.independent", () -> { ByteArray x = b("abcdef"); ByteArray s = x.subArray(0, 2); s.setByte(0, 'Z'); return x; });
        t("copy", () -> { ByteArray x = b("abc"); ByteArray c = x.copy(); c.setByte(0, 'Z'); return x.toString() + "|" + c; });
        t("temp", () -> { ByteArray x = b("abc"); ByteArray c = x.copyToTempFile(); return c.length() + "|" + c + "|" + c.equals(x); });
        // indexOf
        t("idx.str", () -> b("Hello hello").indexOf("hello"));
        t("idx.str.ci", () -> b("Hello hello").indexOf("hello", false));
        t("idx.str.cs", () -> b("Hello hello").indexOf("HELLO", true));
        t("idx.str.ci2", () -> b("Hello hello").indexOf("HELLO", false));
        t("idx.ba", () -> b("abcabc").indexOf(b("ca")));
        t("idx.empty", () -> b("abc").indexOf(""));
        t("idx.empty.hay", () -> b("").indexOf("a"));
        t("idx.empty.empty", () -> b("").indexOf(""));
        t("idx.missing", () -> b("abc").indexOf("x"));
        t("idx.longer", () -> b("ab").indexOf("abc"));
        t("idx.null", () -> b("abc").indexOf((String) null));
        t("idx.null.ba", () -> b("abc").indexOf((ByteArray) null));
        t("idx.range", () -> b("abcabcabc").indexOf("abc", true, 1, 9));
        t("idx.range.to", () -> b("abcabcabc").indexOf("abc", true, 1, 5));
        t("idx.range.exact", () -> b("abcabcabc").indexOf("abc", true, 3, 6));
        t("idx.range.from.neg", () -> b("abc").indexOf("a", true, -1, 2));
        t("idx.range.to.past", () -> b("abc").indexOf("a", true, 0, 4));
        t("idx.range.rev", () -> b("abc").indexOf("a", true, 2, 1));
        t("idx.range.empty", () -> b("abc").indexOf("", true, 1, 1));
        t("idx.range.ba", () -> b("xAbxab").indexOf(b("ab"), false, 0, 6));
        t("idx.wide", () -> b("a\u4e2d").indexOf("-"));
        t("idx.wide2", () -> b("a-").indexOf("\u4e2d"));
        t("idx.high.ci", () -> b("\u00c9\u00e9").indexOf("\u00e9", false));
        t("idx.pat", () -> b("ab12cd345").indexOf(Pattern.compile("[0-9]+")));
        t("idx.pat.none", () -> b("abc").indexOf(Pattern.compile("[0-9]")));
        t("idx.pat.range", () -> b("ab12cd345").indexOf(Pattern.compile("[0-9]+"), 4, 9));
        t("idx.pat.range2", () -> b("ab12cd345").indexOf(Pattern.compile("[0-9]+"), 3, 9));
        t("idx.pat.anchor", () -> b("xab").indexOf(Pattern.compile("^ab"), 1, 3));
        t("idx.pat.null", () -> b("abc").indexOf((Pattern) null));
        t("idx.pat.empty", () -> b("abc").indexOf(Pattern.compile("")));
        t("idx.pat.range.bad", () -> b("abc").indexOf(Pattern.compile("a"), 2, 1));
        t("idx.pat.high", () -> b("\u00e9x").indexOf(Pattern.compile("x")));
        // countMatches
        t("cnt.str", () -> b("aaaa").countMatches("aa"));
        t("cnt.str.ci", () -> b("AaAa").countMatches("aa", false));
        t("cnt.str.cs", () -> b("AaAa").countMatches("aa", true));
        // countMatches("") and countMatches(Pattern "") never return in Burp
        // 2026.7.1 (its loop does not advance on an empty match); left out.
        t("cnt.none", () -> b("abc").countMatches("x"));
        t("cnt.ba", () -> b("abab").countMatches(b("ab")));
        t("cnt.range", () -> b("abababab").countMatches("ab", true, 2, 7));
        t("cnt.range.bad", () -> b("abab").countMatches("ab", true, 3, 2));
        t("cnt.range.neg", () -> b("abab").countMatches("ab", true, -1, 2));
        t("cnt.null", () -> b("abab").countMatches((String) null));
        t("cnt.pat", () -> b("a1b22c333").countMatches(Pattern.compile("[0-9]+")));
        t("cnt.pat.range", () -> b("a1b22c333").countMatches(Pattern.compile("[0-9]+"), 2, 7));
        t("cnt.pat.null", () -> b("abc").countMatches((Pattern) null));
        // appending
        t("app.bytes", () -> b("ab").withAppended((byte) 1, (byte) 2));
        t("app.ints", () -> b("ab").withAppended(1, 300));
        t("app.str", () -> b("ab").withAppended("c\u4e2d"));
        t("app.ba", () -> b("ab").withAppended(b("cd")));
        t("app.null.str", () -> b("ab").withAppended((String) null));
        t("app.null.ba", () -> b("ab").withAppended((ByteArray) null));
        t("app.immutable", () -> { ByteArray x = b("ab"); x.withAppended("c"); return x; });
        // text, equality, iteration
        t("str", () -> b("a\u00e9\u4e2d").toString());
        t("str.bytes", () -> ByteArray.byteArray(0x41, 0xe9, 0x00, 0xff).toString());
        t("eq", () -> b("ab").equals(b("ab")));
        t("eq.diff", () -> b("ab").equals(b("ac")));
        t("eq.bytes", () -> b("ab").equals("ab".getBytes()));
        t("eq.null", () -> b("ab").equals(null));
        t("hash.same", () -> b("ab").hashCode() == b("ab").hashCode());
        t("iter", () -> { List<Byte> l = new ArrayList<>(); for (Byte x : ByteArray.byteArray(1, 255)) l.add(x); return l; });
        out.add("ba.done");
        return out;
    }
}
