package burp;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;

/** #989: load byte-compare pairs into Burp's Comparer, in order a1, b1, a2, b2, ... */
public class Corpus989 implements BurpExtension {
    static final String[][] PAIRS = {
            {"abc", "abd"},
            {"abc", "xbc"},
            {"gamma", "delta"},
            {"case=gamma&org=gamma", "case=delta&org=delta"},
            {"abcdef", "abXYef"},
            {"abc", "abxc"},
            {"abxc", "abc"},
            {"hello world", "hello there world"},
            {"aaaa", "bbbb"},
            {"abc", "abcdef"},
            {"abcdef", "abc"},
            {"ab", "ba"},
            {"same", "same"},
            {"12345", "1x3y5"},
            {"abcd", "abXYZd"},
            {"abXYZd", "abcd"}
    };

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("corpus989");
        for (String[] p : PAIRS) {
            api.comparer().sendToComparer(ByteArray.byteArray(p[0]), ByteArray.byteArray(p[1]));
        }
    }
}
