// Legacy helpers stage test (#631, #1018): updateParameter on a parameter the
// request lacks adds it, and delimiter, percent-encoded and bodyless-body
// cases follow real Burp. Param Miner's bulk guess depends on this. Dual
// entry, compiled against the user-supplied Burp jar; no legacy interface
// source is committed.

package burp;

import java.nio.file.*;
import burp.IBurpExtender;
import burp.IBurpExtenderCallbacks;
import burp.IExtensionHelpers;
import burp.IParameter;

public class BurpExtender implements IBurpExtender {
    private static IBurpExtenderCallbacks CB;

    @Override
    public void registerExtenderCallbacks(IBurpExtenderCallbacks cb) {
        CB = cb;
        cb.setExtensionName("Legacy Parameter Helpers");
        IExtensionHelpers h = cb.getHelpers();
        String getA1 = "GET /pm?a=1 HTTP/1.1\r\nHost: x\r\n\r\n";
        updateLine("missing empty", h, getA1, "TCZq", "", IParameter.PARAM_URL);
        updateLine("missing valued", h, getA1, "zz", "v", IParameter.PARAM_URL);
        updateLine("existing", h, getA1, "a", "2", IParameter.PARAM_URL);

        String semi = "GET /pm?a=1;b=2 HTTP/1.1\r\nHost: x\r\n\r\n";
        update("semicolon existing b", h, semi, "b", "3", IParameter.PARAM_URL);
        update("semicolon missing c", h, semi, "c", "4", IParameter.PARAM_URL);
        update("semicolon trailing missing c", h,
                "GET /pm?a=1; HTTP/1.1\r\nHost: x\r\n\r\n", "c", "4", IParameter.PARAM_URL);
        update("ampersand existing a", h,
                "GET /pm?a=1&b=2 HTTP/1.1\r\nHost: x\r\n\r\n", "a", "9", IParameter.PARAM_URL);

        String bodySemi = "POST /pm HTTP/1.1\r\nHost: x\r\n"
                + "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 7\r\n\r\na=1;b=2";
        update("body semicolon existing b", h, bodySemi, "b", "3", IParameter.PARAM_BODY);
        update("body semicolon missing c", h, bodySemi, "c", "4", IParameter.PARAM_BODY);

        update("percent add raw name value", h, getA1, "a b", "x y&z", IParameter.PARAM_URL);
        update("percent add encoded name value", h, getA1, "a%20b", "x%26y", IParameter.PARAM_URL);
        update("percent update encoded name with raw", h,
                "GET /pm?a%20b=old HTTP/1.1\r\nHost: x\r\n\r\n", "a b", "new", IParameter.PARAM_URL);
        update("percent update encoded name with encoded", h,
                "GET /pm?a%20b=old HTTP/1.1\r\nHost: x\r\n\r\n", "a%20b", "new", IParameter.PARAM_URL);
        String encQ = "GET /pm?q=x%20y HTTP/1.1\r\nHost: x\r\n\r\n";
        update("percent update value raw space", h, encQ, "q", "a b", IParameter.PARAM_URL);
        update("percent update value encoded space", h, encQ, "q", "a%20b", IParameter.PARAM_URL);
        update("percent update value plus", h, encQ, "q", "a+b", IParameter.PARAM_URL);
        update("percent add body raw", h, bodySemi, "a b", "x y&z", IParameter.PARAM_BODY);

        update("bodyless GET body param", h, getA1, "debug", "1", IParameter.PARAM_BODY);
        update("bodyless POST body param", h,
                "POST /pm HTTP/1.1\r\nHost: x\r\n\r\n", "debug", "1", IParameter.PARAM_BODY);
        update("bodyless POST form body param", h,
                "POST /pm HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n",
                "debug", "1", IParameter.PARAM_BODY);
        update("zero-length POST form body param", h,
                "POST /pm HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 0\r\n\r\n",
                "debug", "1", IParameter.PARAM_BODY);
        update("existing body add body param", h, bodySemi, "debug", "1", IParameter.PARAM_BODY);
        // #894: the legacy URL encoder on every printable ASCII and one non-ASCII character.
        out("legacy urlEncode: " + h.urlEncode(PROBE894));
        out("legacy urlEncode controls: " + esc(h.urlEncode("\t\n\r\u0000\u007f\u0080\u00ff\u0100\u20ac")));
        byte[] all = new byte[256];
        for (int i = 0; i < 256; i++) all[i] = (byte) i;
        out("legacy urlEncode bytes: " + esc(new String(h.urlEncode(all), java.nio.charset.StandardCharsets.ISO_8859_1)));
        out("legacy urlEncode bytes probe: " + esc(new String(h.urlEncode(PROBE894.getBytes(java.nio.charset.StandardCharsets.ISO_8859_1)), java.nio.charset.StandardCharsets.ISO_8859_1)));
        out("done");
        try { Files.writeString(Path.of("/var/tmp/m940/upd.done"), "1"); } catch (Exception ignored) {}
    }

    static final String PROBE894 = " !\"#$%&'()*+,-./09:;<=>?@AZ[\\]^_`az{|}~\u00e9";

    private static void out(String line) {
        try {
            Files.writeString(Path.of("/var/tmp/m940/upd.txt"), line + "\n", StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        } catch (Exception ignored) {}
    }

    private static void updateLine(String label, IExtensionHelpers h, String req,
            String name, String value, byte type) {
        byte[] out = h.updateParameter(h.stringToBytes(req), h.buildParameter(name, value, type));
        String s = h.bytesToString(out);
        out(label + ": " + s.substring(0, s.indexOf("\r\n")));
    }

    private static void update(String label, IExtensionHelpers h, String req,
            String name, String value, byte type) {
        byte[] out = h.updateParameter(h.stringToBytes(req), h.buildParameter(name, value, type));
        String s = h.bytesToString(out).replace("\\", "\\\\").replace("\r", "\\r").replace("\n", "\\n");
        out(label + ": " + s);
    }

    static String esc(String s) {
        StringBuilder b = new StringBuilder();
        for (char c : s.toCharArray()) {
            if (c < 0x20 || c == 0x7f || (c >= 0x80 && c < 0xa0)) b.append(String.format("\\x%02x", (int) c));
            else b.append(c);
        }
        return b.toString();
    }
}
