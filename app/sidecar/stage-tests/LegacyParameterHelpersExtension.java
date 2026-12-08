// Legacy helpers stage test (#631): updateParameter on a parameter the
// request lacks adds it, as real Burp 2026.3.3 does (lane probe, recorded in
// docs/specs/legacy-shim-lane-gate.md). Param Miner's bulk guess depends on
// this. Dual entry, compiled against the user-supplied Burp jar; no legacy
// interface source is committed.

import burp.IBurpExtender;
import burp.IBurpExtenderCallbacks;
import burp.IExtensionHelpers;
import burp.IParameter;
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

public class LegacyParameterHelpersExtension implements BurpExtension, IBurpExtender {
    @Override
    public void registerExtenderCallbacks(IBurpExtenderCallbacks cb) {
        cb.setExtensionName("Legacy Parameter Helpers");
        IExtensionHelpers h = cb.getHelpers();
        byte[] req = h.stringToBytes("GET /pm?a=1 HTTP/1.1\r\nHost: x\r\n\r\n");
        cb.printOutput("missing empty: " + line(h, h.updateParameter(req, h.buildParameter("TCZq", "", IParameter.PARAM_URL))));
        cb.printOutput("missing valued: " + line(h, h.updateParameter(req, h.buildParameter("zz", "v", IParameter.PARAM_URL))));
        cb.printOutput("existing: " + line(h, h.updateParameter(req, h.buildParameter("a", "2", IParameter.PARAM_URL))));
    }

    private static String line(IExtensionHelpers h, byte[] r) {
        String s = h.bytesToString(r);
        return s.substring(0, s.indexOf("\r\n"));
    }

    @Override
    public void initialize(MontoyaApi api) {}
}
