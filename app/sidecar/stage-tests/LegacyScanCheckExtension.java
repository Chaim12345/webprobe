// Jar-dependent (user-supplied Burp jar) test extension: a dual-entry class
// whose legacy entry registers an IScannerCheck. The check reports an issue
// from the passive scan, and one per insertion point from the active scan,
// built from the point's name, built request and payload offsets. Compiled
// against the user-supplied jar by the ext_host tests; no legacy interface
// source is committed.

import burp.IBurpExtender;
import burp.IBurpExtenderCallbacks;
import burp.IExtensionHelpers;
import burp.IHttpRequestResponse;
import burp.IHttpService;
import burp.IScanIssue;
import burp.IScannerCheck;
import burp.IScannerInsertionPoint;
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

import java.net.URL;
import java.util.List;

public class LegacyScanCheckExtension implements BurpExtension, IBurpExtender, IScannerCheck {
    private IExtensionHelpers helpers;

    @Override
    public void registerExtenderCallbacks(IBurpExtenderCallbacks cb) {
        cb.setExtensionName("Legacy Scan");
        helpers = cb.getHelpers();
        cb.registerScannerCheck(this);
        cb.registerScannerCheck(this);
    }

    @Override
    public void initialize(MontoyaApi api) {}

    @Override
    public List<IScanIssue> doPassiveScan(IHttpRequestResponse base) {
        return List.of(
                issue(base, "Legacy passive", "passive " + helpers.analyzeRequest(base).getUrl().getPath(), "Medium"),
                issue(base, "Legacy fp", "fp", "False positive"));
    }

    @Override
    public List<IScanIssue> doActiveScan(IHttpRequestResponse base, IScannerInsertionPoint point) {
        if ("q".equals(point.getInsertionPointName())) throw new IllegalStateException("legacy boom");
        byte[] payload = helpers.stringToBytes("lgcy7");
        byte[] built = point.buildRequest(payload);
        int[] offsets = point.getPayloadOffsets(payload);
        String where = offsets == null ? "no-offsets" : helpers.bytesToString(built).substring(offsets[0], offsets[1]);
        // #968: the offsets bound exactly the payload, for every point type.
        boolean exact = "lgcy7".equals(where);
        // A payload equal to text earlier in the request, and one the point encodes.
        byte[] same = helpers.stringToBytes("abc");
        int[] o2 = point.getPayloadOffsets(same);
        String b2 = helpers.bytesToString(point.buildRequest(same));
        boolean right = o2 != null && b2.substring(0, o2[0]).endsWith(point.getInsertionPointName() + "=");
        byte[] enc = helpers.stringToBytes("a b<c");
        int[] o3 = point.getPayloadOffsets(enc);
        String b3 = helpers.bytesToString(point.buildRequest(enc));
        String encoded = o3 == null || o3[1] <= o3[0] ? "no-offsets" : b3.substring(o3[0], o3[1]);
        return List.of(
                issue(base, "Legacy active " + point.getInsertionPointName(),
                        "base=" + point.getBaseValue() + " found=" + where + " type=" + point.getInsertionPointType()
                                + " exact=" + exact + " dupright=" + right + " enc=" + encoded, "Medium"),
                issue(base, "Legacy dup", "dup " + point.getInsertionPointName(), "Medium"));
    }

    @Override
    public int consolidateDuplicateIssues(IScanIssue existing, IScanIssue added) {
        return existing.getIssueName().equals(added.getIssueName()) ? -1 : 0;
    }

    private IScanIssue issue(IHttpRequestResponse base, String name, String detail, String severity) {
        IHttpService svc = base.getHttpService();
        URL url = helpers.analyzeRequest(base).getUrl();
        return new IScanIssue() {
            public URL getUrl() { return url; }
            public String getIssueName() { return name; }
            public int getIssueType() { return 0x08000000; }
            public String getSeverity() { return severity; }
            public String getConfidence() { return "Firm"; }
            public String getIssueBackground() { return "background"; }
            public String getRemediationBackground() { return "remediation background"; }
            public String getIssueDetail() { return detail; }
            public String getRemediationDetail() { return null; }
            public IHttpRequestResponse[] getHttpMessages() { return new IHttpRequestResponse[] { base }; }
            public IHttpService getHttpService() { return svc; }
            public String getHost() { return svc.getHost(); }
            public int getPort() { return svc.getPort(); }
            public String getProtocol() { return svc.getProtocol(); }
        };
    }
}