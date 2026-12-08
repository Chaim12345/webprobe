// Legacy IBurpExtenderCallbacks.addScanIssue (#1001): an extension of the old
// API reports an issue (Param Miner's DiscoveredParam.report does) and
// WebProbe records it. Dual entry, compiled against the user-supplied Burp
// jar; no legacy interface source is committed.

import burp.IBurpExtender;
import burp.IBurpExtenderCallbacks;
import burp.IHttpRequestResponse;
import burp.IHttpService;
import burp.IScanIssue;
import burp.IScannerInsertionPoint;
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

import java.net.URL;

public class LegacyAddScanIssueExtension implements BurpExtension, IBurpExtender {
    @Override
    public void registerExtenderCallbacks(IBurpExtenderCallbacks cb) {
        cb.setExtensionName("Legacy addScanIssue");
        try {
            cb.addScanIssue(new IScanIssue() {
                public URL getUrl() { try { return new URL("https://legacy.test:8443/p?q=1"); } catch (Exception e) { throw new RuntimeException(e); } }
                public String getIssueName() { return "Legacy extension issue"; }
                public int getIssueType() { return 0x08000000; }
                public String getSeverity() { return "High"; }
                public String getConfidence() { return "Certain"; }
                public String getIssueBackground() { return "background"; }
                public String getRemediationBackground() { return "remediation background"; }
                public String getIssueDetail() { return "found by the legacy API"; }
                public String getRemediationDetail() { return null; }
                public IHttpRequestResponse[] getHttpMessages() { return new IHttpRequestResponse[0]; }
                public IHttpService getHttpService() { return null; }
                // Newer Burp jars declare it; older ones do not (no @Override).
                public String getProtocol() { return "https"; }
                public String getHost() { return "legacy.test"; }
                public int getPort() { return 8443; }
            });
            cb.printOutput("issue reported");
        } catch (Throwable t) {
            cb.printOutput("addScanIssue failed: " + t);
        }
        // #837: an insertion point over the value of a in a body.
        try {
            java.nio.charset.Charset iso = java.nio.charset.StandardCharsets.ISO_8859_1;
            byte[] req = "POST /p HTTP/1.1\r\nHost: legacy.test\r\nContent-Length: 7\r\n\r\na=1&b=2".getBytes(iso);
            int from = new String(req, iso).indexOf("a=1") + 2;
            IScannerInsertionPoint ip = cb.getHelpers().makeScannerInsertionPoint("a", req, from, from + 1);
            byte[] payload = "0123456789".getBytes(iso);
            byte[] built = ip.buildRequest(payload);
            int[] off = ip.getPayloadOffsets(payload);
            String text = new String(built, iso);
            cb.printOutput("point " + ip.getInsertionPointName() + " " + ip.getBaseValue() + " "
                    + new String(built, off[0], off[1] - off[0], iso) + " "
                    + (text.toLowerCase().split("content-length:", -1).length == 2 && text.contains("Content-Length: 16\r\n") && text.endsWith("a=0123456789&b=2") ? "length-fixed" : "length-wrong:" + text)
                    + (ip.getInsertionPointType() == IScannerInsertionPoint.INS_EXTENSION_PROVIDED ? " extension-type" : " other-type"));
        } catch (Throwable t) {
            cb.printOutput("makeScannerInsertionPoint failed: " + t);
        }
        // #1102 review: every body point leaves exactly one Content-Length,
        // with the new length, whether the request had none or two; a body
        // point in a chunked request is refused.
        try {
            java.nio.charset.Charset iso = java.nio.charset.StandardCharsets.ISO_8859_1;
            String[] bases = {
                "POST /p HTTP/1.1\r\nHost: legacy.test\r\n\r\na=1&b=2",
                "POST /p HTTP/1.1\r\nHost: legacy.test\r\nContent-Length: 7\r\ncontent-length: 7\r\n\r\na=1&b=2",
            };
            StringBuilder framing = new StringBuilder("framing");
            for (String b : bases) {
                byte[] req = b.getBytes(iso);
                int from = b.indexOf("a=1") + 2;
                String text = new String(cb.getHelpers().makeScannerInsertionPoint("a", req, from, from + 1)
                        .buildRequest("0123456789".getBytes(iso)), iso);
                int lengths = text.toLowerCase().split("content-length:", -1).length - 1;
                framing.append(lengths == 1 && text.contains("Content-Length: 16\r\n") && text.endsWith("a=0123456789&b=2") ? " ok" : " bad:" + text);
            }
            String chunked = "POST /p HTTP/1.1\r\nHost: legacy.test\r\nTransfer-Encoding: chunked\r\n\r\n7\r\na=1&b=2\r\n0\r\n\r\n";
            try {
                int from = chunked.indexOf("a=1") + 2;
                cb.getHelpers().makeScannerInsertionPoint("a", chunked.getBytes(iso), from, from + 1);
                framing.append(" chunked-accepted");
            } catch (IllegalArgumentException e) {
                framing.append(" chunked-refused");
            }
            cb.printOutput(framing.toString());
        } catch (Throwable t) {
            cb.printOutput("framing failed: " + t);
        }
        // #838: a passive scan of a request and response sends nothing.
        try {
            byte[] req = "GET /passive HTTP/1.1\r\nHost: legacy.test\r\n\r\n".getBytes(java.nio.charset.StandardCharsets.ISO_8859_1);
            byte[] resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".getBytes(java.nio.charset.StandardCharsets.ISO_8859_1);
            cb.doPassiveScan("legacy.test", 443, true, req, resp);
            cb.printOutput("passive queued");
        } catch (Throwable t) {
            cb.printOutput("doPassiveScan failed: " + t);
        }
    }

    @Override
    public void initialize(MontoyaApi api) {}
}
