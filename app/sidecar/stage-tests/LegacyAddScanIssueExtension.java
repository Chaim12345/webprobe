// Legacy IBurpExtenderCallbacks.addScanIssue (#1001): an extension of the old
// API reports an issue (Param Miner's DiscoveredParam.report does) and
// WebProbe records it. Dual entry, compiled against the user-supplied Burp
// jar; no legacy interface source is committed.

import burp.IBurpExtender;
import burp.IBurpExtenderCallbacks;
import burp.IHttpRequestResponse;
import burp.IHttpService;
import burp.IScanIssue;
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
    }

    @Override
    public void initialize(MontoyaApi api) {}
}
