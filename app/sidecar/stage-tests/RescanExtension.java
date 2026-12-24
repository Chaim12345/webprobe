// #1854: one active check per request and one per host, each reporting the
// same issue every time and keeping the earlier one of two.

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.Http;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.scanner.scancheck.ActiveScanCheck;
import burp.api.montoya.scanner.scancheck.ScanCheckType;

public class RescanExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Rescan");
        register(api, "Rescan per request", ScanCheckType.PER_REQUEST);
        register(api, "Rescan per host", ScanCheckType.PER_HOST);
    }

    private static void register(MontoyaApi api, String name, ScanCheckType type) {
        api.scanner().registerActiveScanCheck(new ActiveScanCheck() {
            public String checkName() { return name; }
            public AuditResult doCheck(HttpRequestResponse base, AuditInsertionPoint point, Http http) {
                return AuditResult.auditResult(AuditIssue.auditIssue(name, "detail", null, base.request().url(),
                        AuditIssueSeverity.LOW, AuditIssueConfidence.FIRM, null, null, AuditIssueSeverity.LOW, base));
            }
            public ConsolidationAction consolidateIssues(AuditIssue a, AuditIssue b) { return ConsolidationAction.KEEP_EXISTING; }
        }, type);
    }
}
