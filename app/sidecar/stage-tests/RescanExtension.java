// #1854 test extension: a passive check per host and one per request, each
// with an issue for every message and KEEP_EXISTING for a known one.
// Compiled by the ext_host tests.

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.scanner.scancheck.PassiveScanCheck;
import burp.api.montoya.scanner.scancheck.ScanCheckType;

import java.util.List;

public class RescanExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Rescan");
        api.scanner().registerPassiveScanCheck(check("per host"), ScanCheckType.PER_HOST);
        api.scanner().registerPassiveScanCheck(check("per request"), ScanCheckType.PER_REQUEST);
    }

    private static PassiveScanCheck check(String name) {
        return new PassiveScanCheck() {
            public String checkName() { return name; }
            public AuditResult doCheck(HttpRequestResponse rr) {
                return AuditResult.auditResult(AuditIssue.auditIssue(name, "Always.", null, rr.request().url(),
                        AuditIssueSeverity.LOW, AuditIssueConfidence.FIRM, null, null, AuditIssueSeverity.LOW, List.of(rr)));
            }
            public ConsolidationAction consolidateIssues(AuditIssue a, AuditIssue b) { return ConsolidationAction.KEEP_EXISTING; }
        };
    }
}
