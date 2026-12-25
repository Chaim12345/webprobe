// #1991 test extension: registers a passive check and starts an audit, both
// before initialize() returns. Compiled by the ext_host tests.

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.scanner.AuditConfiguration;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.BuiltInAuditConfiguration;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.Audit;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.scancheck.PassiveScanCheck;
import burp.api.montoya.scanner.scancheck.ScanCheckType;

public class InitAuditExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Init audit");
        api.scanner().registerPassiveScanCheck(new PassiveScanCheck() {
            public String checkName() { return "own"; }
            public AuditResult doCheck(HttpRequestResponse rr) {
                api.logging().logToError("own check ran");
                return AuditResult.auditResult();
            }
            public ConsolidationAction consolidateIssues(AuditIssue a, AuditIssue b) { return ConsolidationAction.KEEP_EXISTING; }
        }, ScanCheckType.PER_REQUEST);
        Audit audit = api.scanner().startAudit(AuditConfiguration.auditConfiguration(BuiltInAuditConfiguration.LEGACY_PASSIVE_AUDIT_CHECKS));
        audit.addRequestResponse(HttpRequestResponse.httpRequestResponse(
                HttpRequest.httpRequestFromUrl("http://127.0.0.1:9/a"),
                HttpResponse.httpResponse("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")));
    }
}
