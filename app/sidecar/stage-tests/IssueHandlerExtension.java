// R-20: Scanner.registerAuditIssueHandler through the public Montoya API.
// A purpose-built test extension, not evidence of unmodified BApp parity.
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

public class IssueHandlerExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Audit issue handler regression");
        api.scanner().registerAuditIssueHandler(issue -> {
            StringBuilder messages = new StringBuilder();
            for (var rr : issue.requestResponses()) messages.append(rr.request().url()).append(' ').append(rr.statusCode());
            api.logging().logToError("audit issue handler saw: " + issue.name() + " @ " + issue.baseUrl() + " [" + messages + "]");
        });
        api.logging().logToError("audit issue handler registered");
    }
}
