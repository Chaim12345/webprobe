// M4 rows 9-10 (#612): the built-in audit configuration and the ranges of
// addRequest(request, ranges) reach WebProbe, and insertionPointCount()
// reports the points attacked. A purpose-built test extension, not evidence
// of unmodified BApp parity.
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Range;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.AuditConfiguration;
import burp.api.montoya.scanner.BuiltInAuditConfiguration;
import burp.api.montoya.scanner.audit.Audit;

import java.util.List;
import java.util.function.Predicate;

public class AuditConfigExtension implements BurpExtension {
    private static void settle(Audit audit, Predicate<String> done) throws InterruptedException {
        for (int i = 0; i < 600 && !done.test(audit.statusMessage()); i++) Thread.sleep(100);
    }

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("audit configuration regression");
        HttpRequest request = api.proxy().history().get(0).finalRequest();
        Thread run = new Thread(() -> {
            try {
                // Passive: checked, nothing sent, no insertion point attacked.
                Audit passive = api.scanner().startAudit(AuditConfiguration.auditConfiguration(BuiltInAuditConfiguration.LEGACY_PASSIVE_AUDIT_CHECKS));
                passive.addRequestResponse(burp.api.montoya.http.message.HttpRequestResponse.httpRequestResponse(request, api.proxy().history().get(0).originalResponse()));
                settle(passive, s -> s.contains("no request was sent"));
                api.logging().logToError("passive: " + passive.statusMessage() + " points=" + passive.insertionPointCount() + " requests=" + passive.requestCount());

                // Ranges that cover no insertion point: nothing attacked, said so.
                Audit none = api.scanner().startAudit(AuditConfiguration.auditConfiguration(BuiltInAuditConfiguration.LEGACY_ACTIVE_AUDIT_CHECKS));
                none.addRequest(request, List.of(Range.range(0, 2)));
                settle(none, s -> s.contains("nothing was attacked"));
                api.logging().logToError("unmatched: " + none.statusMessage() + " points=" + none.insertionPointCount());

                // A range over the value of q: only that point is attacked.
                int at = request.toString().indexOf("q=1") + 2;
                Audit ranged = api.scanner().startAudit(AuditConfiguration.auditConfiguration(BuiltInAuditConfiguration.LEGACY_ACTIVE_AUDIT_CHECKS));
                ranged.addRequest(request, List.of(Range.range(at, at + 1)));
                settle(ranged, s -> s.equals("Audit finished"));
                api.logging().logToError("ranged: " + ranged.statusMessage() + " points=" + ranged.insertionPointCount());
                api.logging().logToError("audit config regression done");
            } catch (Throwable t) {
                api.logging().logToError("audit config regression failed: " + t);
            }
        }, "audit-config");
        run.setDaemon(true);
        run.start();
    }
}
