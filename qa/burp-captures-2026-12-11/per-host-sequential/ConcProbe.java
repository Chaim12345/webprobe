import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.AuditConfiguration;
import burp.api.montoya.scanner.BuiltInAuditConfiguration;
import burp.api.montoya.scanner.audit.Audit;
import java.util.ArrayList;
import java.util.List;

/** #1428: does a second audit on the same host, started after the first finished, repeat the per-host requests? */
public class ConcProbe implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("conc probe");
        new Thread(() -> {
            StringBuilder b = new StringBuilder();
            try {
                api.burpSuite().taskExecutionEngine().setState(burp.api.montoya.burpsuite.TaskExecutionEngine.TaskExecutionEngineState.RUNNING);
                HttpService svc = HttpService.httpService("127.0.0.1", 18783, false);
                List<Audit> audits = new ArrayList<>();
                for (int k = 1; k <= 2; k++) {
                    HttpRequest r = HttpRequest.httpRequest(svc, "GET /a" + k + "?q=1 HTTP/1.1\r\nHost: 127.0.0.1:18783\r\n\r\n");
                    Audit a = api.scanner().startAudit(AuditConfiguration.auditConfiguration(BuiltInAuditConfiguration.LEGACY_ACTIVE_AUDIT_CHECKS));
                    a.addRequest(r);
                    audits.add(a);
                    long until = System.currentTimeMillis() + 120_000;
                    Thread.sleep(3000);
                    while (System.currentTimeMillis() < until && !"finished".equalsIgnoreCase(a.statusMessage())) Thread.sleep(1000);
                    b.append("conc.a").append(k).append(".finished_at = ").append(System.currentTimeMillis() / 1000.0).append('\n');
                }
                b.append("conc.started = ").append(System.currentTimeMillis() / 1000.0).append('\n');
                long end = System.currentTimeMillis() + 5_000;
                while (System.currentTimeMillis() < end) Thread.sleep(2000);
                for (int k = 0; k < audits.size(); k++) {
                    b.append("conc.a").append(k + 1).append(".requests = ").append(audits.get(k).requestCount()).append(" status=").append(audits.get(k).statusMessage()).append('\n');
                }
                b.append("conc.done = ok\n");
            } catch (Throwable e) { b.append("FAILED ").append(e).append('\n'); }
            try { java.nio.file.Files.writeString(java.nio.file.Path.of("./burp-out.txt"), b.toString()); }
            catch (Exception e) { api.logging().logToError(e.toString()); }
        }, "conc-probe").start();
    }
}
