import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.AuditConfiguration;
import burp.api.montoya.scanner.BuiltInAuditConfiguration;
import burp.api.montoya.scanner.audit.Audit;
import java.util.ArrayList;
import java.util.List;

/** #1428: does pausing the task execution engine hold audits that are already running? */
public class PauseProbe implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("pause probe");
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
                }
                b.append("pause.started = ").append(System.currentTimeMillis() / 1000.0).append('\n');
                Thread.sleep(20_000);
                b.append("pause.at = ").append(System.currentTimeMillis() / 1000.0).append('\n');
                api.burpSuite().taskExecutionEngine().setState(burp.api.montoya.burpsuite.TaskExecutionEngine.TaskExecutionEngineState.PAUSED);
                Thread.sleep(30_000);
                b.append("resume.at = ").append(System.currentTimeMillis() / 1000.0).append('\n');
                api.burpSuite().taskExecutionEngine().setState(burp.api.montoya.burpsuite.TaskExecutionEngine.TaskExecutionEngineState.RUNNING);
                Thread.sleep(20_000);
                for (int k = 0; k < audits.size(); k++) {
                    b.append("pause.a").append(k + 1).append(".requests = ").append(audits.get(k).requestCount()).append(" status=").append(audits.get(k).statusMessage()).append('\n');
                }
                b.append("pause.done = ok\n");
            } catch (Throwable e) { b.append("FAILED ").append(e).append('\n'); }
            try { java.nio.file.Files.writeString(java.nio.file.Path.of("./burp-out.txt"), b.toString()); }
            catch (Exception e) { api.logging().logToError(e.toString()); }
        }, "pause-probe").start();
    }
}
