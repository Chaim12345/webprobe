import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.*;
import burp.api.montoya.scanner.audit.Audit;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import java.util.*;

/** Timing spot check: one active audit of GET /item?id=1 on the loopback
 *  server, then the issues it reported. */
public class SpoofExt implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Spoof spot check");
        new Thread(() -> {
            StringBuilder b = new StringBuilder();
            try {
                // An earlier run may have left the task engine paused.
                api.burpSuite().taskExecutionEngine().setState(burp.api.montoya.burpsuite.TaskExecutionEngine.TaskExecutionEngineState.RUNNING);
                HttpService svc = HttpService.httpService("127.0.0.1", 18795, false);
                // The target path and query, from /var/tmp/tmg/target when present.
                Audit a = api.scanner().startAudit(AuditConfiguration.auditConfiguration(BuiltInAuditConfiguration.LEGACY_ACTIVE_AUDIT_CHECKS));
                for (String target : new String[]{"/search?q=hello&id=1", "/search?sort=name&tpl=x"}) {
                    a.addRequest(HttpRequest.httpRequest(svc, "GET " + target + " HTTP/1.1\r\nHost: 127.0.0.1:18795\r\n\r\n"));
                }
                long end = System.currentTimeMillis() + 1500_000L;
                int last = -1; long still = System.currentTimeMillis();
                while (System.currentTimeMillis() < end) {
                    Thread.sleep(2000);
                    int c = a.requestCount();
                    String s = String.valueOf(a.statusMessage()).toLowerCase(Locale.ROOT);
                    if (c != last) { last = c; still = System.currentTimeMillis(); }
                    if (System.currentTimeMillis() - still > 15000 && (s.contains("finish") || s.contains("complete"))) break;
                    if (System.currentTimeMillis() - still > 120000) break;
                }
                b.append("timing.status = ").append(a.statusMessage()).append('\n');
                b.append("timing.requestCount = ").append(a.requestCount()).append('\n');
                List<AuditIssue> is = new ArrayList<>();
                try { is.addAll(a.issues()); } catch (UnsupportedOperationException e) { }
                if (is.isEmpty()) is.addAll(api.siteMap().issues());
                for (AuditIssue i : is) {
                    b.append("timing.issue = ").append(i.name()).append(" | ").append(i.severity()).append(" | ").append(i.confidence()).append('\n');
                    b.append("timing.url = ").append(i.baseUrl()).append(" | reqs=").append(i.requestResponses().size()).append('\n');
                    b.append("timing.detail = ").append(String.valueOf(i.detail()).replace('\n', ' ')).append('\n');
                }
                b.append("timing.done = ok\n");
            } catch (Throwable e) { b.append("FAILED ").append(e).append('\n'); }
            try { java.nio.file.Files.writeString(java.nio.file.Path.of("/var/tmp/spoof/burp-out.txt"), b.toString()); }
            catch (Exception e) { api.logging().logToError(e.toString()); }
            // Montoya only offers a prompting shutdown; this throwaway run ends the JVM.
            Runtime.getRuntime().halt(0);
        }, "timing-spot").start();
    }
}
