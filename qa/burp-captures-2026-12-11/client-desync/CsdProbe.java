import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.AuditConfiguration;
import burp.api.montoya.scanner.BuiltInAuditConfiguration;
import burp.api.montoya.scanner.audit.Audit;

/** #1419: does Burp's legacy active audit send its client-side desync pair, over HTTP and over HTTPS? */
public class CsdProbe implements BurpExtension {
    static final boolean PASSIVE_FIRST = true;
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("csd probe");
        new Thread(() -> {
            StringBuilder b = new StringBuilder();
            try {
                api.burpSuite().taskExecutionEngine().setState(burp.api.montoya.burpsuite.TaskExecutionEngine.TaskExecutionEngineState.RUNNING);
                for (boolean tls : new boolean[] {false}) {
                    int port = tls ? 18781 : 18782;
                    HttpService svc = HttpService.httpService("127.0.0.1", port, tls);
                    HttpRequest r = HttpRequest.httpRequest(svc, "GET /x?q=1 HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\n\r\n");
                    if (PASSIVE_FIRST) {
                        Audit pa = api.scanner().startAudit(AuditConfiguration.auditConfiguration(BuiltInAuditConfiguration.LEGACY_PASSIVE_AUDIT_CHECKS));
                        pa.addRequestResponse(api.http().sendRequest(r));
                        Thread.sleep(15_000);
                    }
                    Audit a = api.scanner().startAudit(AuditConfiguration.auditConfiguration(BuiltInAuditConfiguration.LEGACY_ACTIVE_AUDIT_CHECKS));
                    a.addRequest(r);
                    long end = System.currentTimeMillis() + 150_000;
                    while (System.currentTimeMillis() < end) Thread.sleep(2000);
                    b.append("probe.").append(tls ? "https" : "http").append(".requests = ").append(a.requestCount()).append('\n');
                    b.append("probe.").append(tls ? "https" : "http").append(".issues = ");
                    final int p = port;
                    api.siteMap().issues().forEach(i -> { if (i.baseUrl().contains(":" + p)) b.append(i.name()).append("|"); });
                    b.append('\n');
                }
                b.append("probe.done = ok\n");
            } catch (Throwable e) { b.append("FAILED ").append(e).append('\n'); }
            try { java.nio.file.Files.writeString(java.nio.file.Path.of("./burp-out.txt"), b.toString()); }
            catch (Exception e) { api.logging().logToError(e.toString()); }
        }, "csd-probe").start();
    }
}
