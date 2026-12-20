package burp;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.AuditConfiguration;
import burp.api.montoya.scanner.BuiltInAuditConfiguration;
import burp.api.montoya.scanner.audit.Audit;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import java.nio.file.Files;
import java.nio.file.Path;

/** #1185: Burp's own audit verdict on the demo-target upload previews. */
public class Audit1185 implements BurpExtension {
    static final Path OUT = Path.of("/var/tmp/m940/audit1185.txt");

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("audit1185");
        new Thread(() -> run(api), "audit1185").start();
    }

    static void run(MontoyaApi api) {
        StringBuilder out = new StringBuilder();
        String[] paths = {"/ij/safe/upload/preview", "/ij/upload/preview"};
        java.util.List<Audit> audits = new java.util.ArrayList<>();
        try {
            String body = "--burpsyUpload\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"notes.txt\"\r\n"
                    + "Content-Type: text/plain\r\n\r\nhello\r\n--burpsyUpload--\r\n";
            for (String p : paths) {
                HttpRequest req = HttpRequest.httpRequest(HttpService.httpService("127.0.0.1", 18095, false),
                        "POST " + p + " HTTP/1.1\r\nHost: 127.0.0.1:18095\r\n"
                        + "Content-Type: multipart/form-data; boundary=burpsyUpload\r\n"
                        + "Content-Length: " + body.length() + "\r\n\r\n" + body);
                Audit a = api.scanner().startAudit(
                        AuditConfiguration.auditConfiguration(BuiltInAuditConfiguration.LEGACY_ACTIVE_AUDIT_CHECKS));
                a.addRequest(req);
                audits.add(a);
            }
            int last = -1, stable = 0;
            for (int i = 0; i < 720 && stable < 24; i++) {
                Thread.sleep(5000);
                int c = 0;
                for (Audit a : audits) c += a.requestCount();
                stable = (c == last && c > 0) ? stable + 1 : 0;
                last = c;
            }
            out.append("requests=").append(last).append('\n');
        } catch (Throwable t) {
            out.append("ERROR start/wait ").append(t).append('\n');
        }
        for (Audit a : audits) {
            try {
                out.append("status=").append(a.statusMessage()).append('\n');
            } catch (Throwable t) {
                out.append("statusMessage() threw ").append(t).append('\n');
            }
            try {
                out.append("audit.issues()=").append(a.issues().size()).append('\n');
            } catch (Throwable t) {
                out.append("issues() threw ").append(t).append('\n');
            }
        }
        try {
            for (AuditIssue is : api.siteMap().issues()) {
                String u = String.valueOf(is.baseUrl());
                if (!u.contains("/upload/preview")) continue;
                out.append(u).append(" | ").append(is.name()).append(" | ").append(is.severity())
                        .append(" | ").append(is.confidence()).append(" | ")
                        .append(String.valueOf(is.detail()).replaceAll("<[^>]+>", " ").replaceAll("\\s+", " "))
                        .append('\n');
            }
        } catch (Throwable t) {
            out.append("siteMap().issues() threw ").append(t).append('\n');
        }
        try {
            Files.writeString(OUT, out.toString());
        } catch (Exception ignored) {
        }
        api.burpSuite().shutdown();
    }
}
