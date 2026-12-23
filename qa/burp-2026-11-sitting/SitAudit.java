import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.burpsuite.TaskExecutionEngine;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.AuditConfiguration;
import burp.api.montoya.scanner.BuiltInAuditConfiguration;
import burp.api.montoya.scanner.audit.Audit;
import burp.api.montoya.scanner.audit.issues.AuditIssue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.stream.Stream;

/** One active audit of the raw requests in a directory, loopback only, then
 *  every issue and the request that shows it as JSON. System properties:
 *  sit.job (directory of *.req files) and sit.out (result file). */
public class SitAudit implements BurpExtension {
    private static final long LIMIT_MS = 3 * 3600_000L;
    // Longer than the client-desync check's pause of about a minute.
    private static final long QUIET_MS = 90_000L;
    private static final long GIVE_UP_MS = 300_000L;

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("rv-sitting audit");
        String job = System.getProperty("sit.job");
        String out = System.getProperty("sit.out");
        if (job == null || out == null) {
            api.logging().logToError("sit.job and sit.out must be set");
            return;
        }
        Thread worker = new Thread(() -> run(api, Path.of(job), Path.of(out)), "rv-sitting");
        worker.setDaemon(true);
        worker.start();
    }

    private void run(MontoyaApi api, Path job, Path out) {
        String result;
        try {
            api.burpSuite().taskExecutionEngine()
                    .setState(TaskExecutionEngine.TaskExecutionEngineState.RUNNING);
            List<HttpRequest> requests = load(job);
            Audit audit = api.scanner().startAudit(AuditConfiguration.auditConfiguration(
                    BuiltInAuditConfiguration.LEGACY_ACTIVE_AUDIT_CHECKS));
            for (HttpRequest request : requests) {
                audit.addRequest(request);
            }
            String status = await(audit);
            result = report(api, audit, requests.size(), status);
        } catch (Exception e) {
            result = "{\"error\":" + quote(e.toString()) + "}";
        }
        try {
            Path part = Path.of(out + ".part");
            Files.writeString(part, result);
            Files.move(part, out, StandardCopyOption.ATOMIC_MOVE);
        } catch (Exception e) {
            api.logging().logToError(e.toString());
        }
    }

    private static List<HttpRequest> load(Path job) throws Exception {
        List<Path> files;
        try (Stream<Path> listed = Files.list(job)) {
            files = listed.filter(p -> p.toString().endsWith(".req")).sorted().toList();
        }
        List<HttpRequest> requests = new ArrayList<>();
        for (Path file : files) {
            byte[] raw = Files.readAllBytes(file);
            String host = null;
            for (String line : new String(raw, StandardCharsets.ISO_8859_1).split("\r\n")) {
                if (line.toLowerCase(Locale.ROOT).startsWith("host:")) {
                    host = line.substring(5).trim();
                    break;
                }
            }
            if (host == null || !host.startsWith("127.0.0.1:")) {
                throw new IllegalArgumentException("not a loopback request: " + file);
            }
            int port = Integer.parseInt(host.substring("127.0.0.1:".length()));
            requests.add(HttpRequest.httpRequest(
                    HttpService.httpService("127.0.0.1", port, false), ByteArray.byteArray(raw)));
        }
        if (requests.isEmpty()) {
            throw new IllegalArgumentException("no *.req files in " + job);
        }
        return requests;
    }

    private static String await(Audit audit) throws InterruptedException {
        long end = System.currentTimeMillis() + LIMIT_MS;
        long still = System.currentTimeMillis();
        int last = -1;
        while (System.currentTimeMillis() < end) {
            Thread.sleep(5000);
            int sent = audit.requestCount();
            String status = String.valueOf(audit.statusMessage()).toLowerCase(Locale.ROOT);
            if (sent != last) {
                last = sent;
                still = System.currentTimeMillis();
            }
            long quiet = System.currentTimeMillis() - still;
            if (quiet > QUIET_MS && (status.contains("finish") || status.contains("complete"))) {
                return status;
            }
            if (sent > 0 && quiet > GIVE_UP_MS) {
                return "quiet: " + status;
            }
        }
        return "time limit";
    }

    private static String report(MontoyaApi api, Audit audit, int items, String status) {
        StringBuilder json = new StringBuilder("{\"status\":").append(quote(status))
                .append(",\"items\":").append(items)
                .append(",\"requestCount\":").append(audit.requestCount())
                .append(",\"errorCount\":").append(audit.errorCount())
                .append(",\"issues\":[");
        String comma = "";
        // Audit.issues() was empty on 2026.7.3, so read the site map.
        for (AuditIssue issue : api.siteMap().issues()) {
            json.append(comma).append("{\"name\":").append(quote(issue.name()))
                    .append(",\"severity\":").append(quote(String.valueOf(issue.severity())))
                    .append(",\"confidence\":").append(quote(String.valueOf(issue.confidence())))
                    .append(",\"url\":").append(quote(issue.baseUrl()))
                    .append(",\"detail\":").append(quote(String.valueOf(issue.detail())))
                    .append(",\"requests\":[");
            String inner = "";
            for (HttpRequestResponse shown : issue.requestResponses()) {
                byte[] bytes = shown.request().toByteArray().getBytes();
                json.append(inner).append(quote(Base64.getEncoder().encodeToString(bytes)));
                inner = ",";
            }
            json.append("]}");
            comma = ",";
        }
        return json.append("]}").toString();
    }

    private static String quote(String text) {
        StringBuilder b = new StringBuilder("\"");
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '"' || c == '\\') {
                b.append('\\').append(c);
            } else if (c < 0x20) {
                b.append(String.format("\\u%04x", (int) c));
            } else {
                b.append(c);
            }
        }
        return b.append('"').toString();
    }
}
