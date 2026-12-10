// Montoya AuditIssue against Burp 2026.7.1 (#635): runs the golden corpus
// (qa/burp-captures-2026-12-09/montoya-issues/AuditIssueCorpus.java, kept
// identical below) and logs one "icorpus" line per result. Compiled by the
// ext_host tests.

import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueDefinition;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import java.util.*;
import java.util.function.Supplier;
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

public class AuditIssueCorpusExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("AuditIssue corpus");
        for (String l : AuditIssueCorpus.run()) api.logging().logToError("icorpus " + l);
        api.logging().logToError("icorpus end");
    }
}

/** Montoya AuditIssue and AuditIssueDefinition corpus: each line is a call
 *  and what it gave, or the exception it threw. Run against Burp's own
 *  classes (through its object factory) and through WebProbe's bridge; the
 *  outputs must match line for line. */
final class AuditIssueCorpus {
    static List<String> out;

    static String show(Object v) {
        if (v == null) return "null";
        if (v instanceof HttpService s) return "svc(" + s.host() + "," + s.port() + "," + s.secure() + ")";
        if (v instanceof HttpRequestResponse rr) return "rr(" + rr.request().url() + "," + (rr.response() == null ? "-" : rr.response().statusCode()) + ")";
        if (v instanceof List<?> l) { List<String> s = new ArrayList<>(); for (Object o : l) s.add(show(o)); return s.toString(); }
        if (v instanceof AuditIssueDefinition d) return "def(" + d.name() + "|" + d.background() + "|" + d.remediation() + "|" + d.typicalSeverity() + "|" + d.typeIndex() + ")";
        return String.valueOf(v);
    }

    static void t(String name, Supplier<Object> f) {
        String r;
        try {
            r = show(f.get());
        } catch (Throwable e) {
            r = e.getClass().getName() + ": " + e.getMessage();
        }
        out.add("ai." + name + " = " + r);
    }

    static HttpRequestResponse rr(String url, int status) {
        java.net.URI u = java.net.URI.create(url);
        boolean tls = u.getScheme().equals("https");
        HttpService svc = HttpService.httpService(u.getHost(), u.getPort() == -1 ? (tls ? 443 : 80) : u.getPort(), tls);
        HttpRequest q = HttpRequest.httpRequest(svc, "GET " + u.getRawPath() + " HTTP/1.1\r\nHost: " + u.getHost() + "\r\n\r\n");
        HttpResponse s = status == 0 ? null : HttpResponse.httpResponse("HTTP/1.1 " + status + " OK\r\nContent-Length: 0\r\n\r\n");
        return HttpRequestResponse.httpRequestResponse(q, s);
    }

    static AuditIssue issue(String url, AuditIssueSeverity sev, AuditIssueConfidence conf, HttpRequestResponse... rrs) {
        return AuditIssue.auditIssue("Name", "Detail", "Remediation", url, sev, conf, "Background", "RemBackground", AuditIssueSeverity.LOW, rrs);
    }

    public static List<String> run() {
        out = new ArrayList<>();
        AuditIssue a = issue("https://example.test/a/b?q=1", AuditIssueSeverity.HIGH, AuditIssueConfidence.FIRM, rr("https://example.test/a", 200));
        t("name", a::name);
        t("detail", a::detail);
        t("remediation", a::remediation);
        t("baseUrl", a::baseUrl);
        t("service", a::httpService);
        t("severity", a::severity);
        t("confidence", a::confidence);
        t("rrs", a::requestResponses);
        t("interactions", a::collaboratorInteractions);
        t("def", a::definition);
        t("rrs.add", () -> { a.requestResponses().add(rr("http://x.test/", 0)); return a.requestResponses().size(); });
        t("interactions.add", () -> { a.collaboratorInteractions().add(null); return a.collaboratorInteractions().size(); });
        t("svc.http", () -> issue("http://example.test/", AuditIssueSeverity.LOW, AuditIssueConfidence.CERTAIN).httpService());
        t("svc.port", () -> issue("http://example.test:8443/x", AuditIssueSeverity.LOW, AuditIssueConfidence.CERTAIN).httpService());
        t("svc.https.port", () -> issue("https://example.test:80/", AuditIssueSeverity.LOW, AuditIssueConfidence.CERTAIN).httpService());
        t("svc.upper", () -> issue("HTTPS://Example.TEST/", AuditIssueSeverity.LOW, AuditIssueConfidence.CERTAIN).httpService());
        t("svc.ipv6", () -> issue("http://[::1]:81/", AuditIssueSeverity.LOW, AuditIssueConfidence.CERTAIN).httpService());
        t("svc.noscheme", () -> issue("example.test/x", AuditIssueSeverity.LOW, AuditIssueConfidence.CERTAIN).httpService());
        t("svc.bad", () -> issue("not a url", AuditIssueSeverity.LOW, AuditIssueConfidence.CERTAIN).httpService());
        t("svc.empty", () -> issue("", AuditIssueSeverity.LOW, AuditIssueConfidence.CERTAIN).httpService());
        t("svc.null", () -> issue(null, AuditIssueSeverity.LOW, AuditIssueConfidence.CERTAIN).httpService());
        t("baseUrl.null", () -> issue(null, AuditIssueSeverity.LOW, AuditIssueConfidence.CERTAIN).baseUrl());
        t("sev.null", () -> issue("http://e.test/", null, AuditIssueConfidence.CERTAIN).severity());
        t("conf.null", () -> issue("http://e.test/", AuditIssueSeverity.LOW, null).confidence());
        t("rrs.none", () -> issue("http://e.test/", AuditIssueSeverity.LOW, AuditIssueConfidence.CERTAIN).requestResponses());
        t("rrs.nullArray", () -> issue("http://e.test/", AuditIssueSeverity.LOW, AuditIssueConfidence.CERTAIN, (HttpRequestResponse[]) null).requestResponses());
        t("rrs.nullItem", () -> issue("http://e.test/", AuditIssueSeverity.LOW, AuditIssueConfidence.CERTAIN, (HttpRequestResponse) null).requestResponses());
        t("rrs.two", () -> issue("http://e.test/", AuditIssueSeverity.LOW, AuditIssueConfidence.CERTAIN, rr("http://e.test/1", 200), rr("http://e.test/2", 0)).requestResponses());
        t("rrs.list", () -> AuditIssue.auditIssue("N", "D", "R", "http://e.test/", AuditIssueSeverity.MEDIUM, AuditIssueConfidence.TENTATIVE, "B", "RB", AuditIssueSeverity.HIGH, List.of(rr("http://e.test/3", 404))).requestResponses());
        t("rrs.list.null", () -> AuditIssue.auditIssue("N", "D", "R", "http://e.test/", AuditIssueSeverity.MEDIUM, AuditIssueConfidence.TENTATIVE, "B", "RB", AuditIssueSeverity.HIGH, (List<HttpRequestResponse>) null).requestResponses());
        t("rrs.list.copy", () -> { List<HttpRequestResponse> l = new ArrayList<>(); l.add(rr("http://e.test/4", 200)); AuditIssue x = AuditIssue.auditIssue("N", "D", "R", "http://e.test/", AuditIssueSeverity.MEDIUM, AuditIssueConfidence.TENTATIVE, "B", "RB", AuditIssueSeverity.HIGH, l); l.add(rr("http://e.test/5", 200)); return x.requestResponses().size(); });
        t("name.null", () -> AuditIssue.auditIssue(null, "D", "R", "http://e.test/", AuditIssueSeverity.LOW, AuditIssueConfidence.FIRM, "B", "RB", AuditIssueSeverity.LOW).name());
        t("detail.null", () -> AuditIssue.auditIssue("N", null, null, "http://e.test/", AuditIssueSeverity.LOW, AuditIssueConfidence.FIRM, null, null, null).detail());
        t("def.nulls", () -> AuditIssue.auditIssue("N", null, null, "http://e.test/", AuditIssueSeverity.LOW, AuditIssueConfidence.FIRM, null, null, null).definition());
        t("def.name.null", () -> AuditIssue.auditIssue(null, "D", "R", "http://e.test/", AuditIssueSeverity.LOW, AuditIssueConfidence.FIRM, "B", "RB", AuditIssueSeverity.LOW).definition());
        t("eq.same", () -> issue("http://e.test/", AuditIssueSeverity.LOW, AuditIssueConfidence.FIRM).equals(issue("http://e.test/", AuditIssueSeverity.LOW, AuditIssueConfidence.FIRM)));
        t("eq.self", () -> a.equals(a));
        t("hash.same", () -> issue("http://e.test/", AuditIssueSeverity.LOW, AuditIssueConfidence.FIRM).hashCode() == issue("http://e.test/", AuditIssueSeverity.LOW, AuditIssueConfidence.FIRM).hashCode());
        t("str.hasName", () -> String.valueOf(a).contains("Name"));
        t("defn", () -> AuditIssueDefinition.auditIssueDefinition("DN", "DB", "DR", AuditIssueSeverity.INFORMATION));
        t("defn.nulls", () -> AuditIssueDefinition.auditIssueDefinition(null, null, null, null));
        t("defn.eq", () -> AuditIssueDefinition.auditIssueDefinition("DN", "DB", "DR", AuditIssueSeverity.INFORMATION).equals(AuditIssueDefinition.auditIssueDefinition("DN", "DB", "DR", AuditIssueSeverity.INFORMATION)));
        t("sev.values", () -> Arrays.toString(AuditIssueSeverity.values()));
        t("conf.values", () -> Arrays.toString(AuditIssueConfidence.values()));
        out.add("ai.done");
        return out;
    }
}
