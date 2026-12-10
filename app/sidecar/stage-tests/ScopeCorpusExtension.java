// Montoya scope and site map against Burp 2026.7.1 (#635): runs the golden
// corpus (qa/burp-captures-2026-12-09/montoya-scope/ScopeCorpus.java, kept
// identical below) and logs it as one "kcorpus" message. Compiled by the
// ext_host tests.

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.scanner.audit.issues.*;
import burp.api.montoya.sitemap.SiteMapFilter;
import java.util.*;
import java.util.function.Supplier;
import burp.api.montoya.BurpExtension;

public class ScopeCorpusExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Scope corpus");
        new Thread(() -> {
            // One message, lines joined by U+001E: the host keeps only an
            // extension's last 200 output lines.
            api.logging().logToError("kcorpus " + String.join("\u001e", ScopeCorpus.run(api)));
            api.logging().logToError("kcorpus end");
        }, "scope-corpus").start();
    }
}

/** Montoya scope and site map corpus (#635): include and exclude rules and
 *  what isInScope then answers, and what the site map returns for added
 *  messages and issues under prefix filters. Needs a live MontoyaApi with an
 *  empty project. Run inside Burp and through WebProbe's bridge; the outputs
 *  must match line for line. */
/** Montoya scope and site map corpus (#635): include and exclude rules and
 *  what isInScope then answers, and what the site map returns for added
 *  messages and issues under prefix filters. Needs a live MontoyaApi with an
 *  empty project. Run inside Burp and through WebProbe's bridge; the outputs
 *  must match line for line. */
final class ScopeCorpus {
    static List<String> out;

    static void t(String name, Supplier<Object> f) {
        String r;
        try { Object v = f.get(); r = v == null ? "null" : String.valueOf(v); }
        catch (Throwable e) { r = e.getClass().getName() + ": " + e.getMessage(); }
        out.add("sc." + name + " = " + r);
    }

    static void run(String name, Runnable f) {
        t(name, () -> { f.run(); return "ok"; });
    }

    static String urls(List<HttpRequestResponse> l) {
        List<String> u = new ArrayList<>();
        for (HttpRequestResponse x : l) u.add(x.request().url() + (x.response() == null ? "" : " " + x.response().statusCode()));
        return l.size() + " " + u;
    }

    static String sortedUrls(List<HttpRequestResponse> l) {
        List<String> u = new ArrayList<>();
        for (HttpRequestResponse x : l) u.add(x.request().url() + (x.response() == null ? "" : " " + x.response().statusCode()));
        Collections.sort(u);
        return l.size() + " " + u;
    }

    static HttpRequestResponse rr(String url, int status) {
        HttpRequest q = HttpRequest.httpRequestFromUrl(url);
        HttpResponse s = status < 0 ? null : HttpResponse.httpResponse("HTTP/1.1 " + status + " X\r\nContent-Length: 2\r\n\r\nok");
        return HttpRequestResponse.httpRequestResponse(q, s);
    }

    static final String[] PROBES = {
        "http://a.test/app/", "http://a.test/app/x?y=1", "http://a.test/apple", "http://a.test/app", "http://a.test/",
        "https://a.test/app/", "http://a.test:80/app/", "http://A.TEST/app/", "http://a.test:8080/app/", "http://b.a.test/app/",
        "http://a.test/APP/", "http://a.test/app/admin", "http://a.test/app/admin2", "http://a.test/app/admin/x",
        "https://b.test/", "https://b.test/x", "http://b.test/", "https://b.test:443/y", "https://b.test:8443/y" };

    static void probe(MontoyaApi api, String phase) {
        for (String p : PROBES) t("in." + phase + "." + p, () -> api.scope().isInScope(p));
    }

    public static List<String> run(MontoyaApi api) {
        out = new ArrayList<>();
        // scope
        probe(api, "0");
        t("in.null", () -> api.scope().isInScope(null));
        t("in.empty", () -> api.scope().isInScope(""));
        t("in.bad", () -> api.scope().isInScope("not a url"));
        run("include.app", () -> api.scope().includeInScope("http://a.test/app/"));
        probe(api, "1");
        run("include.b", () -> api.scope().includeInScope("https://b.test"));
        probe(api, "2");
        run("exclude.admin", () -> api.scope().excludeFromScope("http://a.test/app/admin"));
        probe(api, "3");
        run("include.null", () -> api.scope().includeInScope(null));
        run("include.empty", () -> api.scope().includeInScope(""));
        run("include.bad", () -> api.scope().includeInScope("not a url"));
        run("exclude.null", () -> api.scope().excludeFromScope(null));
        run("exclude.bad", () -> api.scope().excludeFromScope("not a url"));
        probe(api, "4");
        // site map
        t("sm.start", () -> api.siteMap().requestResponses().size());
        run("sm.add1", () -> api.siteMap().add(rr("http://s.test/a/b?q=1", 200)));
        run("sm.add2", () -> api.siteMap().add(rr("http://s.test/a/c", 404)));
        run("sm.add3", () -> api.siteMap().add(rr("https://s.test/a/b", 200)));
        run("sm.add4", () -> api.siteMap().add(rr("http://t.test/", -1)));
        run("sm.add5", () -> api.siteMap().add(rr("http://s.test:8080/z", 302)));
        run("sm.add.dup", () -> api.siteMap().add(rr("http://s.test/a/c", 500)));
        run("sm.add.null", () -> api.siteMap().add((HttpRequestResponse) null));
        t("sm.mid", () -> sortedUrls(api.siteMap().requestResponses()));
        run("sm.fill.query", () -> api.siteMap().add(rr("http://s.test/a/b", 201)));
        run("sm.fill.none", () -> api.siteMap().add(rr("http://t.test/", 200)));
        run("sm.add.q2", () -> api.siteMap().add(rr("http://s.test/a/b?q=2", 200)));
        run("sm.add.deep", () -> api.siteMap().add(rr("http://u.test/x/y/z?k=v", 200)));
        t("sm.all", () -> sortedUrls(api.siteMap().requestResponses()));
        for (String f : new String[] { "http://s.test/a/", "http://s.test/a", "http://s.test/", "http://s.test", "https://s.test/", "http://s.test:8080/", "http://t.test/", "http://", "", "s.test", "http://S.TEST/a/" })
            t("sm.filter." + f, () -> sortedUrls(api.siteMap().requestResponses(SiteMapFilter.prefixFilter(f))));
        t("sm.filter.null", () -> sortedUrls(api.siteMap().requestResponses(SiteMapFilter.prefixFilter(null))));
        t("sm.filter.nullFilter", () -> sortedUrls(api.siteMap().requestResponses(null)));
        t("sm.issues.start", () -> api.siteMap().issues().size());
        AuditIssue i1 = AuditIssue.auditIssue("Corpus issue", "detail", "remedy", "http://s.test/a/b", AuditIssueSeverity.LOW, AuditIssueConfidence.CERTAIN, "bg", "rbg", AuditIssueSeverity.LOW, rr("http://s.test/a/b", 200));
        AuditIssue i2 = AuditIssue.auditIssue("Other issue", "d2", null, "http://t.test/", AuditIssueSeverity.HIGH, AuditIssueConfidence.FIRM, null, null, AuditIssueSeverity.HIGH);
        run("sm.issue1", () -> api.siteMap().add(i1));
        run("sm.issue2", () -> api.siteMap().add(i2));
        run("sm.issue.dup", () -> api.siteMap().add(i1));
        run("sm.issue.null", () -> api.siteMap().add((AuditIssue) null));
        t("sm.issues", () -> { List<String> n = new ArrayList<>(); for (AuditIssue i : api.siteMap().issues()) n.add(i.name() + "@" + i.baseUrl() + "/" + i.severity()); Collections.sort(n); return n.size() + " " + n; });
        for (String f : new String[] { "http://s.test/", "http://s.test/a/b", "http://t.test/", "https://", "" })
            t("sm.issues.filter." + f, () -> { List<String> n = new ArrayList<>(); for (AuditIssue i : api.siteMap().issues(SiteMapFilter.prefixFilter(f))) n.add(i.name()); Collections.sort(n); return n.size() + " " + n; });
        t("sm.issues.in.all", () -> { int c = 0; for (HttpRequestResponse x : api.siteMap().requestResponses()) c++; return c; });
        out.add("sc.done");
        return out;
    }
}
