// Montoya scanner against Burp 2026.7.1 (#635): runs the golden corpus
// (qa/burp-captures-2026-12-09/montoya-scanner/ScanCorpus.java, kept
// identical below but for the class name) and logs it as one "scancorpus"
// message. Compiled by the ext_host tests; the test serves the corpus web
// server on 127.0.0.1:18779 as srv.py does.

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.Range;
import burp.api.montoya.http.Http;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.*;
import burp.api.montoya.scanner.audit.Audit;
import burp.api.montoya.scanner.audit.insertionpoint.*;
import burp.api.montoya.scanner.audit.issues.*;
import burp.api.montoya.scanner.scancheck.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.Supplier;

public class ScanCorpusExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Scan corpus");
        new Thread(() -> {
            List<String> lines;
            try { lines = ScanCorpusRun.run(api); }
            catch (Throwable e) { lines = List.of("FAILED " + e); }
            // One message, lines joined by U+001E: the host keeps only an
            // extension's last 200 output lines.
            api.logging().logToError("scancorpus " + String.join("\u001e", lines));
            api.logging().logToError("scancorpus end");
        }, "scan-corpus").start();
    }
}

/** Montoya scanner corpus (#635): which extension scan checks Burp calls in
 *  an audit an extension starts, with which base requests and insertion
 *  points, what a custom insertion point provider is asked, how payloads
 *  are built into requests, consolidation, and what issue handlers and the
 *  audit report. Target: the loopback corpus server on 127.0.0.1:18779.
 *  Sets are sorted, so thread order does not matter. */
class ScanCorpusRun {
    static List<String> out;
    static final Map<String, Set<String>> SEEN = new ConcurrentHashMap<>();
    static final Map<String, Integer> COUNT = new ConcurrentHashMap<>();

    static void t(String name, Supplier<Object> f) {
        String r;
        try { Object v = f.get(); r = v == null ? "null" : String.valueOf(v); }
        catch (Throwable e) { r = e.getClass().getName() + ": " + e.getMessage(); }
        out.add("scan." + name + " = " + r);
    }

    static void see(String key, String what) {
        SEEN.computeIfAbsent(key, k -> new ConcurrentSkipListSet<>()).add(what);
        COUNT.merge(key + " " + what, 1, Integer::sum);
    }

    static String path(HttpRequestResponse rr) {
        HttpRequest q = rr.request();
        return q.method() + " " + q.path();
    }

    static String point(AuditInsertionPoint p) {
        String type;
        try { type = String.valueOf(p.type()); } catch (Throwable e) { type = e.getClass().getSimpleName(); }
        return p.name() + "|" + type + "|" + p.baseValue();
    }

    static AuditIssue issue(String name, HttpRequestResponse rr) {
        return AuditIssue.auditIssue(name, "corpus detail", null, rr.request().url(), AuditIssueSeverity.LOW,
                AuditIssueConfidence.CERTAIN, null, null, AuditIssueSeverity.LOW, rr);
    }

    static final String BASE = "http://127.0.0.1:18779";

    public static List<String> run(MontoyaApi api) throws Exception {
        out = new ArrayList<>();
        HttpService svc = HttpService.httpService("127.0.0.1", 18779, false);
        t("reg.active.null", () -> api.scanner().registerActiveScanCheck(null, ScanCheckType.PER_REQUEST) != null);
        t("reg.passive.null", () -> api.scanner().registerPassiveScanCheck(null, ScanCheckType.PER_REQUEST) != null);
        t("reg.provider.null", () -> api.scanner().registerInsertionPointProvider(null) != null);
        t("reg.handler.null", () -> api.scanner().registerAuditIssueHandler(null) != null);

        for (ScanCheckType type : ScanCheckType.values()) {
            String k = "active." + type;
            t("reg." + k, () -> api.scanner().registerActiveScanCheck(new ActiveScanCheck() {
                public String checkName() { return "corpus " + k; }
                public AuditResult doCheck(HttpRequestResponse base, AuditInsertionPoint p, Http http) {
                    see(k, path(base) + (type == ScanCheckType.PER_INSERTION_POINT ? " @ " + point(p) : (p == null ? " @ null" : " @ point")));
                    if (type == ScanCheckType.PER_INSERTION_POINT && p != null && ("a".equals(p.name()) || p.name().startsWith("corpus"))) {
                        HttpRequest q = p.buildHttpRequestWithPayload(ByteArray.byteArray("ZZ"));
                        see("payload." + p.name(), q.method() + " " + q.path() + " body=" + q.bodyToString());
                        List<Range> h = p.issueHighlights(ByteArray.byteArray("ZZ"));
                        see("highlight." + p.name(), h == null ? "null" : h.toString());
                        var sent = http.sendRequest(q);
                        see("sent." + p.name(), sent.response() == null ? "no response" : String.valueOf(sent.response().statusCode()));
                    }
                    if (type == ScanCheckType.PER_REQUEST) return AuditResult.auditResult(issue("Corpus active", base));
                    return AuditResult.auditResult();
                }
                public ConsolidationAction consolidateIssues(AuditIssue a, AuditIssue b) {
                    see("consolidate." + k, a.name() + " vs " + b.name() + " new=" + firstLine(a) + " old=" + firstLine(b));
                    return ConsolidationAction.KEEP_EXISTING;
                }
            }, type).isRegistered());
            String pk = "passive." + type;
            t("reg." + pk, () -> api.scanner().registerPassiveScanCheck(new PassiveScanCheck() {
                public String checkName() { return "corpus " + pk; }
                public AuditResult doCheck(HttpRequestResponse base) {
                    see(pk, path(base) + " resp=" + (base.response() == null ? "null" : base.response().statusCode()));
                    // The count audits (origin 127.0.0.2) only measure insertion
                    // points: no issue, so they add no consolidation calls.
                    if (type == ScanCheckType.PER_REQUEST && !"127.0.0.2".equals(base.request().httpService().host()))
                        return AuditResult.auditResult(issue("Corpus passive", base));
                    return AuditResult.auditResult();
                }
                public ConsolidationAction consolidateIssues(AuditIssue a, AuditIssue b) {
                    see("consolidate." + pk, a.name() + " vs " + b.name() + " new=" + firstLine(a) + " old=" + firstLine(b));
                    return ConsolidationAction.KEEP_EXISTING;
                }
            }, type).isRegistered());
        }
        api.scanner().registerScanCheck(new ScanCheck() {
            public AuditResult activeAudit(HttpRequestResponse base, AuditInsertionPoint p) {
                see("legacy.active", path(base) + " @ " + point(p));
                return AuditResult.auditResult();
            }
            public AuditResult passiveAudit(HttpRequestResponse base) {
                see("legacy.passive", path(base) + " resp=" + (base.response() == null ? "null" : base.response().statusCode()));
                return AuditResult.auditResult();
            }
            public ConsolidationAction consolidateIssues(AuditIssue a, AuditIssue b) {
                see("consolidate.legacy", a.name() + " vs " + b.name());
                return ConsolidationAction.KEEP_EXISTING;
            }
        });
        api.scanner().registerInsertionPointProvider(base -> {
            see("provider", path(base) + " resp=" + (base.response() == null ? "null" : base.response().statusCode()));
            String s = base.request().toString();
            int at = s.indexOf("scan");
            if (at < 0) return List.of();
            return List.of(AuditInsertionPoint.auditInsertionPoint("corpus-path", base.request(), at, at + 4));
        });
        api.scanner().registerAuditIssueHandler(i -> { if (i.name().startsWith("Corpus")) see("handler", i.name() + " " + i.baseUrl()); });

        t("engine.run", () -> { api.burpSuite().taskExecutionEngine().setState(burp.api.montoya.burpsuite.TaskExecutionEngine.TaskExecutionEngineState.RUNNING); return api.burpSuite().taskExecutionEngine().getState(); });

        // A passive audit of a request and response the extension gives.
        HttpRequest pq = HttpRequest.httpRequestFromUrl(BASE + "/page?p=1");
        HttpRequestResponse prr = api.http().sendRequest(pq);
        t("passive.base", () -> prr.response() == null ? "no response" : prr.response().statusCode());
        Audit pa = api.scanner().startAudit(AuditConfiguration.auditConfiguration(BuiltInAuditConfiguration.LEGACY_PASSIVE_AUDIT_CHECKS));
        pa.addRequestResponse(prr);
        waitDone(pa, 40);
        report("p", pa);
        snapshot("after.passive");

        // The same again: consolidation against the first audit's issue.
        Audit pa2 = api.scanner().startAudit(AuditConfiguration.auditConfiguration(BuiltInAuditConfiguration.LEGACY_PASSIVE_AUDIT_CHECKS));
        pa2.addRequestResponse(prr);
        waitDone(pa2, 40);
        report("p2", pa2);
        snapshot("after.passive2");

        // Insertion point counts by request shape (passive: nothing is sent).
        String H = "Host: 127.0.0.1:18779\r\n";
        count(api, "root", "GET / HTTP/1.1\r\n" + H + "\r\n");
        count(api, "file", "GET /page HTTP/1.1\r\n" + H + "\r\n");
        count(api, "dirs", "GET /d1/d2/page HTTP/1.1\r\n" + H + "\r\n");
        count(api, "dirslash", "GET /d1/d2/ HTTP/1.1\r\n" + H + "\r\n");
        count(api, "q1", "GET /page?p=1 HTTP/1.1\r\n" + H + "\r\n");
        count(api, "q2", "GET /page?p=1&q=2 HTTP/1.1\r\n" + H + "\r\n");
        count(api, "cookie", "GET /page HTTP/1.1\r\n" + H + "Cookie: c=3\r\n\r\n");
        count(api, "cookie2", "GET /page HTTP/1.1\r\n" + H + "Cookie: c=3; d=4\r\n\r\n");
        count(api, "ua", "GET /page HTTP/1.1\r\n" + H + "User-Agent: corpus\r\n\r\n");
        count(api, "referer", "GET /page HTTP/1.1\r\n" + H + "Referer: http://127.0.0.1:18779/\r\n\r\n");
        count(api, "origin", "GET /page HTTP/1.1\r\n" + H + "Origin: http://127.0.0.1:18779\r\n\r\n");
        count(api, "form", "POST /page HTTP/1.1\r\n" + H + "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 3\r\n\r\nx=1");
        count(api, "form2", "POST /page HTTP/1.1\r\n" + H + "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 7\r\n\r\nx=1&y=2");
        count(api, "json", "POST /page HTTP/1.1\r\n" + H + "Content-Type: application/json\r\nContent-Length: 9\r\n\r\n{\"k\":\"v\"}");
        count(api, "xml", "POST /page HTTP/1.1\r\n" + H + "Content-Type: application/xml\r\nContent-Length: 12\r\n\r\n<a>text</a>\n");
        count(api, "plain", "POST /page HTTP/1.1\r\n" + H + "Content-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello");
        count(api, "ext", "GET /d1/page.php?p=1 HTTP/1.1\r\n" + H + "\r\n");
        waitCounted();
        snapshot("after.counts");

        // An active audit of one GET with two query parameters and a cookie.
        HttpRequest aq = HttpRequest.httpRequest(svc, "GET /scan?a=1&b=two HTTP/1.1\r\nHost: 127.0.0.1:18779\r\nCookie: c=3\r\n\r\n");
        Audit aa = api.scanner().startAudit(AuditConfiguration.auditConfiguration(BuiltInAuditConfiguration.LEGACY_ACTIVE_AUDIT_CHECKS));
        aa.addRequest(aq);
        waitDone(aa, 240);
        // An active audit's status and request count while it runs depend
        // on timing; record that it ran.
        t("a.ran", () -> aa.requestCount() > 0);
        t("a.insertionPointCount", aa::insertionPointCount);
        t("a.errorCount", aa::errorCount);
        t("a.issues.hasCorpus", () -> hasCorpus(aa));
        snapshot("after.active");
        // The filename point's name on a nested path.
        HttpRequest nq = HttpRequest.httpRequest(svc, "GET /d1/d2/file?z=1 HTTP/1.1\r\nHost: 127.0.0.1:18779\r\n\r\n");
        Audit na = api.scanner().startAudit(AuditConfiguration.auditConfiguration(BuiltInAuditConfiguration.LEGACY_ACTIVE_AUDIT_CHECKS));
        na.addRequest(nq);
        waitDone(na, 240);
        t("n.ran", () -> na.requestCount() > 0);
        t("n.insertionPointCount", na::insertionPointCount);
        snapshot("after.nested");
        t("sitemap.corpus.issues", () -> { List<String> n = new ArrayList<>(); for (AuditIssue i : api.siteMap().issues()) if (i.name().startsWith("Corpus")) n.add(i.name() + "@" + i.baseUrl()); Collections.sort(n); return n.size() + " " + n; });
        out.add("scan.done = ok");
        return out;
    }

    static void report(String n, Audit a) {
        t(n + ".status", a::statusMessage);
        t(n + ".requestCount", a::requestCount);
        t(n + ".insertionPointCount", a::insertionPointCount);
        t(n + ".errorCount", a::errorCount);
        t(n + ".issues.hasCorpus", () -> hasCorpus(a));
    }

    /** Whether an extension check's issue is among the audit's issues
     *  (an empty list may throw: that reads as none). */
    static boolean hasCorpus(Audit a) {
        try {
            for (AuditIssue i : a.issues()) if (i.name().startsWith("Corpus")) return true;
            return false;
        } catch (UnsupportedOperationException e) {
            return false;
        }
    }

    /** How many insertion points a passive audit counts for one request
     *  (it sends nothing). */
    static void count(MontoyaApi api, String name, String raw) {
        // Its own origin: nothing is sent, and the checks report nothing there.
        HttpRequest q = HttpRequest.httpRequest(HttpService.httpService("127.0.0.2", 18779, false), raw);
        HttpRequestResponse rr = HttpRequestResponse.httpRequestResponse(q,
                burp.api.montoya.http.message.responses.HttpResponse.httpResponse("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\n\r\nok"));
        Audit a = api.scanner().startAudit(AuditConfiguration.auditConfiguration(BuiltInAuditConfiguration.LEGACY_PASSIVE_AUDIT_CHECKS));
        a.addRequestResponse(rr);
        t("count." + name, a::insertionPointCount);
        COUNTED.add(a);
    }

    static final List<Audit> COUNTED = new ArrayList<>();

    /** Waits until every counting audit has finished (at most 60 s). */
    static void waitCounted() throws InterruptedException {
        long end = System.currentTimeMillis() + 60_000;
        while (System.currentTimeMillis() < end) {
            boolean all = true;
            for (Audit a : COUNTED) if (!"finished".equals(a.statusMessage())) all = false;
            if (all) break;
            Thread.sleep(500);
        }
        Thread.sleep(2000);
    }

    /** The first line of an issue's first request, for consolidation records. */
    static String firstLine(AuditIssue i) {
        if (i.requestResponses() == null || i.requestResponses().isEmpty()) return "none";
        String s = i.requestResponses().get(0).request().toString();
        int e = s.indexOf("\r\n");
        return e < 0 ? s : s.substring(0, e);
    }

    static void snapshot(String at) {
        for (String k : new TreeSet<>(SEEN.keySet())) {
            List<String> l = new ArrayList<>();
            for (String w : SEEN.get(k)) l.add(w + " x" + COUNT.get(k + " " + w));
            out.add("scan." + at + "." + k + " = " + l);
        }
        SEEN.clear();
        COUNT.clear();
    }

    /** Waits until the audit's request count has not moved for 8 s and its
     *  status no longer says it is running, or the limit. */
    static void waitDone(Audit a, int limitSeconds) throws InterruptedException {
        long end = System.currentTimeMillis() + limitSeconds * 1000L;
        int last = -1; long still = System.currentTimeMillis();
        while (System.currentTimeMillis() < end) {
            Thread.sleep(1000);
            int c = a.requestCount();
            String s = String.valueOf(a.statusMessage()).toLowerCase(Locale.ROOT);
            if (c != last) { last = c; still = System.currentTimeMillis(); }
            if (System.currentTimeMillis() - still > 8000 && (s.contains("finish") || s.contains("complete") || s.contains("passive"))) break;
            if (System.currentTimeMillis() - still > 30000) break;
        }
        Thread.sleep(2000);
    }
}
