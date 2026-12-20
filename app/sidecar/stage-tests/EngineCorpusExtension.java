// Montoya request execution engine against Burp 2026.7.1 (#635): runs the
// golden corpus (qa/burp-captures-2026-12-09/montoya-request-engine/EngineCorpus.java,
// kept identical below but for the class name) and logs it as one
// "rqcorpus" message. Compiled by the ext_host tests.
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.execution.*;
import burp.api.montoya.http.message.requests.HttpRequest;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;


public class EngineCorpusExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Engine corpus");
        new Thread(() -> {
            List<String> lines;
            try { lines = EngineCorpusRun.run(api); }
            catch (Throwable e) { lines = List.of("FAILED " + e); }
            // One message, lines joined by U+001E: the host keeps only an
            // extension's last 200 output lines.
            api.logging().logToError("rqcorpus " + String.join("\u001e", lines));
            api.logging().logToError("rqcorpus end");
        }, "engine-corpus").start();
    }
}

/** Montoya request execution engine corpus (#635): http().createRequestEngine
 *  against a loopback server on 127.0.0.1:18783 (srv.py: /ok answers, /slow
 *  answers after 2 s, /close closes without a byte). Argument checks,
 *  results and statuses, stats, single-use engines, queueing after the end,
 *  cancel, deadlines, response handlers, request sources and completion
 *  handlers. Results are sorted by label, so completion order does not
 *  matter. Run inside Burp and through WebProbe's bridge; the outputs must
 *  match line for line. */
class EngineCorpusRun {
    static List<String> out;
    /** Burp 2026.7.1 never sends a queued request: sendAll() logs a Guice
     *  NullInjectedIntoNonNullable error while launching its task, and the
     *  execution stays at requested=0 until cancelled. The golden therefore
     *  covers the argument checks only; the sending part stays here for the
     *  Burp release that fixes it. */
    static final boolean SEND = false;
    static final HttpService SVC = HttpService.httpService("127.0.0.1", 18783, false);

    static void t(String name, Supplier<Object> f) {
        String r;
        try { Object v = f.get(); r = v == null ? "null" : String.valueOf(v); }
        catch (Throwable e) { r = e.getClass().getName() + ": " + e.getMessage(); }
        out.add("rq." + name + " = " + r.replace("\r", "\\r").replace("\n", "\\n"));
    }

    static HttpRequest get(String path) {
        return HttpRequest.httpRequest(SVC, "GET " + path + " HTTP/1.1\r\nHost: 127.0.0.1:18783\r\n\r\n");
    }

    static String results(RequestExecutionResult r) {
        List<String> l = new ArrayList<>();
        for (RequestResult x : r.results()) {
            var rr = x.requestResponse();
            String code = rr == null ? "no-rr" : rr.response() == null ? "no-response" : String.valueOf(rr.response().statusCode());
            String path = rr == null || rr.request() == null ? "-" : rr.request().path();
            l.add(x.label() + ":" + x.status() + ":" + code + ":" + path);
        }
        Collections.sort(l);
        return l.size() + " " + l;
    }

    static String counts(RequestExecutionResult r) {
        TreeMap<String, Integer> m = new TreeMap<>();
        for (RequestResult x : r.results()) m.merge(String.valueOf(x.status()), 1, Integer::sum);
        return r.results().size() + " " + m;
    }

    static String stats(ExecutionStats s) {
        return "requested=" + s.requested() + " completed=" + s.completed() + " failed=" + s.failed() + " inFlight=" + s.inFlight() + " pending=" + s.pending();
    }

    public static List<String> run(MontoyaApi api) {
        out = new ArrayList<>();
        var http = api.http();

        // Arguments.
        t("engine.nullOptions", () -> http.createRequestEngine(null) != null);
        t("options.nullName", () -> RequestEngineOptions.requestEngineOptions().withName(null) != null);
        t("options.nullPool", () -> RequestEngineOptions.requestEngineOptions().withResourcePool(null) != null);
        t("pool.limit0", () -> ResourcePool.resourcePool().withConcurrentRequestLimit(0) != null);
        t("pool.limitNeg", () -> ResourcePool.resourcePool().withConcurrentRequestLimit(-1) != null);
        t("pool.throttleNull", () -> ResourcePool.resourcePool().withThrottle(null) != null);
        t("pool.throttleNeg", () -> ResourcePool.resourcePool().withThrottle(Duration.ofMillis(-1)) != null);
        t("pool.retriesNeg", () -> ResourcePool.resourcePool().withMaxRetries(-1) != null);
        t("pool.existing.null", () -> ResourcePool.existingResourcePool(null) != null);
        t("pool.existing.default", () -> ResourcePool.existingResourcePool("Default resource pool") != null);
        t("pool.existing.unknown", () -> ResourcePool.existingResourcePool("No such pool") != null);
        t("pool.default", () -> ResourcePool.defaultResourcePool() != null);
        t("source.nullIterator", () -> RequestSource.from((Iterator<HttpRequest>) null) != null);
        t("sourced.nullRequest", () -> SourcedRequest.sourcedRequest(null) != null);
        t("sourced.label", () -> { SourcedRequest s = SourcedRequest.sourcedRequest(get("/ok"), "L"); return s.label() + " " + s.request().path(); });
        t("sourced.noLabel", () -> SourcedRequest.sourcedRequest(get("/ok")).label());

        // A plain run.
        t("engine.create", () -> http.createRequestEngine() != null);
        t("engine.createWithOptions", () -> http.createRequestEngine(RequestEngineOptions.requestEngineOptions()) != null);
        RequestExecutionEngine e;
        try { e = http.createRequestEngine(); }
        catch (Throwable err) { out.add("rq.stop = " + err.getClass().getName() + ": " + String.valueOf(err.getMessage()).split("\n")[0]); out.add("rq.done = ok"); return out; }
        t("queue.null", () -> { e.queue(null); return "ok"; });
        t("queue.nullLabel", () -> { e.queue(get("/ok?n"), null); return "ok"; });
        if (!SEND) { out.add("rq.done = ok"); return out; }
        e.queue(get("/ok?a"), "a");
        e.queue(get("/ok?b"), "b");
        e.queue(get("/ok?c"));
        RequestExecution x = e.sendAll();
        for (int w = 0; w < 80 && !x.lifetime().finished(); w++) sleep(100);
        t("plain.finishedIn8s", () -> x.lifetime().finished());
        t("plain.statsAt8s", () -> stats(x.stats()));
        if (!x.lifetime().finished()) {
            t("plain.cancel", () -> { x.lifetime().cancel(); sleep(1000); return x.lifetime().finished(); });
            t("plain.statsAfterCancel", () -> stats(x.stats()));
            out.add("rq.done = stuck");
            return out;
        }
        RequestExecutionResult r = x.lifetime().awaitCompletion();
        t("plain.results", () -> results(r));
        t("plain.stats", () -> stats(r.stats()));
        t("plain.liveStats", () -> stats(x.stats()));
        t("plain.cancelled", r::cancelled);
        t("plain.finished", () -> x.lifetime().finished());
        t("plain.awaitAgain", () -> results(x.lifetime().awaitCompletion()));
        t("plain.queueAfter", () -> { x.queue(get("/ok?late"), "late"); return "ok"; });
        t("plain.secondSendAll", () -> { RequestExecution y = e.sendAll(); return results(y.lifetime().awaitCompletion()); });
        AtomicInteger late = new AtomicInteger();
        t("plain.onCompleteAfter", () -> { x.lifetime().onComplete(z -> late.incrementAndGet()); sleep(500); return late.get(); });

        // Failures.
        RequestExecutionEngine f = http.createRequestEngine();
        f.queue(get("/close"), "closed");
        f.queue(HttpRequest.httpRequest(HttpService.httpService("127.0.0.1", 1, false), "GET / HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n"), "refused");
        f.queue(HttpRequest.httpRequest("GET / HTTP/1.1\r\nHost: x\r\n\r\n"), "noservice");
        RequestExecutionResult fr = f.sendAll().lifetime().awaitCompletion();
        t("fail.results", () -> results(fr));
        t("fail.stats", () -> stats(fr.stats()));

        // Response handler: DROP and KEEP.
        RequestExecutionEngine h = http.createRequestEngine();
        h.queue(get("/ok?k"), "keep");
        h.queue(get("/ok?d"), "drop");
        List<String> heard = Collections.synchronizedList(new ArrayList<>());
        RequestExecutionResult hr = h.sendAll((res, ex) -> {
            heard.add(res.label() + ":" + res.status());
            return "drop".equals(res.label()) ? Retention.DROP : Retention.KEEP;
        }).lifetime().awaitCompletion();
        t("handler.heard", () -> { List<String> l = new ArrayList<>(heard); Collections.sort(l); return l; });
        t("handler.results", () -> results(hr));
        t("handler.stats", () -> stats(hr.stats()));
        t("handler.null", () -> { RequestExecutionEngine n = http.createRequestEngine(); n.queue(get("/ok?h"), "h"); return results(n.sendAll((ResponseHandler) null).lifetime().awaitCompletion()); });

        // Request source, after the engine's own queue.
        RequestExecutionEngine s = http.createRequestEngine();
        s.queue(get("/ok?q"), "queued");
        RequestExecutionResult sr = s.sendAll(RequestSource.from(List.of(get("/ok?s1"), get("/ok?s2")).iterator())).lifetime().awaitCompletion();
        t("source.results", () -> results(sr));
        RequestExecutionEngine s2 = http.createRequestEngine();
        t("source.custom", () -> {
            Iterator<SourcedRequest> it = List.of(SourcedRequest.sourcedRequest(get("/ok?x"), "x1"), SourcedRequest.sourcedRequest(get("/ok?y"))).iterator();
            return results(s2.sendAll(() -> it.hasNext() ? it.next() : null).lifetime().awaitCompletion());
        });

        // Cancel: one at a time against /slow.
        RequestExecutionEngine c = http.createRequestEngine(RequestEngineOptions.requestEngineOptions().withResourcePool(ResourcePool.resourcePool().withConcurrentRequestLimit(1)));
        for (int i = 0; i < 4; i++) c.queue(get("/slow?c" + i), "c" + i);
        RequestExecution cx = c.sendAll();
        sleep(500);
        cx.lifetime().cancel();
        RequestExecutionResult cr = cx.lifetime().awaitCompletion();
        t("cancel.counts", () -> counts(cr));
        t("cancel.cancelled", cr::cancelled);
        t("cancel.stats", () -> stats(cr.stats()));
        t("cancel.queueAfter", () -> { cx.queue(get("/ok?z"), "z"); return "ok"; });

        // Deadline: one at a time, 3 x /slow in 1 s.
        RequestExecutionEngine d = http.createRequestEngine(RequestEngineOptions.requestEngineOptions().withResourcePool(ResourcePool.resourcePool().withConcurrentRequestLimit(1)));
        for (int i = 0; i < 3; i++) d.queue(get("/slow?d" + i), "d" + i);
        RequestExecutionResult dr = d.sendAll(Duration.ofSeconds(1)).lifetime().awaitCompletion();
        t("deadline.counts", () -> counts(dr));
        t("deadline.cancelled", dr::cancelled);

        // Completion handler registered before the end: called once.
        RequestExecutionEngine o = http.createRequestEngine();
        o.queue(get("/ok?o"), "o");
        AtomicInteger calls = new AtomicInteger();
        RequestExecution ox = o.sendAll();
        ox.lifetime().onComplete(z -> calls.incrementAndGet());
        ox.lifetime().awaitCompletion();
        sleep(500);
        t("onComplete.calls", calls::get);

        // An empty engine.
        t("empty.results", () -> results(http.createRequestEngine().sendAll().lifetime().awaitCompletion()));

        out.add("rq.done = ok");
        return out;
    }

    static void sleep(long ms) {
        try { Thread.sleep(ms); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
    }
}
