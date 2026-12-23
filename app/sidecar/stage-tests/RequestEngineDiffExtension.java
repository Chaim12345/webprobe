// MX-2: what the request execution engine does, as lines that can be compared.
// The recording in qa/request-engine-java-2026-12-23 was made with this
// extension on the engine as it was in Java, before any of it moved to the
// host; the engine must keep giving the same lines (ext_host test
// montoya_request_engine_matches_the_recorded_java).
//
// Nothing here depends on how fast the machine is. The loopback server holds a
// request until the test releases it, so orders are forced; what is not forced
// is sorted or reported as an invariant ("every dropped request was never
// sent"). No duration, port or thread name is written. A wait that ran out is
// counted in the last line, and a recording with one in it is refused.
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.execution.*;
import burp.api.montoya.http.message.requests.HttpRequest;

import java.io.InputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;

public class RequestEngineDiffExtension implements BurpExtension {
    /** How long something that must not happen is given to happen. */
    private static final long QUIET_MS = 300;

    private final List<String> out = new ArrayList<>();
    private final AtomicInteger waitsRunOut = new AtomicInteger();
    private final Map<String, AtomicInteger> hits = new ConcurrentHashMap<>();
    private final Map<String, Long> arrived = new ConcurrentHashMap<>();
    private final Map<String, CountDownLatch> gates = new ConcurrentHashMap<>();
    /** Requests reported as never sent: checked once more at the end. */
    private final Set<String> neverSent = new ConcurrentSkipListSet<>();
    private MontoyaApi api;
    private HttpService svc;

    private interface Scenario { void run() throws Exception; }

    @Override
    public void initialize(MontoyaApi montoya) {
        api = montoya;
        api.extension().setName("Request engine comparison");
        Thread t = new Thread(() -> {
            try { all(); }
            catch (Throwable e) { say("stopped", what(e)); }
            // One message, lines joined by U+001E: the host keeps only an
            // extension's last 200 output lines.
            api.logging().logToError("rqdiff " + String.join("\u001e", out));
            api.logging().logToError("rqdiff end");
        }, "engine-comparison");
        t.setDaemon(true);
        t.start();
    }

    // ------------------------------------------------------------ the server

    /** /g/tag answers when the tag is released, /s/tag at once, /x/tag hangs
     *  up without a byte, /xg/tag does so when the tag is released. */
    private void serve(ServerSocket server) {
        try {
            while (true) {
                Socket s = server.accept();
                Thread t = new Thread(() -> answer(s));
                t.setDaemon(true);
                t.start();
            }
        } catch (java.io.IOException e) {
            // Closed.
        }
    }

    private void answer(Socket s) {
        try (s) {
            InputStream in = s.getInputStream();
            StringBuilder head = new StringBuilder();
            while (head.indexOf("\r\n\r\n") < 0) {
                int b = in.read();
                if (b < 0) return;
                head.append((char) b);
            }
            String[] path = head.substring(0, head.indexOf("\r\n")).split(" ")[1].split("/");
            String kind = path[1], tag = path[2];
            arrived.putIfAbsent(tag, System.nanoTime());
            hits.computeIfAbsent(tag, k -> new AtomicInteger()).incrementAndGet();
            if (kind.endsWith("g")) gate(tag).await(60, TimeUnit.SECONDS);
            if (kind.startsWith("x")) return;
            byte[] body = ("ok:" + tag).getBytes(StandardCharsets.ISO_8859_1);
            s.getOutputStream().write(("HTTP/1.1 200 OK\r\nContent-Length: " + body.length + "\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
            s.getOutputStream().write(body);
            s.getOutputStream().flush();
        } catch (Exception e) {
            // The client went away.
        }
    }

    private CountDownLatch gate(String tag) { return gates.computeIfAbsent(tag, k -> new CountDownLatch(1)); }

    private void release(String... tags) { for (String t : tags) gate(t).countDown(); }

    private int hits(String tag) {
        AtomicInteger n = hits.get(tag);
        return n == null ? 0 : n.get();
    }

    /** The tags starting with prefix that reached the server, sorted. */
    private String sent(String prefix) {
        return new TreeSet<>(hits.keySet()).stream().filter(t -> t.startsWith(prefix)).toList().toString();
    }

    private int sentCount(String prefix) {
        return (int) hits.keySet().stream().filter(t -> t.startsWith(prefix)).count();
    }

    // ------------------------------------------------------------ helpers

    private HttpRequest req(String kind, String tag) {
        return HttpRequest.httpRequest(svc, "GET /" + kind + "/" + tag + " HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    }

    private static String tagOf(RequestResult r) {
        String path = r.requestResponse().request().path();
        return path.substring(path.lastIndexOf('/') + 1);
    }

    private void say(String name, Object value) {
        String v = String.valueOf(value).replace("\r", "\\r").replace("\n", "\\n");
        synchronized (out) { out.add(name + " = " + v); }
    }

    private static String what(Throwable e) { return e.getClass().getName() + ": " + e.getMessage(); }

    /** What a call threw, or "ok". */
    private static String thrown(Scenario f) {
        try { f.run(); return "ok"; }
        catch (Throwable e) { return what(e); }
    }

    /** Wait for a condition that must come true. */
    private void until(BooleanSupplier cond) throws InterruptedException {
        long end = System.nanoTime() + 30_000_000_000L;
        while (!cond.getAsBoolean()) {
            if (System.nanoTime() > end) { waitsRunOut.incrementAndGet(); return; }
            Thread.sleep(5);
        }
    }

    private static void quiet() throws InterruptedException { Thread.sleep(QUIET_MS); }

    private RequestExecutionEngine engine(String name) {
        return api.http().createRequestEngine(RequestEngineOptions.requestEngineOptions().withName(name));
    }

    private RequestExecutionEngine engine(String name, ResourcePool pool) {
        return api.http().createRequestEngine(RequestEngineOptions.requestEngineOptions().withName(name).withResourcePool(pool));
    }

    private static ResourcePool limit(int n) { return ResourcePool.resourcePool().withConcurrentRequestLimit(n); }

    private static String stats(ExecutionStats s) {
        return "requested=" + s.requested() + " completed=" + s.completed() + " failed=" + s.failed()
                + " inFlight=" + s.inFlight() + " pending=" + s.pending();
    }

    private String line(RequestResult r) {
        var rr = r.requestResponse();
        String tag = tagOf(r);
        String answer = rr.response() == null ? "no-response"
                : rr.response().statusCode() + (rr.response().bodyToString().equals("ok:" + tag) ? "" : " wrong body");
        if (r.status() == RequestStatus.DROPPED || r.status() == RequestStatus.TIMED_OUT) neverSent.add(tag);
        return r.label() + ":" + r.status() + ":" + answer + ":hits=" + hits(tag);
    }

    /** Every result, in the order results() gives. */
    private String inOrder(RequestExecutionResult r) {
        List<String> l = new ArrayList<>();
        for (RequestResult x : r.results()) l.add(line(x));
        return l.toString();
    }

    /** Every result, sorted: for runs whose order is not forced. */
    private String sorted(RequestExecutionResult r) {
        List<String> l = new ArrayList<>();
        for (RequestResult x : r.results()) l.add(line(x));
        Collections.sort(l);
        return l.toString();
    }

    private void end(String name, RequestExecutionResult r) {
        say(name + ".results", sorted(r));
        say(name + ".stats", stats(r.stats()) + " cancelled=" + r.cancelled());
    }

    private void scenario(String name, Scenario s) {
        try { s.run(); }
        catch (Throwable e) { say(name + ".failed", what(e)); }
    }

    // ------------------------------------------------------------ scenarios

    private void all() throws Exception {
        ServerSocket server = new ServerSocket(0, 100, java.net.InetAddress.getLoopbackAddress());
        Thread st = new Thread(() -> serve(server));
        st.setDaemon(true);
        st.start();
        svc = HttpService.httpService("127.0.0.1", server.getLocalPort(), false);
        scenario("order", this::order);
        scenario("labels", this::labels);
        scenario("limit", this::limits);
        scenario("shared", this::sharedPool);
        scenario("pause", this::pause);
        scenario("cancel", this::cancel);
        scenario("deadline", this::deadline);
        scenario("complete", this::completion);
        scenario("again", this::again);
        scenario("add", this::queueOnRun);
        scenario("handler", this::responseHandler);
        scenario("handlerBlocks", this::blockedHandler);
        scenario("source", this::source);
        scenario("sourceEnds", this::sourceEnds);
        scenario("sourceStops", this::sourceStops);
        scenario("throttle", this::throttle);
        scenario("retry", this::retries);
        scenario("failed", this::failures);
        scenario("named", this::namedPools);
        scenario("race", this::races);
        scenario("arguments", this::arguments);
        scenario("unload", this::unload);
        // A request reported as never sent could still have been on its way.
        quiet();
        List<String> late = new ArrayList<>();
        for (String t : neverSent) if (hits(t) > 0) late.add(t);
        say("final.neverSentButArrived", late);
        say("final.waitsRunOut", waitsRunOut.get());
    }

    /** Four at a time by default, first in first out, results as they complete. */
    private void order() throws Exception {
        var e = engine("order");
        for (int i = 0; i < 6; i++) e.queue(req("g", "or" + i), "L" + i);
        RequestExecution x = e.sendAll();
        until(() -> sentCount("or") == 4);
        quiet();
        say("order.started", sent("or") + " " + stats(x.stats()) + " finished=" + x.lifetime().finished());
        int done = 0;
        for (int i : new int[] { 3, 1, 0, 2, 5, 4 }) {
            int want = ++done;
            release("or" + i);
            until(() -> x.stats().completed() == want && sentCount("or") == Math.min(6, 4 + want));
            say("order.after" + want, sent("or") + " " + stats(x.stats()));
        }
        RequestExecutionResult r = x.lifetime().awaitCompletion();
        say("order.results", inOrder(r));
        say("order.end", stats(r.stats()) + " cancelled=" + r.cancelled() + " finished=" + x.lifetime().finished());
        Duration first = x.stats().elapsed();
        Thread.sleep(20);
        say("order.elapsedStopsAtTheEnd", first.equals(x.stats().elapsed()) && !first.isZero());
        x.lifetime().pause();
        x.lifetime().cancel();
        x.lifetime().resume();
        say("order.controlAfterTheEnd", x.lifetime().awaitCompletion().cancelled() + " " + stats(x.stats()));
        say("order.timing", r.results().get(0).requestResponse().timingData().isPresent());
    }

    private void labels() throws Exception {
        var e = engine("labels", limit(1));
        e.queue(req("s", "lb0"));
        e.queue(req("s", "lb1"), null);
        e.queue(req("s", "lb2"), "same");
        e.queue(req("s", "lb3"), "same");
        say("labels.results", inOrder(e.sendAll().lifetime().awaitCompletion()));
        var empty = engine("empty").sendAll();
        say("labels.emptyQueue", empty.lifetime().finished() + " " + inOrder(empty.lifetime().awaitCompletion()) + " " + stats(empty.stats()));
    }

    private void limits() throws Exception {
        var e = engine("limit", limit(2));
        for (int i = 0; i < 4; i++) e.queue(req("g", "lm" + i), "L" + i);
        RequestExecution x = e.sendAll();
        until(() -> sentCount("lm") == 2);
        quiet();
        say("limit.started", sent("lm") + " " + stats(x.stats()));
        release("lm0", "lm1", "lm2", "lm3");
        end("limit", x.lifetime().awaitCompletion());
    }

    /** Engines on one pool share its permits, and a run that waits for a
     *  permit can still be cancelled or reach its deadline. */
    private void sharedPool() throws Exception {
        ResourcePool one = limit(1);
        var a = engine("shareda", one);
        a.queue(req("g", "sha0"), "A0");
        RequestExecution ax = a.sendAll();
        until(() -> hits("sha0") == 1);
        var b = engine("sharedb", one);
        for (int i = 0; i < 2; i++) b.queue(req("s", "shb" + i), "B" + i);
        RequestExecution bx = b.sendAll();
        quiet();
        say("shared.waiting", sent("sh") + " " + stats(bx.stats()));
        bx.lifetime().cancel();
        until(() -> bx.lifetime().finished());
        end("shared.cancelled", bx.lifetime().awaitCompletion());
        var c = engine("sharedc", one);
        for (int i = 0; i < 2; i++) c.queue(req("s", "shc" + i), "C" + i);
        end("shared.deadline", c.sendAll(Duration.ofMillis(300)).lifetime().awaitCompletion());
        say("shared.holder", stats(ax.stats()));
        var d = engine("sharedd", one);
        d.queue(req("s", "shd0"), "D0");
        RequestExecution dx = d.sendAll();
        quiet();
        say("shared.beforeRelease", hits("shd0"));
        release("sha0");
        end("shared.holder", ax.lifetime().awaitCompletion());
        end("shared.next", dx.lifetime().awaitCompletion());
        // No pool named: every engine shares the default pool's four.
        var p = engine("defa");
        var q = engine("defb");
        for (int i = 0; i < 3; i++) { p.queue(req("g", "dfa" + i), "P" + i); q.queue(req("g", "dfb" + i), "Q" + i); }
        RequestExecution px = p.sendAll();
        until(() -> sentCount("dfa") == 3);
        RequestExecution qx = q.sendAll();
        until(() -> sentCount("dfb") == 1);
        quiet();
        say("shared.default", sentCount("dfa") + "+" + sentCount("dfb") + " " + stats(px.stats()) + " / " + stats(qx.stats()));
        for (int i = 0; i < 3; i++) release("dfa" + i, "dfb" + i);
        end("shared.defaultA", px.lifetime().awaitCompletion());
        end("shared.defaultB", qx.lifetime().awaitCompletion());
    }

    private void pause() throws Exception {
        var e = engine("pause", limit(2));
        for (int i = 0; i < 5; i++) e.queue(req("g", "pa" + i), "P" + i);
        RequestExecution x = e.sendAll();
        until(() -> sentCount("pa") == 2);
        x.lifetime().pause();
        say("pause.inFlight", stats(x.stats()));
        release("pa0", "pa1");
        until(() -> x.stats().completed() == 2);
        quiet();
        say("pause.held", sent("pa") + " " + stats(x.stats()) + " finished=" + x.lifetime().finished());
        x.lifetime().resume();
        until(() -> sentCount("pa") == 4);
        say("pause.resumed", sent("pa") + " " + stats(x.stats()));
        // Resuming a run that is not paused starts nothing extra.
        x.lifetime().resume();
        quiet();
        say("pause.resumedTwice", sent("pa"));
        release("pa2", "pa3", "pa4");
        end("pause", x.lifetime().awaitCompletion());
        // A paused run can be cancelled.
        var c = engine("pausecancel", limit(1));
        for (int i = 0; i < 3; i++) c.queue(req("g", "pc" + i), "C" + i);
        RequestExecution cx = c.sendAll();
        until(() -> hits("pc0") == 1);
        cx.lifetime().pause();
        release("pc0");
        until(() -> cx.stats().completed() == 1);
        cx.lifetime().cancel();
        say("pause.cancelled", cx.lifetime().finished());
        end("pause.cancelled", cx.lifetime().awaitCompletion());
    }

    private void cancel() throws Exception {
        var e = engine("cancel", limit(2));
        for (int i = 0; i < 5; i++) e.queue(req("g", "ca" + i), "C" + i);
        RequestExecution x = e.sendAll();
        until(() -> sentCount("ca") == 2);
        x.lifetime().cancel();
        x.lifetime().cancel();
        say("cancel.inFlight", stats(x.stats()) + " finished=" + x.lifetime().finished());
        release("ca0", "ca1", "ca2", "ca3", "ca4");
        RequestExecutionResult r = x.lifetime().awaitCompletion();
        end("cancel", r);
        // The requests never started come first: they were settled at once.
        say("cancel.order", r.results().stream().map(v -> v.status().name()).toList());
        say("cancel.sent", sent("ca"));
    }

    private void deadline() throws Exception {
        // Both on the wire are held past the deadline; the rest time out
        // while every worker is busy.
        var e = engine("deadline", limit(2));
        for (int i = 0; i < 4; i++) e.queue(req("g", "de" + i), "D" + i);
        RequestExecution x = e.sendAll(Duration.ofMillis(3000));
        until(() -> sentCount("de") == 2);
        say("deadline.before", stats(x.stats()));
        until(() -> x.stats().failed() == 2);
        say("deadline.passed", stats(x.stats()) + " finished=" + x.lifetime().finished());
        release("de0", "de1", "de2", "de3");
        end("deadline", x.lifetime().awaitCompletion());
        // The deadline runs on through a pause.
        var p = engine("deadlinepause", limit(2));
        for (int i = 0; i < 4; i++) p.queue(req("g", "dp" + i), "P" + i);
        RequestExecution px = p.sendAll(Duration.ofMillis(3000));
        until(() -> sentCount("dp") == 2);
        px.lifetime().pause();
        release("dp0", "dp1", "dp2", "dp3");
        until(() -> px.lifetime().finished());
        end("deadline.paused", px.lifetime().awaitCompletion());
        // Cancelled first: dropped, not timed out.
        var c = engine("deadlinecancel", limit(1));
        for (int i = 0; i < 3; i++) c.queue(req("g", "dc" + i), "C" + i);
        RequestExecution cx = c.sendAll(Duration.ofSeconds(60));
        until(() -> hits("dc0") == 1);
        cx.lifetime().cancel();
        release("dc0");
        end("deadline.cancelled", cx.lifetime().awaitCompletion());
        // Longer than the clock can count: no deadline.
        var l = engine("deadlinelong");
        l.queue(req("s", "dl0"), "L0");
        end("deadline.endless", l.sendAll(Duration.ofSeconds(Long.MAX_VALUE)).lifetime().awaitCompletion());
    }

    private void completion() throws Exception {
        List<String> calls = Collections.synchronizedList(new ArrayList<>());
        var e = engine("complete", limit(1));
        e.queue(req("g", "co0"), "C0");
        RequestExecution x = e.sendAll();
        until(() -> hits("co0") == 1);
        AtomicBoolean slow = new AtomicBoolean();
        x.lifetime().onComplete(r -> { calls.add("first"); throw new IllegalStateException("on purpose"); });
        x.lifetime().onComplete(r -> calls.add("second " + inOrder(r) + " " + stats(r.stats())));
        // Its own awaitCompletion returns, or this handler would wait on itself.
        x.lifetime().onComplete(r -> calls.add("inside " + x.lifetime().awaitCompletion().results().size()));
        x.lifetime().onComplete(r -> { try { quiet(); } catch (InterruptedException i) { return; } slow.set(true); });
        say("complete.before", calls);
        release("co0");
        x.lifetime().awaitCompletion();
        say("complete.awaitWaitsForHandlers", slow.get());
        say("complete.calls", calls);
        x.lifetime().onComplete(r -> calls.add("late " + r.results().size()));
        until(() -> calls.size() == 4);
        x.lifetime().awaitCompletion();
        say("complete.late", calls.get(calls.size() - 1) + " of " + calls.size());
        // A handler may run the engine again, also on a pool of one.
        AtomicReference<String> inner = new AtomicReference<>("not run");
        var f = engine("follow", limit(1));
        f.queue(req("g", "fo0"), "F0");
        RequestExecution fx = f.sendAll();
        until(() -> hits("fo0") == 1);
        fx.lifetime().onComplete(r -> {
            f.queue(req("s", "fo1"), "F1");
            inner.set(inOrder(f.sendAll().lifetime().awaitCompletion()));
        });
        release("fo0");
        fx.lifetime().awaitCompletion();
        say("complete.followOn", inner.get());
        // An interrupt does not end the wait and is not lost.
        var i = engine("interrupt", limit(1));
        i.queue(req("g", "in0"), "I0");
        RequestExecution ix = i.sendAll();
        until(() -> hits("in0") == 1);
        AtomicReference<String> waited = new AtomicReference<>("still waiting");
        Thread w = new Thread(() -> {
            int n = ix.lifetime().awaitCompletion().results().size();
            waited.set(n + " result(s), interrupted=" + Thread.currentThread().isInterrupted());
        });
        w.start();
        w.interrupt();
        quiet();
        say("complete.interrupted", waited.get());
        release("in0");
        w.join();
        say("complete.interruptedEnd", waited.get());
    }

    /** One run at a time; the queue survives a refused call. */
    private void again() throws Exception {
        var e = engine("again", limit(1));
        e.queue(req("g", "ag0"), "A0");
        RequestExecution x = e.sendAll();
        until(() -> hits("ag0") == 1);
        e.queue(req("s", "ag1"), "A1");
        say("again.busy", thrown(e::sendAll));
        x.lifetime().cancel();
        say("again.busyAfterCancel", thrown(e::sendAll));
        release("ag0");
        end("again.first", x.lifetime().awaitCompletion());
        end("again.second", e.sendAll().lifetime().awaitCompletion());
        end("again.third", e.sendAll().lifetime().awaitCompletion());
        say("again.firstUnchanged", inOrder(x.lifetime().awaitCompletion()));
    }

    /** RequestExecution.queue: into a running, paused, cancelled and finished run. */
    private void queueOnRun() throws Exception {
        var e = engine("add", limit(1));
        e.queue(req("g", "ad0"), "A0");
        RequestExecution x = e.sendAll();
        until(() -> hits("ad0") == 1);
        x.queue(req("g", "ad1"), "A1");
        x.queue(req("s", "ad2"));
        say("add.running", stats(x.stats()));
        release("ad0");
        until(() -> hits("ad1") == 1);
        x.lifetime().pause();
        x.queue(req("s", "ad3"), "A3");
        release("ad1");
        until(() -> x.stats().completed() == 2);
        quiet();
        say("add.paused", sent("ad") + " " + stats(x.stats()));
        x.lifetime().resume();
        RequestExecutionResult r = x.lifetime().awaitCompletion();
        say("add.results", inOrder(r) + " " + stats(r.stats()));
        say("add.finished", thrown(() -> x.queue(req("s", "ad4"), "A4")) + " hits=" + hits("ad4"));
        say("add.null", thrown(() -> x.queue(null)));
        var c = engine("addcancel", limit(1));
        c.queue(req("g", "ac0"), "C0");
        RequestExecution cx = c.sendAll();
        until(() -> hits("ac0") == 1);
        cx.lifetime().cancel();
        say("add.cancelled", thrown(() -> cx.queue(req("s", "ac1"), "C1")) + " " + stats(cx.stats()));
        release("ac0");
        end("add.cancelled", cx.lifetime().awaitCompletion());
    }

    private void responseHandler() throws Exception {
        List<String> told = Collections.synchronizedList(new ArrayList<>());
        var e = engine("handler", limit(1));
        for (int i = 0; i < 4; i++) e.queue(req("s", "ha" + i), "H" + i);
        e.queue(req("x", "ha4"), "H4");
        RequestExecutionResult r = e.sendAll((ResponseHandler) (v, x) -> {
            told.add(line(v) + " " + stats(x.stats()));
            switch (v.label()) {
                case "H1": return Retention.DROP;
                case "H2": return null;
                case "H3": throw new IllegalStateException("on purpose");
                default: return Retention.KEEP;
            }
        }).lifetime().awaitCompletion();
        // How often the sender itself reconnects is not the engine's doing.
        String x4 = "hits=" + hits("ha4");
        for (int i = 0; i < told.size(); i++) say("handler.told" + i, told.get(i).replace("no-response:" + x4, "no-response"));
        say("handler.kept", inOrder(r).replace("no-response:" + x4, "no-response") + " " + stats(r.stats()));
        // A handler that cancels on what it saw: nothing more is sent.
        var c = engine("handlercancel", limit(1));
        for (int i = 0; i < 4; i++) c.queue(req("s", "hc" + i), "C" + i);
        AtomicInteger calls = new AtomicInteger();
        RequestExecutionResult cr = c.sendAll((ResponseHandler) (v, x) -> {
            calls.incrementAndGet();
            if (v.label().equals("C1")) x.lifetime().cancel();
            return Retention.KEEP;
        }).lifetime().awaitCompletion();
        end("handler.cancels", cr);
        say("handler.cancelsCalls", calls.get());
        // Queueing from the handler, and waiting for its own run.
        AtomicReference<String> self = new AtomicReference<>("not run");
        var q = engine("handlerqueue", limit(1));
        q.queue(req("s", "hq0"), "Q0");
        RequestExecution qx = q.sendAll((ResponseHandler) (v, x) -> {
            if (v.label().equals("Q0")) {
                x.queue(req("s", "hq1"), "Q1");
                self.set(thrown(() -> x.lifetime().awaitCompletion()));
            }
            return Retention.KEEP;
        });
        say("handler.queues", inOrder(qx.lifetime().awaitCompletion()));
        say("handler.awaitsItself", self.get());
        // With a deadline as well: swept requests are not told to the handler.
        AtomicInteger seen = new AtomicInteger();
        var d = engine("handlerdeadline", limit(1));
        for (int i = 0; i < 3; i++) d.queue(req("g", "hd" + i), "D" + i);
        RequestExecution dx = d.sendAll((ResponseHandler) (v, x) -> { seen.incrementAndGet(); return Retention.KEEP; }, Duration.ofMillis(2000));
        until(() -> dx.stats().failed() == 2);
        release("hd0", "hd1", "hd2");
        end("handler.deadline", dx.lifetime().awaitCompletion());
        say("handler.deadlineCalls", seen.get());
    }

    /** A handler that does not return holds its worker but not the pool. */
    private void blockedHandler() throws Exception {
        ResourcePool one = limit(1);
        CountDownLatch go = new CountDownLatch(1), inside = new CountDownLatch(1);
        var e = engine("blocks", one);
        for (int i = 0; i < 2; i++) e.queue(req("s", "bl" + i), "B" + i);
        RequestExecution x = e.sendAll((ResponseHandler) (v, y) -> {
            inside.countDown();
            try { go.await(60, TimeUnit.SECONDS); } catch (InterruptedException i) { Thread.currentThread().interrupt(); }
            return Retention.KEEP;
        });
        until(() -> inside.getCount() == 0);
        quiet();
        say("blocks.held", sent("bl") + " " + stats(x.stats()));
        var o = engine("blocksother", one);
        o.queue(req("s", "bo0"), "O0");
        RequestExecution ox = o.sendAll();
        until(() -> ox.lifetime().finished());
        say("blocks.otherEngine", inOrder(ox.lifetime().awaitCompletion()));
        go.countDown();
        end("blocks", x.lifetime().awaitCompletion());
        // Handlers of one run work side by side, one for each worker.
        AtomicInteger in = new AtomicInteger();
        CountDownLatch all = new CountDownLatch(1);
        var m = engine("sidebyside");
        for (int i = 0; i < 6; i++) m.queue(req("s", "sb" + i), "S" + i);
        RequestExecution mx = m.sendAll((ResponseHandler) (v, y) -> {
            in.incrementAndGet();
            try { all.await(60, TimeUnit.SECONDS); } catch (InterruptedException i) { Thread.currentThread().interrupt(); }
            return Retention.KEEP;
        });
        until(() -> in.get() == 4);
        quiet();
        say("blocks.sideBySide", in.get() + " " + sentCount("sb"));
        all.countDown();
        end("blocks.sideBySide", mx.lifetime().awaitCompletion());
    }

    private void source() throws Exception {
        // Pulled one at a time as a worker is free, after the engine's own queue.
        AtomicInteger pulls = new AtomicInteger();
        var e = engine("source", limit(1));
        e.queue(req("g", "soq"), "Q");
        RequestSource three = () -> {
            int n = pulls.getAndIncrement();
            return n < 3 ? SourcedRequest.sourcedRequest(req("g", "so" + n), "S" + n) : null;
        };
        RequestExecution x = e.sendAll(three);
        until(() -> hits("soq") == 1);
        quiet();
        say("source.queueFirst", "pulls=" + pulls.get() + " " + stats(x.stats()));
        release("soq");
        until(() -> hits("so0") == 1);
        quiet();
        say("source.first", "pulls=" + pulls.get() + " " + stats(x.stats()));
        // A paused run pulls nothing.
        x.lifetime().pause();
        release("so0");
        until(() -> x.stats().completed() == 2);
        quiet();
        say("source.paused", "pulls=" + pulls.get() + " " + stats(x.stats()) + " finished=" + x.lifetime().finished());
        x.lifetime().resume();
        release("so1", "so2");
        RequestExecutionResult r = x.lifetime().awaitCompletion();
        say("source.results", inOrder(r) + " " + stats(r.stats()));
        say("source.pulls", pulls.get());
        // Four workers, one pull at a time.
        AtomicInteger at = new AtomicInteger(), most = new AtomicInteger(), given = new AtomicInteger();
        RequestSource counted = () -> {
            most.accumulateAndGet(at.incrementAndGet(), Math::max);
            try {
                Thread.sleep(2);
                int n = given.getAndIncrement();
                return n < 12 ? SourcedRequest.sourcedRequest(req("s", "sc" + n), "N" + (char) ('a' + n)) : null;
            } catch (InterruptedException i) {
                return null;
            } finally { at.decrementAndGet(); }
        };
        end("source.workers", engine("sourceworkers").sendAll(counted).lifetime().awaitCompletion());
        say("source.pullsAtOnce", most.get());
        end("source.stream", engine("sourcestream", limit(1)).sendAll(RequestSource.from(
                java.util.stream.Stream.of(req("s", "st0"), req("s", "st1")))).lifetime().awaitCompletion());
        // With a response handler: told of sourced requests too.
        List<String> told = Collections.synchronizedList(new ArrayList<>());
        Iterator<HttpRequest> two = List.of(req("s", "sh0"), req("s", "sh1")).iterator();
        end("source.handler", engine("sourcehandler", limit(1)).sendAll(RequestSource.from(two), (ResponseHandler) (v, y) -> {
            told.add(tagOf(v));
            return Retention.KEEP;
        }).lifetime().awaitCompletion());
        say("source.handlerTold", told);
    }

    private static SourcedRequest item(java.util.function.Supplier<HttpRequest> request, java.util.function.Supplier<String> label) {
        return new SourcedRequest() {
            @Override public HttpRequest request() { return request.get(); }
            @Override public String label() { return label.get(); }
        };
    }

    /** Every way a source can end: the run finishes with what it had. */
    private void sourceEnds() throws Exception {
        Map<String, java.util.function.Supplier<SourcedRequest>> ends = new LinkedHashMap<>();
        ends.put("null", () -> null);
        ends.put("noSuchElement", () -> { throw new NoSuchElementException(); });
        ends.put("throws", () -> { throw new IllegalStateException("on purpose"); });
        ends.put("nullRequest", () -> item(() -> null, () -> "N"));
        ends.put("requestThrows", () -> item(() -> { throw new IllegalStateException("on purpose"); }, () -> "N"));
        ends.put("labelThrows", () -> item(() -> req("s", "senever"), () -> { throw new IllegalStateException("on purpose"); }));
        for (var end : ends.entrySet()) {
            AtomicInteger n = new AtomicInteger();
            RequestSource src = () -> n.getAndIncrement() == 0
                    ? item(() -> req("s", "se" + end.getKey()), () -> null) : end.getValue().get();
            end("sourceEnds." + end.getKey(), engine("sourceends", limit(1)).sendAll(src).lifetime().awaitCompletion());
            say("sourceEnds." + end.getKey() + ".pulls", n.get());
        }
        say("sourceEnds.unreadableItemSent", hits("senever"));
    }

    /** Cancel and the deadline stop an endless source. */
    private void sourceStops() throws Exception {
        AtomicInteger n = new AtomicInteger();
        RequestSource endless = () -> SourcedRequest.sourcedRequest(req("g", "en" + n.getAndIncrement()), "E");
        RequestExecution x = engine("endless", limit(1)).sendAll(endless);
        until(() -> hits("en0") == 1);
        x.lifetime().cancel();
        release("en0");
        end("sourceStops.cancel", x.lifetime().awaitCompletion());
        quiet();
        say("sourceStops.cancelPulls", n.get());
        AtomicInteger m = new AtomicInteger();
        RequestSource more = () -> SourcedRequest.sourcedRequest(req("s", "ed" + m.getAndIncrement()), "E");
        RequestExecution y = engine("endlessdeadline", limit(2)).sendAll(more, Duration.ofMillis(700));
        RequestExecutionResult r = y.lifetime().awaitCompletion();
        // A pull under way when the run ends may still count, once.
        quiet();
        int pulled = m.get();
        quiet();
        boolean only = true, agree = true;
        for (RequestResult v : r.results()) {
            boolean answered = v.status() == RequestStatus.RESPONDED;
            only &= answered || v.status() == RequestStatus.TIMED_OUT;
            agree &= hits(tagOf(v)) == (answered ? 1 : 0);
        }
        say("sourceStops.deadline", "pulledSome=" + (pulled > 1) + " pulledAfterTheEnd=" + (m.get() - pulled)
                + " noPullLost=" + (r.results().size() == pulled || r.results().size() == pulled - 1) + " onlyRespondedOrTimedOut=" + only
                + " serverAgrees=" + agree + " cancelled=" + r.cancelled());
    }

    /** The smallest gap between arrivals is at least ms. */
    private boolean spaced(String prefix, int n, long ms) {
        List<Long> at = new ArrayList<>();
        for (int i = 0; i < n; i++) at.add(arrived.getOrDefault(prefix + i, 0L));
        Collections.sort(at);
        for (int i = 1; i < n; i++) if (at.get(i) - at.get(i - 1) < ms * 1_000_000) return false;
        return true;
    }

    /** Sends of one pool start the throttle apart. Arrival is later than the
     *  start by however busy the machine is, so half the gap is asked for;
     *  without a throttle there would be none. */
    private void throttle() throws Exception {
        var e = engine("throttle", limit(4).withThrottle(Duration.ofMillis(600)));
        for (int i = 0; i < 4; i++) e.queue(req("s", "th" + i), "T" + i);
        end("throttle", e.sendAll().lifetime().awaitCompletion());
        say("throttle.spaced", spaced("th", 4, 300));
        ResourcePool pool = limit(4).withThrottle(Duration.ofMillis(600));
        var a = engine("throttlea", pool);
        var b = engine("throttleb", pool);
        for (int i = 0; i < 2; i++) { a.queue(req("s", "ts" + i), "A" + i); b.queue(req("s", "ts" + (i + 2)), "B" + i); }
        RequestExecution ax = a.sendAll(), bx = b.sendAll();
        end("throttle.sharedA", ax.lifetime().awaitCompletion());
        end("throttle.sharedB", bx.lifetime().awaitCompletion());
        say("throttle.sharedSpaced", spaced("ts", 4, 300));
        // Cancelled while requests wait for their turn: they are never sent.
        // How soon the run ends is not recorded.
        var c = engine("throttlecancel", limit(2).withThrottle(Duration.ofSeconds(3)));
        for (int i = 0; i < 4; i++) c.queue(req("s", "tc" + i), "C" + i);
        RequestExecution cx = c.sendAll();
        until(() -> cx.stats().completed() == 1);
        cx.lifetime().cancel();
        end("throttle.cancelled", cx.lifetime().awaitCompletion());
    }

    private void retries() throws Exception {
        // One attempt of the engine may be more than one connection of the
        // sender, so attempts are counted against a run without retries.
        var none = engine("retrynone");
        none.queue(req("x", "rn"), "R");
        RequestExecutionResult nr = none.sendAll().lifetime().awaitCompletion();
        int one = Math.max(1, hits("rn"));
        say("retry.none", nr.results().get(0).status() + " " + stats(nr.stats()) + " sent=" + (hits("rn") > 0));
        var two = engine("retrytwo", ResourcePool.resourcePool().withMaxRetries(2));
        two.queue(req("x", "rt"), "R");
        RequestExecutionResult tr = two.sendAll().lifetime().awaitCompletion();
        say("retry.two", tr.results().get(0).status() + " " + stats(tr.stats()) + " attempts=" + hits("rt") / (double) one);
        var ok = engine("retryok", ResourcePool.resourcePool().withMaxRetries(3));
        ok.queue(req("s", "rk"), "R");
        end("retry.answered", ok.sendAll().lifetime().awaitCompletion());
        // Cancelled during the first attempt: that attempt stands, no other.
        var c = engine("retrycancel", limit(1).withMaxRetries(5));
        c.queue(req("xg", "rc"), "R0");
        c.queue(req("s", "rd"), "R1");
        RequestExecution cx = c.sendAll();
        until(() -> hits("rc") == 1);
        cx.lifetime().cancel();
        release("rc");
        RequestExecutionResult cr = cx.lifetime().awaitCompletion();
        List<String> l = new ArrayList<>();
        for (RequestResult v : cr.results()) l.add(v.label() + ":" + v.status());
        Collections.sort(l);
        say("retry.cancelled", l + " " + stats(cr.stats()) + " attempts=" + hits("rc") / (double) one + " other=" + hits("rd"));
        // Retries are not told to the response handler one by one.
        AtomicInteger told = new AtomicInteger();
        var h = engine("retryhandler", limit(1).withMaxRetries(2));
        h.queue(req("x", "rh"), "R");
        h.sendAll((ResponseHandler) (v, x) -> { told.incrementAndGet(); return Retention.KEEP; }).lifetime().awaitCompletion();
        say("retry.handlerCalls", told.get());
    }

    private void failures() throws Exception {
        int closed;
        try (ServerSocket s = new ServerSocket(0, 1, java.net.InetAddress.getLoopbackAddress())) { closed = s.getLocalPort(); }
        var e = engine("failed", limit(1));
        e.queue(HttpRequest.httpRequest(HttpService.httpService("127.0.0.1", closed, false), "GET /s/refused HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"), "refused");
        e.queue(HttpRequest.httpRequest("GET /s/noservice HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"), "no service");
        e.queue(req("s", "fa0"), "after");
        RequestExecutionResult r = e.sendAll().lifetime().awaitCompletion();
        say("failed.results", inOrder(r) + " " + stats(r.stats()));
    }

    private void namedPools() throws Exception {
        for (String name : new String[] { "Default resource pool", "no such pool" }) {
            var e = engine("named", ResourcePool.existingResourcePool(name));
            e.queue(req("s", "na" + name.charAt(0)), "N");
            end("named." + name, e.sendAll().lifetime().awaitCompletion());
        }
        for (ResourcePool p : List.of(ResourcePool.defaultResourcePool(), ResourcePool.existingResourcePool("Default resource pool"))) {
            say("named.limit", thrown(() -> p.withConcurrentRequestLimit(2)));
            say("named.throttle", thrown(() -> p.withThrottle(Duration.ofMillis(1))));
            say("named.retries", thrown(() -> p.withMaxRetries(1)));
        }
    }

    private void races() throws Exception {
        // Cancel at once, many times: one result each, and the server agrees.
        int wrong = 0, late = 0;
        Map<String, RequestStatus> outcome = new HashMap<>();
        for (int round = 0; round < 100; round++) {
            var e = engine("race");
            String prefix = "ra" + round + "_";
            for (int i = 0; i < 8; i++) e.queue(req("s", prefix + i));
            RequestExecution x = e.sendAll();
            long spin = System.nanoTime() + (round % 50) * 4_000L;
            while (System.nanoTime() < spin) Thread.onSpinWait();
            x.lifetime().cancel();
            long returned = System.nanoTime();
            RequestExecutionResult r = x.lifetime().awaitCompletion();
            if (r.results().size() != 8 || !r.cancelled() && r.stats().completed() != 8) wrong++;
            for (RequestResult v : r.results()) outcome.put(tagOf(v), v.status());
            int after = 0;
            for (int i = 0; i < 8; i++) if (arrived.getOrDefault(prefix + i, returned) > returned) after++;
            if (after > 4) late++;
        }
        quiet();
        int disagree = 0;
        for (var o : outcome.entrySet()) {
            int want = o.getValue() == RequestStatus.RESPONDED ? 1 : o.getValue() == RequestStatus.DROPPED ? 0 : -1;
            if (hits(o.getKey()) != want) disagree++;
        }
        say("race.cancel", "results=" + outcome.size() + " wrongRounds=" + wrong + " serverDisagrees=" + disagree
                + " roundsWithMoreThanFourSendsAfterCancel=" + late);
        // Two sendAll at once: one wins.
        int fair = 0;
        for (int round = 0; round < 20; round++) {
            String tag = "rs" + round;
            var e = engine("racestart", limit(1));
            e.queue(req("g", tag));
            AtomicInteger won = new AtomicInteger(), refused = new AtomicInteger();
            CyclicBarrier both = new CyclicBarrier(2);
            Runnable start = () -> {
                try { both.await(); e.sendAll(); won.incrementAndGet(); }
                catch (IllegalStateException x) { refused.incrementAndGet(); }
                catch (Exception x) { waitsRunOut.incrementAndGet(); }
            };
            Thread a = new Thread(start), b = new Thread(start);
            a.start(); b.start(); a.join(); b.join();
            release(tag);
            until(() -> hits(tag) == 1);
            if (won.get() == 1 && refused.get() == 1) fair++;
        }
        say("race.start", fair + " of 20 with one winner");
    }

    private void arguments() throws Exception {
        var e = engine("arguments", limit(1));
        e.queue(req("s", "ar0"), "A0");
        say("arguments.queueNull", thrown(() -> e.queue(null)));
        say("arguments.zero", thrown(() -> e.sendAll(Duration.ZERO)));
        say("arguments.negative", thrown(() -> e.sendAll(Duration.ofMillis(-1))));
        say("arguments.nullTimeout", thrown(() -> e.sendAll((Duration) null)));
        say("arguments.nullSource", thrown(() -> e.sendAll((RequestSource) null)));
        say("arguments.nullHandler", thrown(() -> e.sendAll((ResponseHandler) null)));
        // None of them took the queue.
        end("arguments", e.sendAll().lifetime().awaitCompletion());
    }

    /** Unloading ends a run before the unloading handlers run, calls no
     *  completion handler, and sends nothing for a run started then. Logged
     *  on lines of their own, after the rest. */
    private void unload() throws Exception {
        var e = engine("unload", limit(1));
        for (int i = 0; i < 3; i++) e.queue(req("g", "ul" + i), "U" + i);
        RequestExecution x = e.sendAll();
        until(() -> hits("ul0") == 1);
        x.lifetime().pause();
        release("ul0");
        until(() -> x.stats().completed() == 1);
        x.lifetime().onComplete(r -> api.logging().logToError("rqunload handlerCalled = true"));
        api.extension().registerUnloadingHandler(() -> {
            RequestExecutionResult r = x.lifetime().awaitCompletion();
            api.logging().logToError("rqunload paused = " + sorted(r) + " " + stats(r.stats()) + " cancelled=" + r.cancelled());
            var d = engine("duringunload", limit(1));
            d.queue(req("s", "du0"), "D0");
            RequestExecutionResult n = d.sendAll().lifetime().awaitCompletion();
            api.logging().logToError("rqunload started = " + sorted(n) + " " + stats(n.stats()) + " cancelled=" + n.cancelled());
        });
        say("unload.before", stats(x.stats()));
    }
}
