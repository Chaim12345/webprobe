// Row 25: createRequestEngine runs its queue on worker threads, not on the
// caller. Result completion order, the worker cap (default 4, lower with a resource
// pool limit), live stats, pause/resume/cancel, the sendAll(Duration)
// deadline and onComplete, against a loopback server this extension serves
// itself (path /s/<ms>/<tag> answers after <ms>; /g/<tag> answers when the
// test releases that tag's gate, so orderings do not depend on sleep timing).
// A purpose-built test extension, not evidence of unmodified BApp parity.
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.execution.RequestEngineOptions;
import burp.api.montoya.http.execution.RequestExecution;
import burp.api.montoya.http.execution.RequestExecutionEngine;
import burp.api.montoya.http.execution.RequestExecutionResult;
import burp.api.montoya.http.execution.RequestResult;
import burp.api.montoya.http.execution.RequestStatus;
import burp.api.montoya.http.execution.ResourcePool;
import burp.api.montoya.http.message.requests.HttpRequest;

import java.io.InputStream;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

public class RequestEngineExtension implements BurpExtension {
    private static final AtomicInteger CURRENT = new AtomicInteger();
    private static final AtomicInteger MAX = new AtomicInteger();
    private static final Map<String, AtomicInteger> HITS = new ConcurrentHashMap<>();
    private static final Map<String, CountDownLatch> GATES = new ConcurrentHashMap<>();
    /** When each tag's request reached the server (System.nanoTime). */
    private static final Map<String, Long> ARRIVED = new ConcurrentHashMap<>();

    private static CountDownLatch gate(String tag) {
        return GATES.computeIfAbsent(tag, k -> new CountDownLatch(1));
    }

    private static void release(String tag) {
        gate(tag).countDown();
    }

    private static int hits(String tag) {
        AtomicInteger n = HITS.get(tag);
        return n == null ? 0 : n.get();
    }

    private static boolean until(java.util.function.BooleanSupplier cond) throws InterruptedException {
        long end = System.nanoTime() + 10_000_000_000L;
        while (System.nanoTime() < end) {
            if (cond.getAsBoolean()) return true;
            Thread.sleep(10);
        }
        return cond.getAsBoolean();
    }

    private static void check(boolean ok, String message) {
        if (!ok) throw new AssertionError(message);
    }

    private static void serve(ServerSocket server) {
        try {
            while (!server.isClosed()) {
                Socket s = server.accept();
                Thread t = new Thread(() -> answer(s));
                t.setDaemon(true);
                t.start();
            }
        } catch (Exception e) {
            // Server closed at the end; the checks already ran.
        }
    }

    private static void answer(Socket s) {
        try (s) {
            InputStream in = s.getInputStream();
            StringBuilder head = new StringBuilder();
            int b;
            while ((b = in.read()) >= 0) {
                head.append((char) b);
                if (head.toString().endsWith("\r\n\r\n")) break;
            }
            String line = head.toString().split("\r\n")[0];
            String path = line.contains(" ") ? line.split(" ")[1] : "/";
            String[] parts = path.split("/"); // "", "s", ms, tag  or  "", "g", tag
            boolean gated = parts.length > 2 && parts[1].equals("g");
            long ms = !gated && parts.length > 2 ? Long.parseLong(parts[2]) : 0;
            String tag = gated ? parts[2] : parts.length > 3 ? parts[3] : "";
            ARRIVED.putIfAbsent(tag, System.nanoTime());
            HITS.computeIfAbsent(tag, k -> new AtomicInteger()).incrementAndGet();
            int now = CURRENT.incrementAndGet();
            MAX.accumulateAndGet(now, Math::max);
            try {
                if (gated) gate(tag).await(30, TimeUnit.SECONDS);
                else Thread.sleep(ms);
            } finally {
                CURRENT.decrementAndGet();
            }
            byte[] body = ("ok:" + path).getBytes(StandardCharsets.UTF_8);
            OutputStream out = s.getOutputStream();
            out.write(("HTTP/1.1 200 OK\r\nContent-Length: " + body.length + "\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.UTF_8));
            out.write(body);
            out.flush();
        } catch (Exception e) {
            // Client gone.
        }
    }

    private static HttpRequest req(HttpService svc, long ms, String tag) {
        return HttpRequest.httpRequest(svc, "GET /s/" + ms + "/" + tag + " HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    }

    private static HttpRequest reqGate(HttpService svc, String tag) {
        return HttpRequest.httpRequest(svc, "GET /g/" + tag + " HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    }

    /** Hits for prefix0 .. prefix(n-1). */
    private static int hitsOf(String prefix, int n) {
        int sum = 0;
        for (int i = 0; i < n; i++) sum += hits(prefix + i);
        return sum;
    }

    /** The tag of a result: the last path segment of its request. */
    private static String tagOf(RequestResult r) {
        String path = r.requestResponse().request().path();
        return path.substring(path.lastIndexOf('/') + 1);
    }

    /** Live threads whose name starts with prefix, by identity. */
    private static java.util.Set<Thread> threadsNamed(String prefix) {
        java.util.Set<Thread> out = new java.util.HashSet<>();
        for (Thread t : Thread.getAllStackTraces().keySet()) if (t.getName().startsWith(prefix)) out.add(t);
        return out;
    }

    private static int count(RequestExecutionResult r, RequestStatus status) {
        int n = 0;
        for (RequestResult x : r.results()) if (x.status() == status) n++;
        return n;
    }

    @Override
    public void initialize(MontoyaApi api) {
        try { run(api); } catch (Exception e) { throw new RuntimeException(e); }
    }

    private void run(MontoyaApi api) throws Exception {
        api.extension().setName("Request engine regression");
        ServerSocket server = new ServerSocket(0);
        Thread st = new Thread(() -> serve(server));
        st.setDaemon(true);
        st.start();
        HttpService svc = HttpService.httpService("127.0.0.1", server.getLocalPort(), false);

        // 1. sendAll returns at once while the sends are held on gates, so
        //    "not finished" cannot race the answers. Results are in completion
        //    order: the test releases L3, L2, L1, L0 one at a time and waits
        //    for each to be recorded, then releases the rest. The default
        //    pool is 4 workers.
        RequestExecutionEngine engine = api.http().createRequestEngine(RequestEngineOptions.requestEngineOptions().withName("order"));
        for (int i = 0; i < 10; i++) engine.queue(reqGate(svc, "a" + i), "L" + i);
        long t0 = System.nanoTime();
        RequestExecution exec = engine.sendAll();
        // The sends stay held on their gates until the test releases them, so
        // a sendAll that waited for them would never return. The bound only
        // has to separate "returned" from "blocked": 5 s leaves room for a
        // loaded machine (200 ms failed under a full parallel test run).
        check(System.nanoTime() - t0 < 5_000_000_000L, "sendAll must not wait for the sends");
        check(!exec.lifetime().finished(), "not finished right after sendAll");
        check(exec.stats().requested() == 10, "requested");
        // The server counts a hit before it records the number of sends on the
        // wire, so wait for both before releasing any gate.
        check(until(() -> hits("a0") + hits("a1") + hits("a2") + hits("a3") == 4 && MAX.get() == 4),
                "first four sends reached the server, saw " + MAX.get() + " at once");
        check(exec.stats().inFlight() == 4 && exec.stats().pending() == 6, "four on the wire, six waiting: "
                + exec.stats().inFlight() + " / " + exec.stats().pending());
        int[] firstFour = { 3, 2, 1, 0 };
        for (int k = 0; k < 4; k++) {
            release("a" + firstFour[k]);
            final int want = k + 1;
            check(until(() -> exec.stats().completed() >= want), "completion " + want + " recorded");
        }
        for (int i = 4; i < 10; i++) release("a" + i);
        RequestExecutionResult res = exec.lifetime().awaitCompletion();
        check(exec.lifetime().finished(), "finished after await");
        check(res.results().size() == 10 && res.stats().completed() == 10 && res.stats().failed() == 0
                && res.stats().inFlight() == 0 && res.stats().pending() == 0, "final stats");
        List<String> order = new ArrayList<>();
        for (RequestResult r : res.results()) {
            String label = r.label();
            order.add(label);
            check(r.status() == RequestStatus.RESPONDED, "status " + label);
            check(r.requestResponse().response().bodyToString().contains("/a" + label.substring(1)),
                    "response belongs to its request " + label);
        }
        check(order.subList(0, 4).equals(List.of("L3", "L2", "L1", "L0")), "completion order, not queue order: " + order);
        for (int i = 0; i < 10; i++) check(order.contains("L" + i), "every label appears once: " + order);
        check(!res.cancelled(), "not cancelled");
        check(MAX.get() == 4, "default pool is 4 workers, saw " + MAX.get());
        exec.lifetime().cancel();
        check(!exec.lifetime().awaitCompletion().cancelled(), "cancel after finish changes nothing");

        // 2. A resource pool limit caps the workers lower; more requests than
        //    workers still all complete (a queued request waits for a worker;
        //    its 120 s wait for the answer starts when it is sent).
        MAX.set(0);
        RequestExecutionEngine capped = api.http().createRequestEngine(RequestEngineOptions.requestEngineOptions()
                .withName("capped").withResourcePool(ResourcePool.resourcePool().withConcurrentRequestLimit(2)));
        for (int i = 0; i < 6; i++) capped.queue(req(svc, 150, "b" + i), "B" + i);
        RequestExecutionResult cres = capped.sendAll().lifetime().awaitCompletion();
        check(count(cres, RequestStatus.RESPONDED) == 6, "capped engine answered all six");
        check(MAX.get() <= 2, "pool limit 2, saw " + MAX.get());

        // 3. Pause holds new sends, resume continues; stats are live.
        RequestExecutionEngine pe = api.http().createRequestEngine(RequestEngineOptions.requestEngineOptions()
                .withName("pause").withResourcePool(ResourcePool.resourcePool().withConcurrentRequestLimit(2)));
        for (int i = 0; i < 6; i++) pe.queue(req(svc, 200, "p" + i), "P" + i);
        RequestExecution pexec = pe.sendAll();
        pexec.lifetime().pause();
        Thread.sleep(700);
        check(pexec.stats().completed() <= 2 && pexec.stats().pending() >= 4, "pause holds new sends: "
                + pexec.stats().completed() + " done, " + pexec.stats().pending() + " pending");
        check(!pexec.lifetime().finished(), "paused is not finished");
        pexec.lifetime().resume();
        RequestExecutionResult pres = pexec.lifetime().awaitCompletion();
        check(count(pres, RequestStatus.RESPONDED) == 6, "resume finishes all");

        // 4. Cancel: no new send starts; those on the wire finish.
        RequestExecutionEngine ce = api.http().createRequestEngine(RequestEngineOptions.requestEngineOptions()
                .withName("cancel").withResourcePool(ResourcePool.resourcePool().withConcurrentRequestLimit(2)));
        //    The two sends are held on gates, so "on the wire" does not
        //    depend on how fast the workers start (#713 c).
        for (int i = 0; i < 6; i++) ce.queue(reqGate(svc, "c" + i), "C" + i);
        RequestExecution cexec = ce.sendAll();
        // Not a sleep: cancel only once both sends are on the wire, so a
        // slow start cannot turn this into zero in flight (#713 c).
        check(until(() -> hits("c0") == 1 && hits("c1") == 1), "the first two sends reached the server");
        cexec.lifetime().cancel();
        for (int i = 0; i < 6; i++) release("c" + i);
        RequestExecutionResult cancelled = cexec.lifetime().awaitCompletion();
        check(cancelled.cancelled(), "cancelled flag");
        check(count(cancelled, RequestStatus.RESPONDED) == 2 && count(cancelled, RequestStatus.DROPPED) == 4,
                "in-flight finish, the rest are dropped: " + count(cancelled, RequestStatus.RESPONDED) + "/"
                        + count(cancelled, RequestStatus.DROPPED));
        Thread.sleep(300);
        int hits = 0;
        for (int i = 0; i < 6; i++) hits += HITS.getOrDefault("c" + i, new AtomicInteger()).get();
        check(hits == 2, "no send started after cancel, server saw " + hits);

        // 5. sendAll(Duration): sends started before the deadline finish,
        //    the rest are TIMED_OUT. Two workers; the sends are held on
        //    gates, so the split does not depend on send timing (#713 c):
        //    two finish, two more start before the 1.5 s deadline and are
        //    held past it, and the last two never start.
        RequestExecutionEngine de = api.http().createRequestEngine(RequestEngineOptions.requestEngineOptions()
                .withName("deadline").withResourcePool(ResourcePool.resourcePool().withConcurrentRequestLimit(2)));
        for (int i = 0; i < 6; i++) de.queue(reqGate(svc, "d" + i), "D" + i);
        // Taken before sendAll, so it is earlier than the run's own clock.
        long dBefore = System.nanoTime();
        RequestExecution dexec = de.sendAll(Duration.ofMillis(1500));
        check(until(() -> hits("d0") + hits("d1") == 2), "deadline test: first two sends on the wire");
        release("d0");
        release("d1");
        // If the machine is so slow that these two start after the deadline,
        // the final split below says so (two more TIMED_OUT). The time this
        // thread saw them is not when they started, so it is not asserted.
        check(until(() -> hits("d2") + hits("d3") == 2), "deadline test: next two sends on the wire");
        // They started before the deadline: the server's own arrival times,
        // not the time this thread noticed them. Measured from before
        // sendAll, which is stricter than the run's clock.
        for (String tag : new String[] { "d2", "d3" })
            check(ARRIVED.get(tag) - dBefore < 1_500_000_000L, "deadline test: " + tag + " reached the server before the deadline");
        // Hold them until the run's own clock is past the deadline: the
        // run starts its clock inside sendAll.
        check(until(() -> dexec.stats().elapsed().toMillis() >= 1600), "deadline test: the run's deadline has passed");
        release("d2");
        release("d3");
        RequestExecutionResult dres = dexec.lifetime().awaitCompletion();
        check(count(dres, RequestStatus.RESPONDED) == 4 && count(dres, RequestStatus.TIMED_OUT) == 2,
                "deadline: " + count(dres, RequestStatus.RESPONDED) + " responded, " + count(dres, RequestStatus.TIMED_OUT) + " timed out");

        // 6. Pause time counts toward the deadline: a paused execution still
        //    ends at it, with its unstarted requests TIMED_OUT. The pause
        //    waits for both sends to be in flight first, so the split is
        //    exact: two RESPONDED, two TIMED_OUT (#713 n). 200 ms sends,
        //    500 ms deadline.
        RequestExecutionEngine we = api.http().createRequestEngine(RequestEngineOptions.requestEngineOptions()
                .withName("paused-deadline").withResourcePool(ResourcePool.resourcePool().withConcurrentRequestLimit(2)));
        for (int i = 0; i < 4; i++) we.queue(req(svc, 200, "w" + i), "W" + i);
        RequestExecution wexec = we.sendAll(Duration.ofMillis(500));
        check(until(() -> hits("w0") == 1 && hits("w1") == 1), "both sends in flight before the pause");
        wexec.lifetime().pause();
        check(until(() -> wexec.lifetime().finished()), "a paused execution ends at its deadline");
        RequestExecutionResult wres = wexec.lifetime().awaitCompletion();
        check(count(wres, RequestStatus.RESPONDED) == 2 && count(wres, RequestStatus.TIMED_OUT) == 2,
                "in flight respond, the rest time out: " + count(wres, RequestStatus.RESPONDED) + "/"
                        + count(wres, RequestStatus.TIMED_OUT));

        // 7. onComplete runs once per handler, also when it races
        //    awaitCompletion, also when registered after the end, and a
        //    throwing handler does not stop the next one.
        RequestExecutionEngine oe = api.http().createRequestEngine();
        for (int i = 0; i < 3; i++) oe.queue(req(svc, 100, "o" + i));
        RequestExecution oexec = oe.sendAll();
        AtomicInteger first = new AtomicInteger(), second = new AtomicInteger(), late = new AtomicInteger();
        oexec.lifetime().onComplete(r -> { first.incrementAndGet(); throw new IllegalStateException("handler failure on purpose"); });
        oexec.lifetime().onComplete(r -> second.incrementAndGet());
        oexec.lifetime().awaitCompletion();
        oexec.lifetime().onComplete(r -> late.incrementAndGet());
        Thread.sleep(200);
        check(first.get() == 1 && second.get() == 1 && late.get() == 1,
                "onComplete once each: " + first.get() + "/" + second.get() + "/" + late.get());

        // 8b. With a pool limit of 1, a completion handler that waits for a
        //     second run of the same engine does not deadlock: the worker has
        //     released its permit before the handler runs.
        RequestExecutionEngine he = api.http().createRequestEngine(RequestEngineOptions.requestEngineOptions()
                .withName("handler").withResourcePool(ResourcePool.resourcePool().withConcurrentRequestLimit(1)));
        he.queue(reqGate(svc, "h0"), "H0");
        RequestExecution h1 = he.sendAll();
        AtomicInteger followed = new AtomicInteger();
        h1.lifetime().onComplete(r -> {
            he.queue(req(svc, 10, "h1"), "H1");
            RequestExecutionResult inner = he.sendAll().lifetime().awaitCompletion();
            if (inner.results().size() == 1 && inner.results().get(0).status() == RequestStatus.RESPONDED) followed.incrementAndGet();
        });
        check(until(() -> hits("h0") == 1), "handler test send reached the server");
        release("h0");
        check(until(() -> followed.get() == 1), "a handler can wait on a follow-on run with a pool limit of 1");

        // 9. Was "a run waiting for a permit ends at its deadline", built
        //    on two overlapping runs of one engine. A second sendAll on an
        //    active engine is now rejected (#713 t), so the setup cannot be
        //    written anymore; the deadline-sweep coverage lives in 17. A
        //    cross-engine variant (two engines, one shared pool, one
        //    permit) needs #858's shared-pool permits, which this branch
        //    predates.

        // 10. A pool limit outside 1 to 999 is refused.
        for (int bad : new int[] { 0, -1, 1000 }) {
            boolean refused = false;
            try { ResourcePool.resourcePool().withConcurrentRequestLimit(bad); }
            catch (IllegalArgumentException e) { refused = true; }
            check(refused, "pool limit " + bad + " is refused");
        }

        // 11. A deadline too long for the clock means no deadline; the
        //     queued request is still sent.
        RequestExecutionEngine le = api.http().createRequestEngine();
        le.queue(req(svc, 10, "l0"), "L0");
        RequestExecutionResult lres = le.sendAll(Duration.ofSeconds(Long.MAX_VALUE)).lifetime().awaitCompletion();
        check(count(lres, RequestStatus.RESPONDED) == 1, "a very long deadline still sends the request");

        // 12. A timeout that is null, zero or negative is refused, and the
        //     queued request stays queued for the next sendAll.
        RequestExecutionEngine ne = api.http().createRequestEngine();
        ne.queue(req(svc, 10, "n0"), "N0");
        for (Duration bad : new Duration[] { null, Duration.ZERO, Duration.ofMillis(-1), Duration.ofSeconds(Long.MIN_VALUE) }) {
            boolean refused = false;
            try { ne.sendAll(bad); } catch (IllegalArgumentException e) { refused = true; }
            check(refused, "sendAll timeout " + bad + " is refused");
        }
        RequestExecutionResult nres = ne.sendAll().lifetime().awaitCompletion();
        check(count(nres, RequestStatus.RESPONDED) == 1, "the request of a refused sendAll is still queued");

        // 8. An empty queue finishes at once.
        RequestExecution empty = api.http().createRequestEngine().sendAll();
        check(empty.lifetime().finished() && empty.lifetime().awaitCompletion().results().isEmpty(), "empty queue");

        // 13. Unload: a paused run is ended before the unloading handlers
        //     run, so a handler that waits for it returns; its completion
        //     handler is not called into the unloading extension.
        RequestExecutionEngine ue = api.http().createRequestEngine(RequestEngineOptions.requestEngineOptions()
                .withName("unload").withResourcePool(ResourcePool.resourcePool().withConcurrentRequestLimit(1)));
        for (int i = 0; i < 30; i++) ue.queue(req(svc, 10, "u" + i), "U" + i);
        RequestExecution uexec = ue.sendAll();
        uexec.lifetime().pause();
        Thread.sleep(300);
        check(!uexec.lifetime().finished(), "the paused run is still open before unload");
        uexec.lifetime().onComplete(r -> api.logging().logToOutput("completion handler ran during unload"));
        api.extension().registerUnloadingHandler(() -> {
            RequestExecutionResult ended = uexec.lifetime().awaitCompletion();
            api.logging().logToOutput("unloading handler saw the run end: cancelled=" + ended.cancelled()
                    + " dropped=" + (count(ended, RequestStatus.DROPPED) > 0));
            // #713 h: a run started during unload, after stopEngines took
            // its snapshot, is stopped at once and sends nothing.
            RequestExecutionEngine due = api.http().createRequestEngine();
            due.queue(reqGate(svc, "duringUnload"), "DU");
            RequestExecutionResult du = due.sendAll().lifetime().awaitCompletion();
            api.logging().logToOutput("sendAll during unload: cancelled=" + du.cancelled()
                    + " sent=" + hits("duringUnload"));
        });

        // 14. Engines built on one resource pool share its limit (#713 r):
        //     two engines on a pool of 2 put 2 sends on the wire, not 4.
        ResourcePool sharedPool = ResourcePool.resourcePool().withConcurrentRequestLimit(2);
        RequestExecutionEngine s1 = api.http().createRequestEngine(RequestEngineOptions.requestEngineOptions()
                .withName("shared1").withResourcePool(sharedPool));
        RequestExecutionEngine s2 = api.http().createRequestEngine(RequestEngineOptions.requestEngineOptions()
                .withName("shared2").withResourcePool(sharedPool));
        for (int i = 0; i < 2; i++) { s1.queue(reqGate(svc, "s1" + i)); s2.queue(reqGate(svc, "s2" + i)); }
        MAX.set(0);
        s1.sendAll();
        s2.sendAll();
        check(until(() -> hits("s10") + hits("s11") + hits("s20") + hits("s21") == 2), "shared pool: two sends on the wire");
        Thread.sleep(300);
        check(hits("s10") + hits("s11") + hits("s20") + hits("s21") == 2,
                "the shared pool holds the other sends back, server saw " + (hits("s10") + hits("s11") + hits("s20") + hits("s21")));
        check(MAX.get() <= 2, "shared pool limit 2, saw " + MAX.get());
        for (int i = 0; i < 2; i++) { release("s1" + i); release("s2" + i); }
        check(until(() -> hits("s10") + hits("s11") + hits("s20") + hits("s21") == 4), "shared pool: all four sent");

        // 15. Engines created without a pool share the default pool's
        //     capacity: two engines, 4 workers by default, 4 sends on the
        //     wire in total, not 8.
        RequestExecutionEngine d1 = api.http().createRequestEngine();
        RequestExecutionEngine d2 = api.http().createRequestEngine();
        for (int i = 0; i < 4; i++) { d1.queue(reqGate(svc, "d1" + i)); d2.queue(reqGate(svc, "d2" + i)); }
        MAX.set(0);
        d1.sendAll();
        d2.sendAll();
        check(until(() -> {
            int n = 0;
            for (int i = 0; i < 4; i++) n += hits("d1" + i) + hits("d2" + i);
            return n == 4;
        }), "default pool: four sends on the wire");
        Thread.sleep(300);
        int dhits = 0;
        for (int i = 0; i < 4; i++) dhits += hits("d1" + i) + hits("d2" + i);
        check(dhits == 4, "the default pool is shared, server saw " + dhits);
        check(MAX.get() <= 4, "default pool holds 4, saw " + MAX.get());
        for (int i = 0; i < 4; i++) { release("d1" + i); release("d2" + i); }
        // (numbered 16-18 so #858's 14/15 and the other request-engine PRs
        //  merge without renumbering)

        // 16. One bounded worker pool per engine (#713 j): a run of 8
        //     requests is served by the same 4 worker threads, not one
        //     thread per request. Red on the old code: its per-run threads
        //     carried the run id in the name, so the webprobe-poolj-worker-*
        //     pattern never matched. An engine has one run at a time (#713 t)
        //     and its pool shuts down when that run ends, so the next run
        //     gets new threads; both are checked by thread identity (#903).
        RequestExecutionEngine jp = api.http().createRequestEngine(RequestEngineOptions.requestEngineOptions()
                .withName("poolj"));
        for (int i = 0; i < 8; i++) jp.queue(reqGate(svc, "j1_" + i));
        RequestExecution pr1 = jp.sendAll();
        check(until(() -> hitsOf("j1_", 8) == 4), "poolj: four of eight on the wire");
        Thread.sleep(300);
        java.util.Set<Thread> firstWorkers = threadsNamed("webprobe-poolj-worker-");
        check(firstWorkers.size() == 4, "one pool per engine, saw " + firstWorkers.size() + " poolj worker threads");
        check(hitsOf("j1_", 8) == 4, "poolj: the other four wait for a worker, saw " + hitsOf("j1_", 8));
        for (int i = 0; i < 4; i++) release("j1_" + i);
        check(until(() -> hitsOf("j1_", 8) == 8), "poolj: the waiting four went out");
        java.util.Set<Thread> laterWorkers = threadsNamed("webprobe-poolj-worker-");
        check(laterWorkers.equals(firstWorkers),
                "poolj: the waiting four ran on the same 4 threads, saw " + laterWorkers.size() + " threads, "
                        + (laterWorkers.equals(firstWorkers) ? "same" : "different") + " set");
        for (int i = 4; i < 8; i++) release("j1_" + i);
        check(count(pr1.lifetime().awaitCompletion(), RequestStatus.RESPONDED) == 8, "poolj: all eight answered");
        check(until(() -> threadsNamed("webprobe-poolj-worker-").isEmpty()),
                "poolj: the worker pool shuts down when the run ends");
        jp.queue(reqGate(svc, "j2_0"));
        RequestExecution pr2 = jp.sendAll();
        check(until(() -> hits("j2_0") == 1), "poolj: second run on the wire");
        java.util.Set<Thread> secondWorkers = threadsNamed("webprobe-poolj-worker-");
        secondWorkers.retainAll(firstWorkers);
        check(secondWorkers.isEmpty(), "poolj: the second run has a new pool, not the ended one's threads");
        release("j2_0");
        check(count(pr2.lifetime().awaitCompletion(), RequestStatus.RESPONDED) == 1, "poolj: the second run completed");
        check(until(() -> threadsNamed("webprobe-poolj-worker-").isEmpty()),
                "poolj: the second pool shuts down too");

        // 17. A run ends at its deadline even when every worker is on the
        //     wire (#713 j review): 8 gated requests, 4 workers, so 4
        //     requests never start; the deadline sweeper times them out
        //     while the workers sit in their sends.
        RequestExecutionEngine jd = api.http().createRequestEngine(RequestEngineOptions.requestEngineOptions()
                .withName("sweepj"));
        for (int i = 0; i < 8; i++) jd.queue(reqGate(svc, "jd" + i));
        RequestExecution swept = jd.sendAll(Duration.ofMillis(300));
        check(until(() -> hits("jd0") + hits("jd1") + hits("jd2") + hits("jd3") == 4), "sweepj: four sends on the wire");
        check(until(() -> swept.stats().failed() == 4),
                "sweepj: the four unstarted requests timed out while every worker was on the wire");
        for (int i = 0; i < 8; i++) release("jd" + i);
        RequestExecutionResult lateRes = swept.lifetime().awaitCompletion();
        check(count(lateRes, RequestStatus.TIMED_OUT) == 4 && count(lateRes, RequestStatus.RESPONDED) == 4,
                "sweepj: 4 timed out, 4 answered");
        // #903: and the right four of each: the ones on the wire answered,
        // the ones that never started timed out and never reached the server
        // (after a drain, so a late wrong send is still counted).
        Thread.sleep(300);
        check(lateRes.results().size() == 8, "sweepj: " + lateRes.results().size() + " results for 8 requests");
        for (RequestResult x : lateRes.results()) {
            String tag = tagOf(x);
            boolean onWire = tag.equals("jd0") || tag.equals("jd1") || tag.equals("jd2") || tag.equals("jd3");
            check(x.status() == (onWire ? RequestStatus.RESPONDED : RequestStatus.TIMED_OUT),
                    "sweepj: " + tag + " is " + x.status());
            check(hits(tag) == (onWire ? 1 : 0), "sweepj: " + tag + " reached the server " + hits(tag) + " time(s)");
        }

        // 18. awaitCompletion returns only after the completion handlers
        //     have run (#713 j review): the handler sleeps before counting,
        //     so an early return is caught.
        RequestExecutionEngine jh = api.http().createRequestEngine(RequestEngineOptions.requestEngineOptions()
                .withName("handj"));
        jh.queue(reqGate(svc, "jh0"));
        RequestExecution hx = jh.sendAll();
        AtomicInteger settled = new AtomicInteger();
        hx.lifetime().onComplete(r -> {
            try { Thread.sleep(300); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
            settled.incrementAndGet();
        });
        check(until(() -> hits("jh0") == 1), "handj: send on the wire");
        release("jh0");
        hx.lifetime().awaitCompletion();
        check(settled.get() == 1, "awaitCompletion returned before the handler ran");

        // 19. A completion handler that calls awaitCompletion on its own
        //     run returns instead of waiting on itself (#713 j review).
        RequestExecutionEngine js = api.http().createRequestEngine(RequestEngineOptions.requestEngineOptions()
                .withName("selfj"));
        js.queue(req(svc, 10, "js0"));
        RequestExecution sx = js.sendAll();
        AtomicInteger selfReturned = new AtomicInteger();
        sx.lifetime().onComplete(r -> {
            sx.lifetime().awaitCompletion();
            selfReturned.incrementAndGet();
        });
        sx.lifetime().awaitCompletion();
        check(until(() -> selfReturned.get() == 1), "a handler's own awaitCompletion returns at once");

        // 20. A paused run holds no pool threads (#713 j review): the run is
        //     paused with sends on the wire and two requests unstarted; as
        //     each send finishes its worker leaves the run, and resume()
        //     submits replacement workers. (A second sendAll on the same
        //     engine while this run is active is rejected, #713 t, so the
        //     freed threads are shown by the run finishing after resume.)
        RequestExecutionEngine pej = api.http().createRequestEngine(RequestEngineOptions.requestEngineOptions()
                .withName("pausej"));
        for (int i = 0; i < 6; i++) pej.queue(reqGate(svc, "pj" + i));
        RequestExecution pjr1 = pej.sendAll();
        check(until(() -> hits("pj0") + hits("pj1") + hits("pj2") + hits("pj3") == 4), "pausej: four sends on the wire");
        pjr1.lifetime().pause();
        for (int i = 0; i < 4; i++) release("pj" + i);
        check(!pjr1.lifetime().finished(), "pausej: run 1 paused with two requests unstarted");
        // A no-op pause would let a finished send's worker start pj4/pj5 at
        // once; give it a moment and require that nothing more was sent.
        try { Thread.sleep(300); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
        check(hits("pj4") == 0 && hits("pj5") == 0, "pausej: a paused run sends nothing (pause is not a no-op)");
        pjr1.lifetime().resume();
        for (int i = 4; i < 6; i++) release("pj" + i);
        check(until(() -> pjr1.lifetime().finished()), "pausej: run 1 finishes after resume");
        RequestExecutionResult pjrr = pjr1.lifetime().awaitCompletion();
        check(count(pjrr, RequestStatus.RESPONDED) == 6, "pausej: all six sent");

        // 21. A second sendAll while a run is active is rejected (#713 t);
        //     the queue is not consumed, and the engine runs again once
        //     the active run has ended.
        RequestExecutionEngine jt = api.http().createRequestEngine(RequestEngineOptions.requestEngineOptions()
                .withName("singlej"));
        jt.queue(reqGate(svc, "jt0"));
        RequestExecution t1 = jt.sendAll();
        check(until(() -> hits("jt0") == 1), "singlej: first run on the wire");
        jt.queue(req(svc, 10, "jt1"));
        boolean rejected = false;
        try {
            jt.sendAll();
        } catch (IllegalStateException e) {
            rejected = true;
        }
        check(rejected, "second sendAll while a run is active is rejected");
        // Cancel does not free the engine while a send is on the wire; the
        // error text says so (#867 review).
        t1.lifetime().cancel();
        String busyMsg = "";
        try {
            jt.sendAll();
        } catch (IllegalStateException e) {
            busyMsg = String.valueOf(e.getMessage());
        }
        check(busyMsg.contains("stays busy"), "after cancel the engine is still busy while a send is on the wire: " + busyMsg);
        release("jt0");
        t1.lifetime().awaitCompletion();
        RequestExecutionResult t2res = jt.sendAll().lifetime().awaitCompletion();
        check(count(t2res, RequestStatus.RESPONDED) == 1, "singlej: the queued request runs after the first run ends");
        check(t2res.results().stream().anyMatch(x -> x.status() == RequestStatus.RESPONDED
                && x.requestResponse().request().path().contains("/jt1")),
                "singlej: the responded request is jt1, not a replay of jt0");

        // 22. Two racing sendAll calls on one engine: exactly one wins
        //     (#713 t review). The gate keeps the first run active until
        //     both racers returned, so the loser's rejection is forced.
        RequestExecutionEngine jr = api.http().createRequestEngine(RequestEngineOptions.requestEngineOptions()
                .withName("racej"));
        jr.queue(reqGate(svc, "jr0"));
        AtomicInteger wins = new AtomicInteger(), losses = new AtomicInteger();
        Runnable race = () -> {
            try {
                jr.sendAll();
                wins.incrementAndGet();
            } catch (IllegalStateException e) {
                losses.incrementAndGet();
            }
        };
        Thread ra = new Thread(race), rb = new Thread(race);
        ra.start(); rb.start(); ra.join(); rb.join();
        check(wins.get() == 1 && losses.get() == 1,
                "one winner, one rejection: " + wins.get() + "/" + losses.get());
        release("jr0");
        check(until(() -> hits("jr0") == 1), "racej: the winning run sent the request");

        // 23. Cancel during sendAll, many times (#863, #713 g). The gap
        //     between take() and the send is microseconds wide and inside a
        //     worker, so no test can place a cancel in it without a seam in
        //     Bridge.java. This hammers the race instead, with the cancel at
        //     0-98 microseconds into the run, and checks on every round what
        //     can be seen from outside: a request the run reports DROPPED
        //     never reached the server, a RESPONDED one reached it once, and
        //     after cancel returned no more than the 4 workers' sends arrive.
        int rounds = 300, wrong = 0, overrun = 0;
        String firstWrong = "";
        Map<String, RequestStatus> outcome = new java.util.LinkedHashMap<>();
        for (int round = 0; round < rounds; round++) {
            RequestExecutionEngine stressEngine = api.http().createRequestEngine(RequestEngineOptions.requestEngineOptions()
                    .withName("stressj"));
            String prefix = "x" + round + "_";
            for (int i = 0; i < 8; i++) stressEngine.queue(req(svc, 0, prefix + i));
            RequestExecution run = stressEngine.sendAll();
            long spinUntil = System.nanoTime() + (round % 50) * 2_000L;
            while (System.nanoTime() < spinUntil) Thread.onSpinWait();
            run.lifetime().cancel();
            long cancelReturned = System.nanoTime();
            RequestExecutionResult stressRes = run.lifetime().awaitCompletion();
            // Every request has exactly one result, DROPPED or RESPONDED: a
            // missing result or any other status is a failure too.
            java.util.Set<String> tags = new java.util.HashSet<>();
            for (RequestResult x : stressRes.results()) {
                String tag = tagOf(x);
                tags.add(tag);
                outcome.put(tag, x.status());
                if (x.status() != RequestStatus.DROPPED && x.status() != RequestStatus.RESPONDED) {
                    if (wrong++ == 0) firstWrong = tag + " " + x.status();
                }
            }
            if (stressRes.results().size() != 8 || tags.size() != 8) {
                if (wrong++ == 0) firstWrong = "round " + round + ": " + stressRes.results().size() + " results";
            }
            // Arrivals after cancel returned, by the server's own clock (the
            // same JVM's nanoTime), not a sample taken after cancel: only a
            // send already on the wire may still arrive, at most one per
            // worker.
            int afterCancel = 0;
            for (int i = 0; i < 8; i++) {
                Long at = ARRIVED.get(prefix + i);
                if (at != null && at - cancelReturned > 0) afterCancel++;
            }
            if (afterCancel > 4) overrun++;
        }
        // A wrongly sent DROPPED request could still be on its way when its
        // run completed: let the loopback server drain before the final
        // per-request count.
        Thread.sleep(500);
        for (Map.Entry<String, RequestStatus> e : outcome.entrySet()) {
            int expected = e.getValue() == RequestStatus.DROPPED ? 0 : 1;
            if (hits(e.getKey()) != expected) {
                if (wrong++ == 0) firstWrong = e.getKey() + " " + e.getValue() + " hits=" + hits(e.getKey());
            }
        }
        check(outcome.size() == rounds * 8, "stressj: " + outcome.size() + " results for " + (rounds * 8) + " requests");
        check(wrong == 0, "stressj: " + wrong + " request(s) missing, failed or disagreeing with the server, first: " + firstWrong);
        check(overrun == 0, "stressj: " + overrun + " round(s) had more than the in-flight four arrive after cancel returned");

        // 24. A ResponseHandler is told of every sent request, and its
        //     Retention decides what results() keeps; stats count all (#633).
        RequestExecutionEngine rh = api.http().createRequestEngine(RequestEngineOptions.requestEngineOptions().withName("rhj"));
        for (int i = 0; i < 4; i++) rh.queue(req(svc, 0, "rh" + i), "RH" + i);
        AtomicInteger told = new AtomicInteger();
        RequestExecutionResult rhRes = rh.sendAll((burp.api.montoya.http.execution.ResponseHandler) (r, ex) -> {
            told.incrementAndGet();
            check(ex != null, "the handler gets the execution");
            int n = Integer.parseInt(r.label().substring(2));
            return n % 2 == 0 ? burp.api.montoya.http.execution.Retention.KEEP : burp.api.montoya.http.execution.Retention.DROP;
        }).lifetime().awaitCompletion();
        check(told.get() == 4, "rhj: handler told of 4 responses, got " + told.get());
        java.util.Set<String> kept = new java.util.TreeSet<>();
        for (RequestResult x : rhRes.results()) kept.add(x.label());
        check(kept.equals(new java.util.TreeSet<>(List.of("RH0", "RH2"))), "rhj: kept only the KEEP results: " + kept);
        check(rhRes.stats().completed() == 4 && rhRes.stats().requested() == 4,
                "rhj: stats count dropped results too: " + rhRes.stats().completed() + "/" + rhRes.stats().requested());

        // 25. A handler can queue a follow-up on the running execution
        //     (RequestExecution.queue); it is sent and reported (#633).
        RequestExecutionEngine fq = api.http().createRequestEngine(RequestEngineOptions.requestEngineOptions().withName("fqj"));
        fq.queue(req(svc, 0, "fq0"), "FQ0");
        RequestExecutionResult fqRes = fq.sendAll((burp.api.montoya.http.execution.ResponseHandler) (r, ex) -> {
            if (r.label().equals("FQ0")) ex.queue(req(svc, 0, "fq1"), "FQ1");
            return burp.api.montoya.http.execution.Retention.KEEP;
        }).lifetime().awaitCompletion();
        java.util.Set<String> fql = new java.util.TreeSet<>();
        for (RequestResult x : fqRes.results()) fql.add(x.label() + ":" + x.status());
        check(fql.equals(new java.util.TreeSet<>(List.of("FQ0:RESPONDED", "FQ1:RESPONDED"))), "fqj: the follow-up was sent: " + fql);
        check(hits("fq1") == 1, "fqj: fq1 reached the server once");
        // A handler that waits for its own execution is refused at once
        // rather than hanging the run (#633 review).
        RequestExecutionEngine sw = api.http().createRequestEngine(RequestEngineOptions.requestEngineOptions().withName("selfwait"));
        sw.queue(req(svc, 0, "sw0"), "SW0");
        java.util.concurrent.atomic.AtomicReference<String> swSaw = new java.util.concurrent.atomic.AtomicReference<>("not called");
        RequestExecution swRun = sw.sendAll((burp.api.montoya.http.execution.ResponseHandler) (r, ex) -> {
            try { ex.lifetime().awaitCompletion(); swSaw.set("returned"); }
            catch (IllegalStateException e) { swSaw.set("refused"); }
            return burp.api.montoya.http.execution.Retention.KEEP;
        });
        check(until(() -> swRun.lifetime().finished()), "selfwait: the run finishes");
        check(swSaw.get().equals("refused"), "selfwait: awaitCompletion from its own handler is refused: " + swSaw.get());

        // 26. queue() on an execution that is still running adds to it; on a
        //     finished one it is refused (#633).
        RequestExecutionEngine qe = api.http().createRequestEngine(RequestEngineOptions.requestEngineOptions().withName("qej"));
        qe.queue(reqGate(svc, "qe0"), "QE0");
        RequestExecution qrun = qe.sendAll();
        check(until(() -> hits("qe0") == 1), "qej: qe0 on the wire");
        qrun.queue(req(svc, 0, "qe1"), "QE1");
        release("qe0");
        RequestExecutionResult qres = qrun.lifetime().awaitCompletion();
        check(qres.results().size() == 2 && qres.stats().requested() == 2, "qej: two results, two requested: " + qres.results().size());
        boolean refused = false;
        try { qrun.queue(req(svc, 0, "qe2")); } catch (IllegalStateException e) { refused = true; }
        check(refused, "qej: queue on a finished execution is refused");
        check(hits("qe2") == 0, "qej: the refused request was not sent");

        // 27. A RequestSource is pulled until it returns null, with its
        //     labels; RequestSource.from(stream) works too (#633).
        AtomicInteger pulled = new AtomicInteger();
        burp.api.montoya.http.execution.RequestSource five = () -> {
            int n = pulled.getAndIncrement();
            return n < 5 ? burp.api.montoya.http.execution.SourcedRequest.sourcedRequest(req(svc, 0, "src" + n), "S" + n) : null;
        };
        RequestExecutionEngine se = api.http().createRequestEngine(RequestEngineOptions.requestEngineOptions().withName("srcj"));
        RequestExecutionResult sres = se.sendAll(five).lifetime().awaitCompletion();
        java.util.Set<String> sl = new java.util.TreeSet<>();
        for (RequestResult x : sres.results()) sl.add(x.label());
        check(sl.equals(new java.util.TreeSet<>(List.of("S0", "S1", "S2", "S3", "S4"))), "srcj: every sourced request with its label: " + sl);
        check(hitsOf("src", 5) == 5, "srcj: each sourced request reached the server once");
        RequestExecutionEngine se2 = api.http().createRequestEngine(RequestEngineOptions.requestEngineOptions().withName("srcs"));
        se2.queue(req(svc, 0, "sq0"), "SQ0");
        RequestExecutionResult srcs2 = se2.sendAll(burp.api.montoya.http.execution.RequestSource.from(
                java.util.stream.Stream.of(req(svc, 0, "ss0"), req(svc, 0, "ss1")))).lifetime().awaitCompletion();
        check(srcs2.results().size() == 3 && hits("sq0") == 1 && hitsOf("ss", 2) == 2,
                "srcs: the engine queue and the stream source are both sent: " + srcs2.results().size());

        // 28. An endless source ends at the sendAll deadline, without hanging
        //     (#633): pulling stops, and the run finishes.
        AtomicInteger endless = new AtomicInteger();
        burp.api.montoya.http.execution.RequestSource forever = () -> burp.api.montoya.http.execution.SourcedRequest.sourcedRequest(req(svc, 20, "inf" + endless.getAndIncrement()));
        RequestExecutionEngine fe = api.http().createRequestEngine(RequestEngineOptions.requestEngineOptions().withName("infj"));
        long infStart = System.nanoTime();
        RequestExecution frun = fe.sendAll(forever, Duration.ofMillis(400));
        check(until(() -> frun.lifetime().finished()), "infj: an endless source ends at the deadline");
        long infMs = (System.nanoTime() - infStart) / 1_000_000;
        int pulledAtEnd = endless.get();
        check(pulledAtEnd > 1, "infj: the source was pulled while the run ran: " + pulledAtEnd);
        check(infMs >= 350, "infj: the run lasted until its deadline, not less: " + infMs + " ms");
        Thread.sleep(200);
        check(endless.get() == pulledAtEnd, "infj: nothing is pulled after the run ended");

        // 29. Throttle: sends from one pool start at least the throttle apart
        //     (#633). Four workers are free, so without it all four would
        //     start together.
        RequestExecutionEngine te = api.http().createRequestEngine(RequestEngineOptions.requestEngineOptions().withName("thrj")
                .withResourcePool(ResourcePool.resourcePool().withConcurrentRequestLimit(4).withThrottle(Duration.ofMillis(150))));
        for (int i = 0; i < 4; i++) te.queue(req(svc, 0, "thr" + i));
        te.sendAll().lifetime().awaitCompletion();
        List<Long> at = new ArrayList<>();
        for (int i = 0; i < 4; i++) at.add(ARRIVED.get("thr" + i));
        java.util.Collections.sort(at);
        for (int i = 1; i < 4; i++) {
            long gapMs = (at.get(i) - at.get(i - 1)) / 1_000_000;
            check(gapMs >= 120, "thrj: sends " + (i - 1) + " and " + i + " started " + gapMs + " ms apart, throttle 150 ms");
        }
        boolean negative = false;
        try { ResourcePool.resourcePool().withThrottle(Duration.ofMillis(-1)); } catch (IllegalArgumentException e) { negative = true; }
        check(negative, "thrj: a negative throttle is refused");

        // 30. Retries: a send that gets no response is tried again up to the
        //     pool's count; a response ends the attempts (#633). The closer
        //     accepts and hangs up at once, counting connections.
        ServerSocket closer = new ServerSocket(0);
        AtomicInteger accepts = new AtomicInteger();
        Thread ct = new Thread(() -> {
            try {
                while (!closer.isClosed()) {
                    Socket s = closer.accept();
                    accepts.incrementAndGet();
                    s.close();
                }
            } catch (Exception e) {
                // closed at the end
            }
        });
        ct.setDaemon(true);
        ct.start();
        HttpService dead = HttpService.httpService("127.0.0.1", closer.getLocalPort(), false);
        HttpRequest toDead = HttpRequest.httpRequest(dead, "GET /x HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        RequestExecutionEngine once = api.http().createRequestEngine(RequestEngineOptions.requestEngineOptions().withName("rt0"));
        once.queue(toDead);
        RequestExecutionResult onceRes = once.sendAll().lifetime().awaitCompletion();
        int base = accepts.getAndSet(0);
        check(count(onceRes, RequestStatus.CONNECTION_FAILED) == 1 && base >= 1, "rt0: one failed send, " + base + " connection(s)");
        RequestExecutionEngine thrice = api.http().createRequestEngine(RequestEngineOptions.requestEngineOptions().withName("rt2")
                .withResourcePool(ResourcePool.resourcePool().withMaxRetries(2)));
        thrice.queue(toDead);
        RequestExecutionResult thriceRes = thrice.sendAll().lifetime().awaitCompletion();
        int tried = accepts.get();
        check(count(thriceRes, RequestStatus.CONNECTION_FAILED) == 1 && tried == 3 * base,
                "rt2: two retries make three attempts: " + tried + " connection(s) against " + base + " for one attempt");
        RequestExecutionEngine okRetry = api.http().createRequestEngine(RequestEngineOptions.requestEngineOptions().withName("rt3")
                .withResourcePool(ResourcePool.resourcePool().withMaxRetries(3)));
        okRetry.queue(req(svc, 0, "rtok"));
        okRetry.sendAll().lifetime().awaitCompletion();
        check(hits("rtok") == 1, "rt3: a response is not retried");
        closer.close();
        boolean negRetries = false;
        try { ResourcePool.resourcePool().withMaxRetries(-1); } catch (IllegalArgumentException e) { negRetries = true; }
        check(negRetries, "rt: negative retries are refused");

        // 31. existingResourcePool: the default pool by name; an unknown name
        //     falls back to the default pool and still runs (#633).
        RequestExecutionEngine ep = api.http().createRequestEngine(RequestEngineOptions.requestEngineOptions().withName("epj")
                .withResourcePool(ResourcePool.existingResourcePool("Default resource pool")));
        ep.queue(req(svc, 0, "ep0"));
        RequestExecutionEngine eu = api.http().createRequestEngine(RequestEngineOptions.requestEngineOptions().withName("euj")
                .withResourcePool(ResourcePool.existingResourcePool("no such pool")));
        eu.queue(req(svc, 0, "eu0"));
        check(count(ep.sendAll().lifetime().awaitCompletion(), RequestStatus.RESPONDED) == 1, "epj: default pool by name");
        check(count(eu.sendAll().lifetime().awaitCompletion(), RequestStatus.RESPONDED) == 1, "euj: unknown pool name still runs");
        check(burp.api.montoya.http.execution.SourcedRequest.sourcedRequest(req(svc, 0, "lbl")).label().isEmpty(), "sourcedRequest without a label reads empty");

        api.logging().logToOutput("request engine regression passed");
    }
}
