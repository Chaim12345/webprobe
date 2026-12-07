// Row 25: createRequestEngine runs its queue on worker threads, not on the
// caller. Result completion order, the worker cap (default 4, lower with a resource
// pool limit), live stats, pause/resume/cancel, the sendAll(Duration)
// deadline and onComplete, against a loopback server this extension serves
// itself (path /s/<ms>/<tag> answers after <ms>).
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
import java.util.concurrent.atomic.AtomicInteger;

public class RequestEngineExtension implements BurpExtension {
    private static final AtomicInteger CURRENT = new AtomicInteger();
    private static final AtomicInteger MAX = new AtomicInteger();
    private static final Map<String, AtomicInteger> HITS = new ConcurrentHashMap<>();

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
            String[] parts = path.split("/"); // "", "s", ms, tag
            long ms = parts.length > 2 ? Long.parseLong(parts[2]) : 0;
            String tag = parts.length > 3 ? parts[3] : "";
            HITS.computeIfAbsent(tag, k -> new AtomicInteger()).incrementAndGet();
            int now = CURRENT.incrementAndGet();
            MAX.accumulateAndGet(now, Math::max);
            try {
                Thread.sleep(ms);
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

        // 1. sendAll returns at once; results are in completion order (the later
        //    requests answer first, so it differs from the queue order); the default pool is 4 workers.
        RequestExecutionEngine engine = api.http().createRequestEngine(RequestEngineOptions.requestEngineOptions().withName("order"));
        for (int i = 0; i < 10; i++) engine.queue(req(svc, (10 - i) * 40L, "a" + i), "L" + i);
        long t0 = System.nanoTime();
        RequestExecution exec = engine.sendAll();
        check(System.nanoTime() - t0 < 200_000_000L, "sendAll must not wait for the sends");
        check(!exec.lifetime().finished(), "not finished right after sendAll");
        check(exec.stats().requested() == 10, "requested");
        RequestExecutionResult res = exec.lifetime().awaitCompletion();
        check(exec.lifetime().finished(), "finished after await");
        check(res.results().size() == 10 && res.stats().completed() == 10 && res.stats().failed() == 0
                && res.stats().inFlight() == 0 && res.stats().pending() == 0, "final stats");
        java.util.List<String> order = new java.util.ArrayList<>();
        for (RequestResult r : res.results()) {
            String label = r.label();
            order.add(label);
            check(r.status() == RequestStatus.RESPONDED, "status " + label);
            check(r.requestResponse().response().bodyToString().contains("/a" + label.substring(1)),
                    "response belongs to its request " + label);
        }
        for (int i = 0; i < 10; i++) check(order.contains("L" + i), "every label appears once: " + order);
        // L0 to L3 start together and answer after 400, 360, 320 and 280 ms.
        check(order.indexOf("L3") < order.indexOf("L0"), "completion order, not queue order: " + order);
        check(!res.cancelled(), "not cancelled");
        check(MAX.get() <= 4 && MAX.get() >= 2, "default pool is 4 workers, saw " + MAX.get());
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
        for (int i = 0; i < 6; i++) ce.queue(req(svc, 400, "c" + i), "C" + i);
        RequestExecution cexec = ce.sendAll();
        Thread.sleep(120);
        cexec.lifetime().cancel();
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
        //    the rest are TIMED_OUT. Two workers, 300 ms each, 450 ms deadline.
        RequestExecutionEngine de = api.http().createRequestEngine(RequestEngineOptions.requestEngineOptions()
                .withName("deadline").withResourcePool(ResourcePool.resourcePool().withConcurrentRequestLimit(2)));
        for (int i = 0; i < 6; i++) de.queue(req(svc, 300, "d" + i), "D" + i);
        RequestExecutionResult dres = de.sendAll(Duration.ofMillis(450)).lifetime().awaitCompletion();
        check(count(dres, RequestStatus.RESPONDED) == 4 && count(dres, RequestStatus.TIMED_OUT) == 2,
                "deadline: " + count(dres, RequestStatus.RESPONDED) + " responded, " + count(dres, RequestStatus.TIMED_OUT) + " timed out");

        // 6. Pause time counts toward the deadline: a paused execution still
        //    ends at it, with its unstarted requests TIMED_OUT.
        RequestExecutionEngine we = api.http().createRequestEngine(RequestEngineOptions.requestEngineOptions()
                .withName("paused-deadline").withResourcePool(ResourcePool.resourcePool().withConcurrentRequestLimit(2)));
        for (int i = 0; i < 4; i++) we.queue(req(svc, 50, "w" + i), "W" + i);
        RequestExecution wexec = we.sendAll(Duration.ofMillis(300));
        wexec.lifetime().pause();
        Thread.sleep(700);
        check(wexec.lifetime().finished(), "a paused execution ends at its deadline");
        RequestExecutionResult wres = wexec.lifetime().awaitCompletion();
        check(count(wres, RequestStatus.TIMED_OUT) >= 2, "unstarted requests timed out: " + count(wres, RequestStatus.TIMED_OUT));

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

        // 8. An empty queue finishes at once.
        RequestExecution empty = api.http().createRequestEngine().sendAll();
        check(empty.lifetime().finished() && empty.lifetime().awaitCompletion().results().isEmpty(), "empty queue");

        server.close();
        api.logging().logToOutput("request engine regression passed");
    }
}
