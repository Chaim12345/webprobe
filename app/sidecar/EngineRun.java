// EngineRun.java: one sendAll of a request execution engine, the end the
// extension holds. WebProbe schedules, sends, paces and counts (ext_engine,
// which lists the frames); here are the requests and results as the
// extension's objects, and the calls into its source and its handlers.

import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.http.execution.CompletionHandler;
import burp.api.montoya.http.execution.RequestExecution;
import burp.api.montoya.http.execution.RequestExecutionResult;
import burp.api.montoya.http.execution.RequestResult;
import burp.api.montoya.http.execution.RequestSource;
import burp.api.montoya.http.execution.RequestStatus;
import burp.api.montoya.http.execution.ResponseHandler;
import burp.api.montoya.http.execution.Retention;
import burp.api.montoya.http.execution.SourcedRequest;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicLong;

final class EngineRun {
    /** An engine between its runs: what is queued, and the run it is busy with. */
    static final class EngineState {
        final List<Asked> queued = new ArrayList<>();
        final Bridge.PoolSpec pool;
        EngineRun active;
        EngineState(Bridge.PoolSpec pool) { this.pool = pool; }
        synchronized void queue(HttpRequest r, String label) { queued.add(new Asked(r, label)); }
        synchronized void ended(EngineRun run) { if (active == run) active = null; }
    }

    /** A request and the label it was queued with. */
    record Asked(HttpRequest request, String label) {}

    /** The extension's source and handlers run here, and so do the events of
     *  each run, one at a time. Daemon threads; as many as wait at once, since
     *  a handler may queue and wait on another run. */
    private static final ExecutorService THREADS =
            Executors.newCachedThreadPool(r -> MontoyaBridge.daemon(r, "webprobe-handlers"));
    /** Set on a thread while a completion handler runs: inside onComplete,
     *  awaitCompletion waits only for the run to finish, never for the
     *  handlers, of which the caller is one. As in Burp, it returns at once. */
    private static final ThreadLocal<Boolean> IN_HANDLER = ThreadLocal.withInitial(() -> false);
    /** The run whose response handler this thread is running (#633). */
    private static final ThreadLocal<Object> IN_RESPONSE = new ThreadLocal<>();
    /** Requests of one engine.add frame hold about this much. */
    private static final int LOT = 1024 * 1024;
    private static final AtomicLong NEXT = new AtomicLong(1);
    private static final Map<Long, EngineRun> RUNS = new ConcurrentHashMap<>();
    /** Set when unload begins, never reset: a run that starts after that
     *  sends nothing (#713 h), and no handler is called any more. */
    private static volatile boolean unloading;

    private final long id = NEXT.getAndIncrement();
    private final EngineState engine;
    private final RequestSource source;
    private final ResponseHandler responseHandler;
    /** The RequestExecution the extension holds. */
    final Object execObj;
    /** Paused or ending, so nothing is pulled from the source. */
    private volatile boolean held;

    // Guarded by this.
    private final Map<Long, Asked> asked = new HashMap<>();
    private long nextRequest;
    /** In completion order, as the Montoya javadoc says; the label on each
     *  result ties it back to its request. */
    private final List<Object> results = new ArrayList<>();
    private boolean finished, cancelled, stopped;
    /** The numbers at the end. */
    private Map<?, ?> last = Map.of();
    private List<CompletionHandler> handlers = new ArrayList<>();
    /** Batches of completion handlers handed out and not yet run (or dropped
     *  on unload). awaitCompletion waits for them. */
    private int pendingHandlers;

    /** What WebProbe told of this run and is not dealt with; guarded by itself. */
    private final ArrayDeque<Runnable> events = new ArrayDeque<>();
    private boolean dealing;

    private EngineRun(EngineState engine, RequestSource source, ResponseHandler responseHandler) {
        this.engine = engine;
        this.source = source;
        this.responseHandler = responseHandler;
        this.execObj = executionObj(this);
    }

    /** Hand the queue over and return at once; the caller watches the
     *  execution (stats, lifetime). */
    static EngineRun sendAll(EngineState st, java.time.Duration deadline, RequestSource source, ResponseHandler handler) {
        EngineRun run = new EngineRun(st, source, handler);
        List<Asked> todo;
        synchronized (st) {
            // #713 t: one execution at a time per engine, as Montoya's
            // single-use contract implies; unverified against Burp, chosen
            // for safety (recorded on the issue).
            if (st.active != null)
                throw new IllegalStateException(
                        "sendAll: this request engine already has an active run; wait for it to finish. Cancelling stops the requests not yet sent, but the engine stays busy until a send already on the wire completes");
            st.active = run;
            todo = new ArrayList<>(st.queued);
            st.queued.clear();
        }
        if (todo.isEmpty() && source == null) {
            run.finish(false, Map.of());
            return run;
        }
        RUNS.put(run.id, run);
        if (unloading) run.stopped();
        Wire.send("{\"type\":\"engine.run\",\"run\":" + run.id + ",\"pool\":" + st.pool.id + ",\"retries\":" + st.pool.maxRetries
                + ",\"deadlineNanos\":" + nanos(deadline) + ",\"source\":" + (source != null) + ",\"handler\":" + (handler != null) + "}");
        StringBuilder lot = new StringBuilder();
        for (Asked a : todo) {
            lot.append(lot.isEmpty() ? "" : ",").append(item(run.number(a), a.request()));
            if (lot.length() >= LOT) { run.tell("add", ",\"items\":[" + lot + "]"); lot.setLength(0); }
        }
        if (!lot.isEmpty()) run.tell("add", ",\"items\":[" + lot + "]");
        run.tell("start", "");
        if (Wire.gone()) run.abandon();
        return run;
    }

    /** A deadline for the wire; null for none, or for one too long to count. */
    private static String nanos(java.time.Duration deadline) {
        if (deadline == null) return "null";
        try { return String.valueOf(deadline.toNanos()); } catch (ArithmeticException e) { return "null"; }
    }

    private synchronized long number(Asked a) {
        long i = nextRequest++;
        asked.put(i, a);
        return i;
    }

    /** One request for the wire. One that names no service, or cannot be
     *  read, goes without a host: it fails like a refused connection. */
    private static String item(long i, HttpRequest r) {
        String to = "", raw = "";
        try {
            raw = Wire.b64(r.toByteArray().getBytes());
            var svc = r.httpService();
            if (svc != null) to = ",\"host\":" + Wire.Json.esc(svc.host()) + ",\"port\":" + svc.port() + ",\"secure\":" + svc.secure();
        } catch (RuntimeException e) {
            Logs.error("request engine: a request could not be read: " + Logs.trace(e));
        }
        return "{\"i\":" + i + ",\"raw\":\"" + raw + "\"" + to + "}";
    }

    private void tell(String what, String fields) {
        Wire.send("{\"type\":\"engine." + what + "\",\"run\":" + id + fields + "}");
    }

    /** RequestExecution.queue (#633): add a request to this run while it is
     *  active. A run that finished takes no more. */
    void queueMore(HttpRequest r, String label) {
        if (r == null) throw new IllegalArgumentException("request must not be null");
        long i = -1;
        synchronized (this) { if (!finished) i = number(new Asked(r, label)); }
        if (i >= 0 && Boolean.TRUE.equals(Wire.call("engine.queue", "{\"run\":" + id + ",\"items\":[" + item(i, r) + "]}"))) return;
        synchronized (this) { asked.remove(i); }
        throw new IllegalStateException("this request execution has finished; queue the request on the engine and call sendAll again");
    }

    // ------------------------------------------------------------ events

    /** An "engine.*" line from WebProbe, on the thread that reads them. */
    static void frame(String type, Map<String, Object> m) {
        EngineRun run = RUNS.get((long) Wire.num(m.get("run")));
        if (run != null) run.then(() -> run.deal(type, m));
    }

    /** Deal with one more event, after those before it. */
    private void then(Runnable event) {
        synchronized (events) {
            events.add(event);
            if (dealing) return;
            dealing = true;
        }
        THREADS.execute(() -> {
            while (true) {
                Runnable next;
                synchronized (events) {
                    next = events.poll();
                    if (next == null) { dealing = false; return; }
                }
                try { next.run(); } catch (Throwable t) { Logs.error("request engine failed: " + Logs.trace(t)); }
            }
        });
    }

    /** Wait until everything WebProbe has said so far is dealt with. No event
     *  waits for the extension's code, so this is short. */
    private void settle() {
        CountDownLatch done = new CountDownLatch(1);
        then(done::countDown);
        boolean interrupted = false;
        while (true) {
            try { done.await(); break; } catch (InterruptedException e) { interrupted = true; }
        }
        if (interrupted) Thread.currentThread().interrupt();
    }

    private void deal(String type, Map<String, Object> m) {
        switch (type) {
            case "engine.next" -> THREADS.execute(this::pull);
            case "engine.unsent" -> {
                RequestStatus status = RequestStatus.valueOf(Wire.str(m, "status", "DROPPED"));
                for (Object i : (List<?>) m.get("items")) unsent((long) Wire.num(i), status);
            }
            case "engine.result" -> {
                long i = (long) Wire.num(m.get("i"));
                boolean tell;
                synchronized (this) { tell = responseHandler != null && !stopped; }
                if (tell) THREADS.execute(() -> answered(i, m, true));
                else answered(i, m, false);
            }
            case "engine.done" -> {
                RUNS.remove(id);
                finish(Boolean.TRUE.equals(m.get("cancelled")), (Map<?, ?>) m.get("stats"));
            }
            default -> { }
        }
    }

    private synchronized void unsent(long i, RequestStatus status) {
        Asked a = asked.remove(i);
        if (a != null) results.add(Bridge.requestResult(a.label(), status,
                Messages.requestResponse(a.request(), null, Messages.annotations("", HighlightColor.NONE))));
    }

    /** Keep an answer, after telling the response handler of it: its
     *  Retention decides whether results() has it (#633). A handler that
     *  throws keeps it. WebProbe hears once this is over; until then the
     *  request counts as in flight and its worker takes no other. */
    private void answered(long i, Map<String, Object> m, boolean tell) {
        try {
            Asked a;
            synchronized (this) { a = asked.remove(i); }
            if (a == null) return;
            byte[] raw = m.get("raw") instanceof String s ? Wire.unb64(s) : null;
            HttpRequestResponse rr = Bridge.answer(a.request(), raw, m);
            // A server that closes without a byte gives an empty response,
            // which counts as a failed connection (#633).
            Object result = Bridge.requestResult(a.label(), raw != null && raw.length > 0
                    ? RequestStatus.RESPONDED : RequestStatus.CONNECTION_FAILED, rr);
            boolean keep = true;
            if (tell) {
                IN_RESPONSE.set(this);
                try {
                    keep = responseHandler.onResponse((RequestResult) result, (RequestExecution) execObj) != Retention.DROP;
                } catch (Throwable t) {
                    Logs.error("request engine response handler failed: " + Logs.trace(t));
                } finally {
                    IN_RESPONSE.remove();
                }
            }
            if (keep) synchronized (this) { results.add(result); }
        } finally {
            tell("ack", ",\"i\":" + i);
        }
    }

    /** Take the next request from the source: WebProbe asks for one at a
     *  time, when a worker is free. null, or an exception, ends the source. */
    private void pull() {
        // Asked for before a pause or cancel that has returned since.
        if (held) { tell("item", ",\"later\":true"); return; }
        SourcedRequest next = null;
        try {
            next = source.next();
        } catch (java.util.NoSuchElementException e) {
            // The Iterator convention for "no more": not an error.
        } catch (Throwable t) {
            Logs.error("request source failed, no more requests are taken from it: " + Logs.trace(t));
        }
        HttpRequest r = null;
        String label = "";
        if (next != null) {
            try {
                r = next.request();
                String given = next.label();
                label = given == null ? "" : given;
            } catch (Throwable t) {
                Logs.error("request source gave an item that could not be read, no more requests are taken from it: " + Logs.trace(t));
                r = null;
            }
        }
        tell("item", ",\"items\":[" + (r == null ? "" : item(number(new Asked(r, label)), r)) + "]");
    }

    // ------------------------------------------------------------ the end

    private void finish(boolean wasCancelled, Map<?, ?> numbers) {
        // Free before anyone is told: a completion handler may run the
        // engine again.
        engine.ended(this);
        List<CompletionHandler> due;
        synchronized (this) {
            if (finished) return;
            finished = true;
            cancelled = wasCancelled;
            last = numbers;
            asked.clear();
            due = handlers;
            handlers = List.of();
            if (!due.isEmpty()) pendingHandlers++;
            notifyAll();
        }
        fire(due);
    }

    /** WebProbe is gone: what has no answer is dropped, and the run ends. */
    private void abandon() {
        int done;
        synchronized (this) {
            stopped = true;
            for (Long i : new ArrayList<>(asked.keySet())) unsent(i, RequestStatus.DROPPED);
            done = results.size();
        }
        RUNS.remove(id);
        finish(true, Map.of("requested", done, "failed", done));
    }

    private void fire(List<CompletionHandler> due) {
        if (due.isEmpty()) return;
        // Unloading: no completion callback into an extension that is
        // being unloaded (#713 b). awaitCompletion still returns.
        boolean drop;
        synchronized (this) { drop = stopped; }
        if (drop) {
            Logs.error("request execution ended by unload: " + due.size() + " completion handler(s) not called");
            fired();
            return;
        }
        Object r = resultObj();
        THREADS.execute(() -> {
            IN_HANDLER.set(true);
            try {
                for (CompletionHandler h : due) {
                    try { h.onComplete((RequestExecutionResult) r); }
                    catch (Throwable t) { Logs.error("request execution completion handler failed: " + Logs.trace(t)); }
                }
            } finally {
                IN_HANDLER.set(false);
                fired();
            }
        });
    }

    private synchronized void fired() {
        pendingHandlers--;
        notifyAll();
    }

    private synchronized void stopped() { if (!finished) stopped = true; }

    /** The extension is unloading: end every run before its unloading
     *  handlers, so one that waits for a paused run returns (#713 p). A send
     *  on the wire is not interrupted. */
    static void stopAll() {
        unloading = true;
        List<EngineRun> runs = new ArrayList<>(RUNS.values());
        for (EngineRun r : runs) r.stopped();
        if (!Wire.gone()) {
            try {
                Wire.call("engine.stop-all", null);
                for (EngineRun r : runs) r.settle();
                return;
            } catch (IllegalStateException e) {
                Logs.error("request engines: " + e.getMessage());
            }
        }
        for (EngineRun r : runs) r.abandon();
    }

    // ------------------------------------------------------------ lifetime

    private synchronized boolean isFinished() { return finished; }

    private void control(String what) {
        // After the end nothing changes any more.
        if (isFinished()) return;
        held = !what.equals("resume");
        Wire.call("engine.control", "{\"run\":" + id + ",\"do\":\"" + what + "\"}");
        // What came of it is known when this returns: a paused run that is
        // cancelled has finished.
        settle();
    }

    private void onComplete(CompletionHandler h) {
        synchronized (this) {
            if (!finished) { handlers.add(h); return; }
            pendingHandlers++;
        }
        fire(List.of(h));
    }

    private Object await() {
        // The run finishes only after this handler returns, so waiting
        // for it here could never end (#633 review).
        if (IN_RESPONSE.get() == this)
            throw new IllegalStateException("awaitCompletion was called from this execution's own response handler; the execution finishes only after the handler returns");
        boolean interrupted = false;
        boolean fromHandler = IN_HANDLER.get();
        synchronized (this) {
            while (!finished || (!fromHandler && pendingHandlers > 0)) {
                try { wait(); } catch (InterruptedException e) { interrupted = true; }
            }
        }
        if (interrupted) Thread.currentThread().interrupt();
        return resultObj();
    }

    /** One snapshot: the five numbers and the time belong to the same moment. */
    private Object statsObj() {
        Map<?, ?> now = null;
        if (!isFinished() && Wire.call("engine.stats", "{\"run\":" + id + "}") instanceof Map<?, ?> m) now = m;
        if (now == null) {
            // Over: its end is on its way here, if not here yet.
            if (!isFinished()) settle();
            synchronized (this) { now = last; }
        }
        Map<?, ?> n = now;
        return Api.obj()
                .on("requested", a -> (int) Wire.num(n.get("requested")))
                .on("completed", a -> (int) Wire.num(n.get("completed")))
                .on("failed", a -> (int) Wire.num(n.get("failed")))
                .on("inFlight", a -> (int) Wire.num(n.get("inFlight")))
                .on("pending", a -> (int) Wire.num(n.get("pending")))
                .on("elapsed", a -> java.time.Duration.ofNanos((long) Wire.num(n.get("elapsedNanos"))))
                .as(burp.api.montoya.http.execution.ExecutionStats.class);
    }

    private Object resultObj() {
        return Api.obj()
                .on("results", a -> { synchronized (this) { return new ArrayList<>(results); } })
                .on("stats", a -> statsObj())
                .on("cancelled", a -> { synchronized (this) { return cancelled; } })
                .as(RequestExecutionResult.class);
    }

    private static Object executionObj(EngineRun run) {
        Object lifetime = Api.obj()
                .on("pause", a -> { run.control("pause"); return null; })
                .on("resume", a -> { run.control("resume"); return null; })
                .on("cancel", a -> { run.control("cancel"); return null; })
                .on("finished", a -> run.isFinished())
                .on("awaitCompletion", a -> run.await())
                .on("onComplete", a -> { run.onComplete((CompletionHandler) a[0]); return null; })
                .as(burp.api.montoya.http.execution.RequestExecutionLifetime.class);
        return Api.obj()
                .on("queue", a -> { run.queueMore((HttpRequest) a[0], a.length > 1 ? String.valueOf(a[1]) : ""); return null; })
                .on("stats", a -> run.statsObj())
                .on("lifetime", a -> lifetime)
                .as(RequestExecution.class);
    }
}
