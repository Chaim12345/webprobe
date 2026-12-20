// Bridge.java: the MontoyaApi the extension gets, and the state behind it
// (name, registered handlers, unloading handlers). Bridged so far (R-03
// stages 1-4): extension(), burpSuite(), logging(), http(), proxy() request
// and response handlers, userInterface() (Ui), persistence() (Persist) and
// utilities() (Utils). Every other accessor or method throws
// UnsupportedOperationException("<Interface>.<method> is not supported by
// WebProbe"), reported once on the extension's error output.

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.burpsuite.BurpSuite;
import burp.api.montoya.burpsuite.TaskExecutionEngine;
import burp.api.montoya.core.Annotations;
import burp.api.montoya.core.BurpSuiteEdition;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.core.Version;
import burp.api.montoya.extension.Extension;
import burp.api.montoya.extension.ExtensionUnloadingHandler;
import burp.api.montoya.http.Http;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.proxy.http.ProxyRequestHandler;
import burp.api.montoya.proxy.http.ProxyResponseHandler;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

final class Bridge {
    static final String PROJECT_ID = java.util.UUID.randomUUID().toString();
    private Bridge() {}

    static volatile String name = "";
    static String jarPath = "";
    static final List<ExtensionUnloadingHandler> UNLOADING = new CopyOnWriteArrayList<>();
    static final List<HttpHandler> HTTP_HANDLERS = new CopyOnWriteArrayList<>();
    static final List<ProxyRequestHandler> PROXY_REQUEST = new CopyOnWriteArrayList<>();
    static final List<ProxyResponseHandler> PROXY_RESPONSE = new CopyOnWriteArrayList<>();
    static volatile TaskExecutionEngine.TaskExecutionEngineState taskState = TaskExecutionEngine.TaskExecutionEngineState.RUNNING;

    /** The annotations of the exchange the current thread is handling. */
    private static final ThreadLocal<Annotations> CURRENT = new ThreadLocal<>();
    /** Completion handlers run off the engine worker pools: a handler may
     *  queue and wait on a follow-on run of the same engine, and with one
     *  bounded worker pool per engine (#713 j) an inline handler can starve
     *  every worker. Daemon threads; the pool only grows while handlers
     *  themselves wait. */
    private static final java.util.concurrent.ExecutorService HANDLERS =
            java.util.concurrent.Executors.newCachedThreadPool(r -> MontoyaBridge.daemon(r, "webprobe-handlers"));
    /** Set on a HANDLERS thread while a completion handler runs: inside
     *  onComplete, awaitCompletion waits only for the run to finish, never
     *  for the handler batch the caller itself belongs to - it would wait
     *  on itself forever. As in Burp, that call returns at once there. */
    private static final ThreadLocal<Boolean> IN_HANDLER = ThreadLocal.withInitial(() -> false);
    /** The run whose response handler this thread is running (#633). */
    private static final ThreadLocal<Object> IN_RESPONSE = new ThreadLocal<>();
    /** Deadline sweeps, on one daemon thread: a run must end at its
     *  deadline even when every worker of its engine is busy on another
     *  run's send (#713 j review). */
    private static final java.util.concurrent.ScheduledExecutorService DEADLINES =
            java.util.concurrent.Executors.newSingleThreadScheduledExecutor(r -> MontoyaBridge.daemon(r, "webprobe-deadlines"));

    static Annotations currentAnnotations() {
        Annotations a = CURRENT.get();
        return a != null ? a : Messages.annotations("", HighlightColor.NONE);
    }

    static void setCurrent(Annotations a) {
        CURRENT.set(a);
    }

    static <T> Object register(List<T> list, T item) {
        list.add(item);
        return Api.registration(() -> list.remove(item));
    }

    static void unloadHandlers() {
        // Request engine runs end first: an unloading handler that waits for
        // a paused run would otherwise wait for a worker that waits for a
        // resume (#713 p).
        try { stopEngines(); } catch (Throwable t) { Logs.error("stopping request engines failed: " + Logs.trace(t)); }
        for (ExtensionUnloadingHandler h : UNLOADING) {
            try { h.extensionUnloaded(); } catch (Throwable t) { Logs.error("unloading handler failed: " + Logs.trace(t)); }
        }
    }

    // ------------------------------------------------------------ accessors

    static MontoyaApi api() {
        Extension extension = extension();
        BurpSuite suite = burpSuite();
        Http http = http();
        burp.api.montoya.ui.UserInterface ui = Ui.userInterface();
        burp.api.montoya.proxy.Proxy proxy = proxy();
        burp.api.montoya.logging.Logging logging = Logs.logging();
        return Api.obj()
                .on("extension", a -> extension)
                .on("burpSuite", a -> suite)
                .on("http", a -> http)
                .on("logging", a -> logging)
                .on("userInterface", a -> ui)
                .on("proxy", a -> proxy)
                .on("persistence", a -> Persist.persistence())
                .on("scope", a -> Engine.scope())
                .on("collaborator", a -> Engine.collaborator())
                .on("siteMap", a -> Engine.siteMap())
                .on("repeater", a -> Engine.repeater())
                .on("intruder", a -> Engine.intruder())
                .on("organizer", a -> Engine.organizer())
                .on("comparer", a -> Engine.comparer())
                .on("decoder", a -> Engine.decoder())
                .on("websockets", a -> Engine.websockets())
                // Bambda.importBambda(text): WebProbe stores the script in its
                // Bambda library and reports what it could not import. It is
                // never compiled or run here; the user enables it.
                .on("bambda", a -> Api.obj()
                        .on("importBambda", x -> {
                            if (x[0] == null || ((String) x[0]).isBlank()) throw new IllegalArgumentException("Script cannot be blank");
                            return importBambda((String) x[0]);
                        })
                        .as(burp.api.montoya.bambda.Bambda.class))
                // F-21: ai() bridges to the host's configured AI endpoint.
                // isEnabled asks the host; execute sends one blocking prompt
                // and the host's refusal text becomes the PromptException the
                // signature declares (M4: unavailable keeps its exact text).
                .on("ai", a -> Api.obj()
                        .on("isEnabled", x -> aiEnabled())
                        .on("prompt", x -> Api.obj()
                                .on("execute", y -> aiExecute(y))
                                .text("WebProbe Prompt")
                                .as(burp.api.montoya.ai.chat.Prompt.class))
                        .as(burp.api.montoya.ai.Ai.class))
                .on("scanner", a -> { Api.Obj o = Api.obj(); Engine.scannerApi(o); return o.as(burp.api.montoya.scanner.Scanner.class); })
                .on("utilities", a -> Utils.utilities())
                // The open project's name and id come from WebProbe on every
                // call (the project can change while an extension runs). If
                // WebProbe cannot answer, fall back to a fixed name and the
                // per-session id this sidecar always had.
                .on("project", a -> Api.obj()
                        .on("name", x -> projectField("name", "WebProbe project"))
                        .on("id", x -> projectField("id", PROJECT_ID))
                        .text("WebProbe project")
                        .as(burp.api.montoya.project.Project.class))
                .text("WebProbe MontoyaApi")
                .as(MontoyaApi.class);
    }

    /** Extension.setName and the old API's setExtensionName. */
    static void setName(String n) {
        name = n;
        if (Ui.frame != null) Ui.onEdt(() -> Ui.frame.setTitle(Ui.title()));
        Ui.pushState();
    }

    static Extension extension() {
        return Api.obj()
                .on("setName", a -> { setName(String.valueOf(a[0])); return null; })
                .on("filename", a -> jarPath)
                .on("isBapp", a -> jarPath.replace('\\', '/').contains("/.BurpSuite/bapps/"))
                .on("unload", a -> {
                    unloadHandlers();
                    Ui.dispose();
                    Wire.event("info", "extension unloaded itself");
                    Wire.out.flush();
                    System.exit(0);
                    return null;
                })
                .on("registerUnloadingHandler", a -> register(UNLOADING, (ExtensionUnloadingHandler) a[0]))
                .as(Extension.class);
    }

    /** Bambda.importBambda: ask WebProbe to add the script to its library. */
    @SuppressWarnings("unchecked")
    private static burp.api.montoya.bambda.BambdaImportResult importBambda(String text) {
        java.util.List<String> errors = new java.util.ArrayList<>();
        try {
            Object r = Wire.call("bambda.import", "{\"text\":" + Wire.Json.esc(text) + "}");
            Object list = r instanceof java.util.Map<?, ?> m ? m.get("errors") : null;
            if (list instanceof java.util.List<?> l) for (Object o : l) errors.add(String.valueOf(o));
        } catch (RuntimeException e) {
            errors.add(String.valueOf(e.getMessage()));
        }
        var status = errors.isEmpty()
                ? burp.api.montoya.bambda.BambdaImportResult.Status.LOADED_WITHOUT_ERRORS
                : burp.api.montoya.bambda.BambdaImportResult.Status.LOADED_WITH_ERRORS;
        return Api.obj()
                .on("status", x -> status)
                .on("importErrors", x -> java.util.List.copyOf(errors))
                .text("BambdaImportResult " + status)
                .as(burp.api.montoya.bambda.BambdaImportResult.class);
    }

    /** F-21: ai().isEnabled() - the host has a usable AI endpoint. An older
     *  or absent host answers as switched off (the M4 posture). */
    /** #1433: getState() reads WebProbe's own task execution pause; an
     *  older host that does not know it answers with the last state set. */
    private static TaskExecutionEngine.TaskExecutionEngineState engineState() {
        try {
            Object r = Wire.call("burp.task-engine-state", "{}");
            if (r instanceof java.util.Map<?, ?> m) {
                return Boolean.TRUE.equals(m.get("paused"))
                        ? TaskExecutionEngine.TaskExecutionEngineState.PAUSED
                        : TaskExecutionEngine.TaskExecutionEngineState.RUNNING;
            }
        } catch (RuntimeException e) {
            // fall through
        }
        return taskState;
    }

    private static boolean aiEnabled() {
        try {
            return Boolean.TRUE.equals(Wire.call("ai.enabled", "{}"));
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** F-21: one ai().prompt().execute(..) overload. The leading
     *  PromptOptions, when present, carries its temperature; Strings are
     *  user messages; Messages carry role and content as the builder state
     *  Factory attached (the interfaces have no getters). The host's error
     *  text is the PromptException's message, so the M4 unavailable text
     *  survives verbatim. */
    private static burp.api.montoya.ai.chat.PromptResponse aiExecute(Object[] y) {
        // Reflection hands a varargs call over as one array parameter:
        // execute(String...) arrives as [String[]], execute(PromptOptions,
        // Message...) as [PromptOptions, Message[]]. Flatten first.
        java.util.List<Object> flat = new java.util.ArrayList<>();
        for (Object o : y) {
            if (o instanceof Object[] arr) java.util.Collections.addAll(flat, arr); else flat.add(o);
        }
        Double temperature = null;
        int i = 0;
        if (!flat.isEmpty() && flat.get(0) instanceof burp.api.montoya.ai.chat.PromptOptions) {
            if (Api.stateOf(flat.get(0)) instanceof Double d) temperature = d;
            i = 1;
        }
        StringBuilder msgs = new StringBuilder("[");
        for (boolean first = true; i < flat.size(); i++, first = false) {
            String role = "user";
            Object content = flat.get(i);
            if (content instanceof burp.api.montoya.ai.chat.Message && Api.stateOf(content) instanceof String[] rc) {
                role = rc[0];
                content = rc[1];
            }
            if (!first) msgs.append(',');
            msgs.append("{\"role\":").append(Wire.Json.esc(role))
                    .append(",\"content\":").append(Wire.Json.esc(String.valueOf(content))).append('}');
        }
        String args = "{\"messages\":" + msgs.append(']')
                + (temperature != null ? ",\"temperature\":" + temperature : "") + "}";
        String reply;
        try {
            reply = String.valueOf(Wire.call("ai.prompt", args));
        } catch (RuntimeException e) {
            String msg = e.getMessage();
            if (msg == null || msg.startsWith("WebProbe did not answer")) msg = "AI is not available in WebProbe";
            throw new burp.api.montoya.ai.chat.PromptException(msg);
        }
        return Api.obj()
                .on("content", x -> reply)
                .text("WebProbe PromptResponse")
                .as(burp.api.montoya.ai.chat.PromptResponse.class);
    }

    /** One field of WebProbe's `project.info` answer, or `fallback`. */
    private static String projectField(String key, String fallback) {
        try {
            Object r = Wire.call("project.info", "{}");
            if (r instanceof java.util.Map<?, ?> m && m.get(key) instanceof String s && !s.isEmpty()) return s;
        } catch (RuntimeException e) {
            // an older or absent host: use the fallback
        }
        return fallback;
    }

    /** Options import: Burp refuses null and text that is not JSON with one
     *  message. */
    private static void importOptions(String call, Object json) {
        if (json == null) throw new IllegalArgumentException("Invalid JSON");
        try {
            Wire.call(call, "{\"json\":" + Wire.Json.esc((String) json) + "}");
        } catch (RuntimeException e) {
            if (String.valueOf(e.getMessage()).contains("not valid JSON")) throw new IllegalArgumentException("Invalid JSON");
            throw e;
        }
    }

    static BurpSuite burpSuite() {
        // The name is honest. The numbers have Burp's shape, because BApps
        // gate on them (#627: Sharpener rejected major 1, minor 0, build 0).
        // They name WebProbe's parity target, Burp 2026.11.3, whose Montoya
        // API is the same as 2026.7's (docs/decisions/OWNER-DECISIONS-2026-12-11.md,
        // "Burp 2026.11.3 jar"): major = year, minor = month, build = patch.
        // buildNumber is 17 digits, YYYYMMDD + 9 zeros: Sharpener decodes year,
        // month and patch from it (BurpVersionNumber), and treats any value outside
        // 10^16..10^17 as version 0. Real Burp internal
        // number was not measured.
        Version version = Api.obj()
                .on("name", a -> "WebProbe")
                .on("major", a -> "2026")
                .on("minor", a -> "11")
                .on("build", a -> "3")
                .on("buildNumber", a -> 20261103000000000L)
                .on("edition", a -> BurpSuiteEdition.COMMUNITY_EDITION)
                .text("WebProbe (Burp 2026.11.3 Montoya API, Community Edition)")
                .as(Version.class);
        // #1433: the state is WebProbe's own task execution pause, as in Burp:
        // PAUSED holds every running scan task and keeps queued ones queued.
        TaskExecutionEngine engine = Api.obj()
                .on("getState", a -> engineState())
                .on("setState", a -> {
                    TaskExecutionEngine.TaskExecutionEngineState s = (TaskExecutionEngine.TaskExecutionEngineState) a[0];
                    if (s == null) throw new NullPointerException("state");
                    taskState = s;
                    try {
                        Wire.call("burp.task-engine", "{\"paused\":" + (s == TaskExecutionEngine.TaskExecutionEngineState.PAUSED) + "}");
                    } catch (RuntimeException e) {
                        // An older host has no task execution pause: the
                        // state is only recorded, as before #1433.
                        Wire.event("info", "task execution engine set to " + s + " (this host does not pause its tasks)");
                    }
                    return null;
                })
                .as(TaskExecutionEngine.class);
        return Api.obj()
                .on("version", a -> version)
                .on("commandLineArguments", a -> List.of())
                // Only what WebProbe models in Burp's shape: the proxy
                // listener and the HTTP/2 switch. Other paths come back empty.
                .on("exportProjectOptionsAsJson", a -> {
                    if (a.length == 1 && a[0] == null) throw new NullPointerException("Cannot read the array length because \"<local4>\" is null");
                    StringBuilder paths = new StringBuilder("{\"paths\":[");
                    Object[] given = a.length == 1 && a[0] instanceof String[] s ? s : a;
                    for (int i = 0; i < given.length; i++) paths.append(i > 0 ? "," : "").append(Wire.Json.esc(String.valueOf(given[i])));
                    return String.valueOf(Wire.call("suite.project-options", paths.append("]}").toString()));
                })
                // Applies what WebProbe models (the HTTP/2 switch); proxy
                // listener changes and every other setting are reported in
                // the event log and left as they are. Invalid JSON throws.
                .on("importProjectOptionsFromJson", a -> {
                    importOptions("suite.import-project-options", a[0]);
                    return null;
                })
                // User options: the modelled REST API settings
                // (user_options.misc.api). Import stores them; the running
                // API server is not rebound by an extension. Invalid JSON
                // throws, as for project options.
                .on("exportUserOptionsAsJson", a -> {
                    if (a.length == 1 && a[0] == null) throw new NullPointerException("Cannot read the array length because \"<local4>\" is null");
                    StringBuilder paths = new StringBuilder("{\"paths\":[");
                    Object[] given = a.length == 1 && a[0] instanceof String[] s ? s : a;
                    for (int i = 0; i < given.length; i++) paths.append(i > 0 ? "," : "").append(Wire.Json.esc(String.valueOf(given[i])));
                    return String.valueOf(Wire.call("suite.user-options", paths.append("]}").toString()));
                })
                .on("importUserOptionsFromJson", a -> {
                    importOptions("suite.import-user-options", a[0]);
                    return null;
                })
                // An extension must not terminate the host application.
                .on("shutdown", a -> { throw Api.unsupported("BurpSuite", "shutdown"); })
                .on("taskExecutionEngine", a -> engine)
                .as(BurpSuite.class);
    }

    static burp.api.montoya.proxy.Proxy proxy() {
        Api.Obj o = Api.obj()
                .on("registerRequestHandler", a -> register(PROXY_REQUEST, (ProxyRequestHandler) a[0]))
                .on("registerResponseHandler", a -> register(PROXY_RESPONSE, (ProxyResponseHandler) a[0]));
        Engine.proxyApi(o);
        return o.as(burp.api.montoya.proxy.Proxy.class);
    }


    // ------------------------------------------------------------ http() request options + execution engine (R-20)

    /** RequestOptions state: what sendRequest(req, options) adds over the
     *  plain overload. connectionId is accepted and logged (this sender
     *  pools by route, it does not pin connections); upstream TLS
     *  verification is always on here; the response timeout is carried to
     *  the sender, whose own read deadlines still govern (logged if set). */
    static final class ReqOpts {
        burp.api.montoya.http.HttpMode mode;
        String connectionId;
        boolean upstreamTls;
        burp.api.montoya.http.RedirectionMode redirect;
        String sni;
        long timeoutMs = -1;

        ReqOpts copy() {
            ReqOpts o = new ReqOpts();
            o.mode = mode; o.connectionId = connectionId; o.upstreamTls = upstreamTls;
            o.redirect = redirect; o.sni = sni; o.timeoutMs = timeoutMs;
            return o;
        }
    }

    static ReqOpts optsOf(Object options) {
        Object s = Api.stateOf(options);
        return s instanceof ReqOpts r ? r : new ReqOpts();
    }

    static ReqOpts modeOpts(burp.api.montoya.http.HttpMode m) {
        ReqOpts o = new ReqOpts();
        o.mode = m;
        return o;
    }

    static Object requestOptions() { return reqOptsObj(new ReqOpts()); }

    static Object reqOptsObj(ReqOpts st) {
        Api.Obj o = Api.obj().state(st);
        o.onP("withHttpMode", (self, px, a) -> { ReqOpts n = ((ReqOpts) self.state).copy(); n.mode = (burp.api.montoya.http.HttpMode) a[0]; return reqOptsObj(n); });
        o.onP("withConnectionId", (self, px, a) -> { ReqOpts n = ((ReqOpts) self.state).copy(); n.connectionId = String.valueOf(a[0]); return reqOptsObj(n); });
        o.onP("withUpstreamTLSVerification", (self, px, a) -> { ReqOpts n = ((ReqOpts) self.state).copy(); n.upstreamTls = true; return reqOptsObj(n); });
        o.onP("withRedirectionMode", (self, px, a) -> { ReqOpts n = ((ReqOpts) self.state).copy(); n.redirect = (burp.api.montoya.http.RedirectionMode) a[0]; return reqOptsObj(n); });
        o.onP("withServerNameIndicator", (self, px, a) -> {
            // Burp 2026.7.1 (golden montoya-misc): a null name is refused.
            if (a[0] == null) throw new IllegalArgumentException("Invalid server name: null");
            ReqOpts n = ((ReqOpts) self.state).copy(); n.sni = (String) a[0]; return reqOptsObj(n);
        });
        o.onP("withResponseTimeout", (self, px, a) -> {
            long ms = ((Number) a[0]).longValue();
            if (ms < 0) throw new IllegalArgumentException("Invalid response timeout: " + ms);
            ReqOpts n = ((ReqOpts) self.state).copy(); n.timeoutMs = ms; return reqOptsObj(n);
        });
        return o.as(burp.api.montoya.http.RequestOptions.class);
    }

    static final class EngOpts {
        String name;
        /** The concurrent request limit of the resource pool, or -1 for none. */
        int limit = -1;
        /** Set when the options name a resource pool. */
        boolean poolGiven;
        /** The pool's shared permits, or null for a pool without a limit. */
        java.util.concurrent.Semaphore poolPermits;
        /** The pool named, for its throttle and retries; null for none. */
        PoolSpec pool;
        EngOpts copy() {
            EngOpts o = new EngOpts();
            o.name = name;
            o.limit = limit;
            o.poolGiven = poolGiven;
            o.poolPermits = poolPermits;
            o.pool = pool;
            return o;
        }
    }

    /** What a ResourcePool carries: the concurrent request limit, a
     *  throttle and a retry count (#633). The permits live here, so every
     *  engine built on this pool shares the limit (#713 r); null while the
     *  pool has no limit. The throttle clock is shared the same way: every
     *  engine on the pool waits its turn on one clock. */
    static final class PoolSpec {
        int limit = -1;
        java.util.concurrent.Semaphore permits;
        /** Minimum time between two sends starting from this pool; 0 for none. */
        long throttleNanos;
        /** Extra attempts for a send that got no response; 0 for none. */
        int maxRetries;
        /** Held by the send whose turn it is, through its wait, so send
         *  starts follow one another in order and never closer than the
         *  throttle (#633 review). */
        final java.util.concurrent.locks.ReentrantLock turn = new java.util.concurrent.locks.ReentrantLock(true);
        /** When the next send from this pool may start (nanoTime); guarded by turn. */
        long nextStart;
        boolean anyStarted;
        /** Burp's default and named pools: Burp manages them, so they cannot be tuned. */
        boolean managed;
        PoolSpec copy() {
            PoolSpec n = new PoolSpec();
            n.limit = limit;
            n.permits = permits;
            n.throttleNanos = throttleNanos;
            n.maxRetries = maxRetries;
            return n;
        }
        /** Wait until this pool's throttle lets the next send start; true
         *  when it may start now. The next turn is counted from when this
         *  wait ends, so a send that was late does not crowd the one after.
         *  An interrupt gives up the turn (false) and is kept for the caller. */
        boolean awaitTurn() {
            if (throttleNanos <= 0) return true;
            try {
                turn.lockInterruptibly();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
            try {
                long wait = nextStart - System.nanoTime();
                if (anyStarted && wait > 0) java.util.concurrent.TimeUnit.NANOSECONDS.sleep(wait);
                nextStart = System.nanoTime() + throttleNanos;
                anyStarted = true;
                return true;
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            } finally {
                turn.unlock();
            }
        }
    }

    static Object requestEngineOptions() { return engOptsObj(new EngOpts()); }

    static Object engOptsObj(EngOpts st) {
        Api.Obj o = Api.obj().state(st);
        o.onP("withName", (self, px, a) -> { EngOpts n = ((EngOpts) self.state).copy(); n.name = String.valueOf(a[0]); return engOptsObj(n); });
        o.onP("withResourcePool", (self, px, a) -> {
            if (a[0] == null) throw new IllegalArgumentException("resourcePool must not be null");
            EngOpts n = ((EngOpts) self.state).copy();
            if (Api.stateOf(a[0]) instanceof PoolSpec p) {
                n.limit = p.limit;
                n.poolGiven = true;
                n.poolPermits = p.permits;
                n.pool = p;
            }
            return engOptsObj(n);
        });
        return o.as(burp.api.montoya.http.execution.RequestEngineOptions.class);
    }

    static Object resourcePool() { return poolObj(new PoolSpec()); }

    /** The default resource pool, one per bridge: every engine created
     *  without a pool shares its capacity, as in Burp (#713 r). Its limit
     *  is the per-engine worker count. */
    private static final PoolSpec DEFAULT_POOL = defaultPool();

    private static PoolSpec defaultPool() {
        PoolSpec p = new PoolSpec();
        p.permits = new java.util.concurrent.Semaphore(ENGINE_WORKERS);
        p.managed = true;
        return p;
    }

    static Object defaultResourcePool() { return poolObj(DEFAULT_POOL); }

    /** The name Burp gives its default pool. */
    static final String DEFAULT_POOL_NAME = "Default resource pool";

    /** ResourcePool.existingResourcePool(name) (#633): WebProbe has one
     *  named pool, the default. Any other name gets the default pool too,
     *  with an event-log line, so an extension that names a pool configured
     *  in Burp still runs (WebProbe's choice; unverified against Burp). */
    static Object existingResourcePool(Object name) {
        if (name == null || String.valueOf(name).isBlank()) throw new IllegalArgumentException("resource pool name must not be null or blank");
        String n = String.valueOf(name);
        if (!n.trim().equalsIgnoreCase(DEFAULT_POOL_NAME))
            Logs.error("ResourcePool.existingResourcePool: WebProbe has no resource pool named \"" + n
                    + "\"; the default resource pool is used");
        return poolObj(DEFAULT_POOL);
    }

    private static void managedCheck(Object st) {
        if (st instanceof PoolSpec p && p.managed)
            throw new IllegalStateException("This resource pool is managed by Burp and cannot be customised; use ResourcePool.resourcePool() to build a tunable pool.");
    }

    static Object poolObj(PoolSpec st) {
        Api.Obj o = Api.obj().state(st);
        o.onP("withConcurrentRequestLimit", (self, px, a) -> {
            managedCheck(self.state);
            PoolSpec n = ((PoolSpec) self.state).copy();
            n.limit = ((Number) a[0]).intValue();
            if (n.limit < 1 || n.limit > 999)
                throw new IllegalArgumentException("concurrentRequestLimit must be between 1 and 999");
            n.permits = new java.util.concurrent.Semaphore(n.limit);
            return poolObj(n);
        });
        // #633: the throttle spaces the starts of sends from this pool; a
        // pool built from another keeps its permits but gets its own clock.
        o.onP("withThrottle", (self, px, a) -> {
            managedCheck(self.state);
            if (!(a[0] instanceof java.time.Duration d) || d.isNegative())
                throw new IllegalArgumentException("throttle delay must be non-null and non-negative");
            PoolSpec n = ((PoolSpec) self.state).copy();
            long nanos;
            try { nanos = d.toNanos(); } catch (ArithmeticException e) { throw new IllegalArgumentException("throttle too long: " + d); }
            n.throttleNanos = nanos;
            return poolObj(n);
        });
        // #633: a send that gets no response (connect, TLS, timeout, reset)
        // is tried again, up to this many more times.
        o.onP("withMaxRetries", (self, px, a) -> {
            managedCheck(self.state);
            int k = ((Number) a[0]).intValue();
            if (k < 0) throw new IllegalArgumentException("maxRetries must not be negative");
            PoolSpec n = ((PoolSpec) self.state).copy();
            n.maxRetries = k;
            return poolObj(n);
        });
        return o.as(burp.api.montoya.http.execution.ResourcePool.class);
    }

    /** Workers per engine when the options set no lower resource pool limit. */
    static final int ENGINE_WORKERS = 4;

    static final class EngineState {
        final List<HttpRequest> queued = new ArrayList<>();
        final List<String> labels = new ArrayList<>();
        final String name;
        /** At most this many of the engine's sends are on the wire at once,
         *  across all its executions. */
        final java.util.concurrent.Semaphore permits;
        final int workers;
        /** Throttle and retries; the default pool when none was named. */
        final PoolSpec resourcePool;
        /** One bounded worker pool per engine (#713 j): overlapping runs
         *  reuse these threads instead of each starting their own. Created
         *  on the first sendAll and shut down when the last active run
         *  ends, so an engine holds no threads while it is idle. Guarded by
         *  this engine's monitor. */
        java.util.concurrent.ExecutorService pool;
        int activeRuns;
        EngineState(String name, int workers, java.util.concurrent.Semaphore permits, PoolSpec pool) {
            this.name = name == null || name.isEmpty() ? "engine" : name;
            this.workers = workers;
            this.permits = permits;
            this.resourcePool = pool == null ? DEFAULT_POOL : pool;
        }
        /** The shared worker pool, created on first use. Caller holds the lock. */
        private java.util.concurrent.ExecutorService poolLocked() {
            if (pool == null) {
                String prefix = name;
                // At least ENGINE_WORKERS threads even when the wire limit
                // is smaller, so a queued run can still sweep itself at its
                // deadline while every permit is held by a send on the wire.
                pool = java.util.concurrent.Executors.newFixedThreadPool(Math.max(workers, ENGINE_WORKERS), new java.util.concurrent.ThreadFactory() {
                    private final java.util.concurrent.atomic.AtomicInteger n = new java.util.concurrent.atomic.AtomicInteger();
                    @Override public Thread newThread(Runnable r) {
                        return MontoyaBridge.daemon(r, "webprobe-" + prefix + "-worker-" + n.incrementAndGet());
                    }
                });
            }
            return pool;
        }
        /** A run ended. When none are left the pool shuts down, so an idle
         *  engine keeps no threads for the JVM's life (#713 j review). */
        synchronized void runEnded() {
            if (--activeRuns == 0 && pool != null) {
                pool.shutdown();
                pool = null;
            }
        }
    }

    /** Executions still running, so unloading can stop them. */
    static final List<Run> RUNS = new ArrayList<>();

    /**
     * One sendAll: a queue of requests worked by daemon threads named per
     * engine. All counters and flags live under one lock, so stats() is a
     * consistent snapshot.
     *
     * Deadline: sendAll(Duration) counts from the moment sendAll is called
     * and keeps running while the execution is paused. A send already on the
     * wire when it passes finishes; every request not yet started becomes
     * TIMED_OUT. Cancel works the same way, with DROPPED.
     */
    static final class Run {
        final EngineState engine;
        final List<HttpRequest> reqs;
        final List<String> labels;
        /** Appended under the lock as each request finishes or is swept, so
         *  results() is in completion order, as the Montoya javadoc says. The
         *  label on each result ties it back to its request. */
        final List<Object> results = new ArrayList<>();
        /** Requests in the run so far: the queue at sendAll, plus those
         *  pulled from a RequestSource and those added by
         *  RequestExecution.queue (#633). Grows under the lock. */
        int total;
        final long startNanos = System.nanoTime();
        /** Pulled one request at a time while workers are free; null for none. */
        final burp.api.montoya.http.execution.RequestSource source;
        /** No more requests will come from the source (it returned null, or
         *  the run was cancelled, stopped or passed its deadline). */
        boolean sourceDone;
        /** Serialises calls into the source: one pull at a time. */
        final Object sourceLock = new Object();
        /** Told of each sent request's result; its Retention decides whether
         *  the result is kept in results(). Null for none. */
        final burp.api.montoya.http.execution.ResponseHandler responseHandler;
        /** The RequestExecution the extension holds, passed to the response
         *  handler. Set before any worker starts. */
        Object execObj;
        final long deadlineNanos; // Long.MAX_VALUE for none
        int next, inFlight, completed, failed, done;
        boolean paused, cancelled, stopped;
        /** Set under the run lock; also read under the engine monitor in
         *  ensureWorkers, so volatile. */
        volatile boolean finished;
        /** Completion-handler batches handed out by completeLocked but not
         *  yet run (or dropped on unload). awaitCompletion waits for them. */
        int pendingHandlers;
        /** Worker tasks currently in this run. A paused run holds none:
         *  its workers exited, so the pool threads serve other runs (#713
         *  j review). Guarded by this run's lock. */
        int runningWorkers;
        /** The deadline sweep; cancelled when the run finishes early, so a
         *  finished run is not kept alive in the scheduler (#713 j review).
         *  Assigned and read under this run's lock only. */
        java.util.concurrent.ScheduledFuture<?> sweepFuture;
        long endNanos;
        List<burp.api.montoya.http.execution.CompletionHandler> handlers = new ArrayList<>();
        Object result;

        Run(EngineState engine, List<HttpRequest> reqs, List<String> labels, java.time.Duration deadline) {
            this(engine, reqs, labels, deadline, null, null);
        }

        Run(EngineState engine, List<HttpRequest> reqs, List<String> labels, java.time.Duration deadline,
                burp.api.montoya.http.execution.RequestSource source, burp.api.montoya.http.execution.ResponseHandler responseHandler) {
            this.engine = engine;
            this.reqs = new ArrayList<>(reqs);
            this.labels = new ArrayList<>(labels);
            this.total = reqs.size();
            this.deadlineNanos = deadlineFrom(startNanos, deadline);
            this.source = source;
            this.sourceDone = source == null;
            this.responseHandler = responseHandler;
        }

        synchronized HttpRequest reqAt(int i) { return reqs.get(i); }

        synchronized String labelAt(int i) { return labels.get(i); }

        /** Cancelled, stopped or past the deadline: no further attempt. */
        synchronized boolean ending() {
            return cancelled || stopped
                    || (deadlineNanos != Long.MAX_VALUE && System.nanoTime() - deadlineNanos > 0);
        }

        /** RequestExecution.queue (#633): add a request to this run while it
         *  is active. It is sent like the others (or swept at once if the
         *  run was cancelled or passed its deadline). A run that finished
         *  takes no more. */
        void queueMore(HttpRequest r, String label) {
            if (r == null) throw new IllegalArgumentException("request must not be null");
            synchronized (this) {
                if (finished)
                    throw new IllegalStateException("this request execution has finished; queue the request on the engine and call sendAll again");
                reqs.add(r);
                labels.add(label == null ? "" : label);
                total++;
                sweepLocked();
            }
            ensureWorkers();
        }

        /** Pull the next request from the source when no queued request is
         *  waiting (#633). The source is called with no run lock held, one
         *  call at a time; null (or an exception) ends it. */
        void refill() {
            burp.api.montoya.http.execution.RequestSource src;
            synchronized (this) {
                if (sourceDone || finished || paused || ending() || next < total) return;
                src = source;
            }
            synchronized (sourceLock) {
                // Checked again under the source lock: a pause, cancel or
                // deadline since the first check means no pull (#633 review).
                synchronized (this) {
                    if (sourceDone || finished || paused || ending() || next < total) return;
                }
                burp.api.montoya.http.execution.SourcedRequest sr;
                try {
                    sr = src.next();
                } catch (java.util.NoSuchElementException e) {
                    // The Iterator convention for "no more": the source has
                    // ended, as with null. Not an error, so not logged.
                    sr = null;
                } catch (Throwable t) {
                    Logs.error("request source failed, no more requests are taken from it: " + Logs.trace(t));
                    sr = null;
                }
                // Read the request and its label before either is added, so
                // a failing accessor cannot leave them out of step (#633 review).
                HttpRequest r = null;
                String l = "";
                if (sr != null) {
                    try {
                        r = sr.request();
                        String given = sr.label();
                        l = given == null ? "" : given;
                    } catch (Throwable t) {
                        Logs.error("request source gave an item that could not be read, no more requests are taken from it: " + Logs.trace(t));
                        r = null;
                    }
                }
                synchronized (this) {
                    if (r == null) {
                        sourceDone = true;
                    } else if (!finished) {
                        reqs.add(r);
                        labels.add(l);
                        total++;
                        sweepLocked();
                    }
                }
            }
        }

        /** The deadline on the nanoTime clock. A duration too long for it
         *  (toNanos overflows after about 292 years) means no deadline. */
        static long deadlineFrom(long start, java.time.Duration deadline) {
            if (deadline == null) return Long.MAX_VALUE;
            long nanos;
            try { nanos = deadline.toNanos(); } catch (ArithmeticException e) { return Long.MAX_VALUE; }
            return nanos >= Long.MAX_VALUE / 2 ? Long.MAX_VALUE : start + nanos;
        }

        /** Give every request not started a final status. Caller holds the lock. */
        private void sweepLocked() {
            burp.api.montoya.http.execution.RequestStatus status;
            if (cancelled || stopped) status = burp.api.montoya.http.execution.RequestStatus.DROPPED;
            else if (deadlineNanos != Long.MAX_VALUE && System.nanoTime() - deadlineNanos > 0)
                status = burp.api.montoya.http.execution.RequestStatus.TIMED_OUT;
            else return;
            // Nothing more is taken from a source once the run is ending.
            sourceDone = true;
            while (next < total) {
                int i = next++;
                results.add(requestResult(labels.get(i), status,
                        Messages.requestResponse(reqs.get(i), null, Messages.annotations("", HighlightColor.NONE))));
                failed++;
                done++;
            }
        }

        /** May a request start now (not paused, work left)? False when the
         *  run is finished, swept or paused. A paused run's workers exit
         *  instead of waiting, so a paused run holds no pool threads and a
         *  second run on the same engine can start (#713 j review);
         *  resume() submits replacements. An unstarted request still times
         *  out at the deadline: the DEADLINES sweeper does not need a
         *  worker. */
        boolean awaitRunnable() {
            refill();
            List<burp.api.montoya.http.execution.CompletionHandler> fire;
            boolean runnable;
            synchronized (this) {
                sweepLocked();
                fire = completeLocked();
                runnable = fire == null && !paused && next < total;
            }
            fireHandlers(fire);
            return runnable;
        }

        /** A worker task left this run (pause, completion, error). */
        void workerExited() {
            synchronized (this) { runningWorkers--; }
            // The run may have been resumed while this worker was on its
            // way out (resume counted it as still running): top up here.
            ensureWorkers();
        }

        /** Submit replacement workers until one runs per unstarted request,
         *  up to the engine's worker count. No-op while paused or finished.
         *  Caller holds no lock. */
        void ensureWorkers() {
            int want = 0;
            synchronized (this) {
                if (paused || finished) return;
                // A source not yet exhausted can feed every worker.
                want = Math.min(engine.workers, sourceDone ? total - next : engine.workers) - runningWorkers;
                if (want > 0) runningWorkers += want; else return;
            }
            // Under the engine monitor, as in sendAll: runEnded takes the
            // same monitor, so the pool cannot shut down mid-submit. The
            // run may have ended between the check above and here; without
            // this re-check poolLocked would recreate a pool no active run
            // owns, and it would never be shut down.
            synchronized (engine) {
                if (finished) return;
                for (int k = 0; k < want; k++) engine.poolLocked().execute(() -> work(this));
            }
        }

        /** Take the next request to send, or -1 (paused again, cancelled, swept).
         *  Completion handlers that became due go into {@code fire}; the caller
         *  runs them after it has released its worker permit, so a handler
         *  that waits on another run of the same engine cannot hold the
         *  permit it needs. */
        int take(java.util.concurrent.atomic.AtomicReference<List<burp.api.montoya.http.execution.CompletionHandler>> fire) {
            int i = -1;
            synchronized (this) {
                sweepLocked();
                fire.set(completeLocked());
                if (!paused && next < total) {
                    inFlight++;
                    i = next++;
                }
            }
            return i;
        }

        /** The run was cancelled, stopped or passed its deadline between
         *  take() and the send (#713 g): the taken request must not go on
         *  the wire. Record it DROPPED (cancel/stop) or TIMED_OUT
         *  (deadline), like a swept request, and return true. */
        boolean dropIfEnded(int i,
                java.util.concurrent.atomic.AtomicReference<List<burp.api.montoya.http.execution.CompletionHandler>> fire) {
            synchronized (this) {
                burp.api.montoya.http.execution.RequestStatus status;
                if (cancelled || stopped) status = burp.api.montoya.http.execution.RequestStatus.DROPPED;
                else if (deadlineNanos != Long.MAX_VALUE && System.nanoTime() - deadlineNanos > 0)
                    status = burp.api.montoya.http.execution.RequestStatus.TIMED_OUT;
                else return false;
                results.add(requestResult(labels.get(i), status,
                        Messages.requestResponse(reqs.get(i), null, Messages.annotations("", HighlightColor.NONE))));
                inFlight--;
                done++;
                failed++;
                sweepLocked();
                fire.set(completeLocked());
                return true;
            }
        }

        /** Record a result. Due completion handlers go into {@code fire}, as in take(). */
        void finish(int i, HttpRequestResponse rr, boolean responded,
                java.util.concurrent.atomic.AtomicReference<List<burp.api.montoya.http.execution.CompletionHandler>> fireOut) {
            finish(i, rr, responded, true, fireOut);
        }

        /** Record a result; {@code keep} false (a response handler answered
         *  DROP) leaves it out of results() but still counts it. */
        void finish(int i, HttpRequestResponse rr, boolean responded, boolean keep,
                java.util.concurrent.atomic.AtomicReference<List<burp.api.montoya.http.execution.CompletionHandler>> fireOut) {
            List<burp.api.montoya.http.execution.CompletionHandler> fire = null;
            synchronized (this) {
                if (keep) results.add(requestResult(labels.get(i), responded
                        ? burp.api.montoya.http.execution.RequestStatus.RESPONDED
                        : burp.api.montoya.http.execution.RequestStatus.CONNECTION_FAILED, rr));
                inFlight--;
                done++;
                if (responded) completed++; else failed++;
                sweepLocked();
                fire = completeLocked();
            }
            fireOut.set(fire);
        }

        /** If everything has a result, mark finished and return the handlers to run. */
        private List<burp.api.montoya.http.execution.CompletionHandler> completeLocked() {
            if (finished || done < total || !sourceDone) return null;
            finished = true;
            endNanos = System.nanoTime();
            java.util.concurrent.ScheduledFuture<?> f = sweepFuture;
            if (f != null) f.cancel(false);
            synchronized (RUNS) { RUNS.remove(this); }
            List<burp.api.montoya.http.execution.CompletionHandler> h = handlers;
            handlers = null;
            if (!h.isEmpty()) pendingHandlers++;
            notifyAll();
            engine.runEnded();
            return h;
        }

        /** Tell the response handler (if any) about a sent request, then
         *  record it, kept or dropped as the handler answered (#633). A
         *  handler that throws keeps the result. During unload the handler
         *  is not called (no callback into an unloading extension). */
        void deliver(Sent s,
                java.util.concurrent.atomic.AtomicReference<List<burp.api.montoya.http.execution.CompletionHandler>> fire) {
            boolean keep = true;
            boolean unloading;
            synchronized (this) { unloading = stopped; }
            if (responseHandler != null && !unloading) {
                Object result = requestResult(labelAt(s.i()), s.responded()
                        ? burp.api.montoya.http.execution.RequestStatus.RESPONDED
                        : burp.api.montoya.http.execution.RequestStatus.CONNECTION_FAILED, s.rr());
                IN_RESPONSE.set(this);
                try {
                    burp.api.montoya.http.execution.Retention r = responseHandler.onResponse(
                            (burp.api.montoya.http.execution.RequestResult) result, (burp.api.montoya.http.execution.RequestExecution) execObj);
                    keep = r != burp.api.montoya.http.execution.Retention.DROP;
                } catch (Throwable t) {
                    Logs.error("request engine response handler failed: " + Logs.trace(t));
                } finally {
                    IN_RESPONSE.remove();
                }
            }
            finish(s.i(), s.rr(), s.responded(), keep, fire);
        }

        void fireHandlers(List<burp.api.montoya.http.execution.CompletionHandler> hs) {
            if (hs == null || hs.isEmpty()) return;
            // Unloading: no completion callback into an extension that is
            // being unloaded (#713 b). awaitCompletion still returns.
            boolean unloading;
            synchronized (this) { unloading = stopped; }
            if (unloading) {
                Logs.error("request execution ended by unload: " + hs.size() + " completion handler(s) not called");
                handlerSettled();
                return;
            }
            Object r = resultObj(this);
            HANDLERS.execute(() -> {
                IN_HANDLER.set(true);
                try {
                    for (burp.api.montoya.http.execution.CompletionHandler h : hs) runHandler(h, r);
                } finally {
                    IN_HANDLER.set(false);
                    handlerSettled();
                }
            });
        }

        /** One batch of completion handlers ran or was dropped on unload;
         *  awaitCompletion returns only once none are left (#713 j review). */
        void handlerSettled() {
            synchronized (this) {
                pendingHandlers--;
                notifyAll();
            }
        }

        /** At the deadline: every request not yet started is TIMED_OUT and
         *  the run ends when the sends on the wire finish. Runs on the
         *  DEADLINES thread, so a worker pool busy with another run of the
         *  same engine cannot delay it (#713 j review). */
        void sweepDeadline() {
            List<burp.api.montoya.http.execution.CompletionHandler> fire;
            synchronized (this) {
                if (finished) return;
                long leftMs = (deadlineNanos - System.nanoTime()) / 1_000_000;
                if (leftMs > 0) {
                    sweepFuture = DEADLINES.schedule(this::sweepDeadline, leftMs, java.util.concurrent.TimeUnit.MILLISECONDS);
                    return;
                }
                sweepLocked();
                fire = completeLocked();
                notifyAll();
            }
            fireHandlers(fire);
        }

        static void runHandler(burp.api.montoya.http.execution.CompletionHandler h, Object r) {
            try { h.onComplete((burp.api.montoya.http.execution.RequestExecutionResult) r); }
            catch (Throwable t) { Logs.error("request execution completion handler failed: " + Logs.trace(t)); }
        }

        void pause() { synchronized (this) { if (!finished) paused = true; } }

        void resume() {
            synchronized (this) { paused = false; notifyAll(); }
            // The paused workers exited: submit replacements.
            ensureWorkers();
        }

        void cancel() {
            List<burp.api.montoya.http.execution.CompletionHandler> fire;
            synchronized (this) {
                if (finished) return;
                cancelled = true;
                paused = false;
                sweepLocked();
                fire = completeLocked();
                notifyAll();
            }
            fireHandlers(fire);
        }

        /** Unloading: no new send starts. A send already on the wire is not
         *  interrupted (the JVM is about to exit); its worker records the
         *  result and ends without calling the bridge again. */
        void stop() {
            List<burp.api.montoya.http.execution.CompletionHandler> fire;
            synchronized (this) {
                // A run that finished by itself is left alone: its completion
                // handlers may still be on their way, and they run.
                if (finished) return;
                // One critical section: a reader never sees stopped without
                // cancelled (#713 s).
                stopped = true;
                cancelled = true;
                paused = false;
                sweepLocked();
                fire = completeLocked();
                notifyAll();
            }
            fireHandlers(fire);
        }

        void onComplete(burp.api.montoya.http.execution.CompletionHandler h) {
            synchronized (this) {
                if (!finished) { handlers.add(h); return; }
                // Registered after the run finished: run it through the
                // same executor, IN_HANDLER marking and pendingHandlers
                // bookkeeping as a handler registered in time.
                pendingHandlers++;
            }
            fireHandlers(java.util.List.of(h));
        }

        Object await() {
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
            return resultObj(this);
        }

        synchronized boolean isFinished() { return finished; }

        synchronized int[] counts() { return new int[] { total, completed, failed, inFlight, total - next }; }

        synchronized java.time.Duration elapsed() {
            return java.time.Duration.ofNanos(Math.max(0, (finished ? endNanos : System.nanoTime()) - startNanos));
        }

        synchronized boolean wasCancelled() { return cancelled; }

        synchronized List<Object> completionResults() { return new ArrayList<>(results); }
    }

    static Object createRequestEngine(Object options) {
        EngOpts o = Api.stateOf(options) instanceof EngOpts e ? e : new EngOpts();
        int workers = o.limit > 0 ? Math.min(ENGINE_WORKERS, o.limit) : ENGINE_WORKERS;
        // No pool named: the default pool, shared. A pool without a limit
        // caps nothing, so the engine keeps its own worker count of permits,
        // as before.
        java.util.concurrent.Semaphore permits = !o.poolGiven
                ? DEFAULT_POOL.permits
                : o.poolPermits != null ? o.poolPermits : new java.util.concurrent.Semaphore(workers);
        return engineObj(new EngineState(o.name, workers, permits, o.pool));
    }

    static Object engineObj(EngineState st) {
        Api.Obj o = Api.obj().state(st);
        o.onP("queue", (self, px, a) -> {
            // Burp 2026.7.1's message for a null request.
            if (a[0] == null) throw new IllegalArgumentException("Request cannot be null");
            EngineState s = (EngineState) self.state;
            synchronized (s.queued) {
                s.queued.add((HttpRequest) a[0]);
                s.labels.add(a.length > 1 ? String.valueOf(a[1]) : "");
            }
            return null;
        });
        o.onP("sendAll", 0, (self, px, a) -> sendAll(((EngineState) self.state), null).execObj);
        // #633: every overload. Arguments are told apart by type, and all of
        // them are checked before the queue is taken.
        for (int arity = 1; arity <= 3; arity++) {
            o.onP("sendAll", arity, (self, px, a) -> {
                burp.api.montoya.http.execution.RequestSource src = null;
                burp.api.montoya.http.execution.ResponseHandler handler = null;
                java.time.Duration d = null;
                for (Object x : a) {
                    if (x == null) throw new IllegalArgumentException("sendAll arguments must not be null");
                    if (x instanceof java.time.Duration dd) d = dd;
                    else if (x instanceof burp.api.montoya.http.execution.RequestSource s) src = s;
                    else if (x instanceof burp.api.montoya.http.execution.ResponseHandler h) handler = h;
                    else throw Api.unsupported("RequestExecutionEngine", "sendAll");
                }
                // Montoya: the timeout must be positive.
                if (d != null && (d.isZero() || d.isNegative()))
                    throw new IllegalArgumentException("sendAll timeout must be positive: " + d);
                return sendAll(((EngineState) self.state), d, src, handler).execObj;
            });
        }
        return o.as(burp.api.montoya.http.execution.RequestExecutionEngine.class);
    }

    /** Start the queue on worker threads and return at once; the caller
     *  watches the execution (stats, lifetime). */
    static Run sendAll(EngineState st, java.time.Duration deadline) {
        return sendAll(st, deadline, null, null);
    }

    /** As above, with a RequestSource pulled after the engine's own queue
     *  and a ResponseHandler told of each sent request (#633). */
    static Run sendAll(EngineState st, java.time.Duration deadline,
            burp.api.montoya.http.execution.RequestSource source, burp.api.montoya.http.execution.ResponseHandler handler) {
        synchronized (st) {
            // #713 t: one execution at a time per engine, as Montoya's
            // single-use contract implies; unverified against Burp, chosen
            // for safety (recorded on the issue). Check and claim in one
            // critical section, so two racing sendAll calls cannot both
            // pass (#713 t review).
            if (st.activeRuns > 0)
                throw new IllegalStateException(
                        "sendAll: this request engine already has an active run; wait for it to finish. Cancelling stops the requests not yet sent, but the engine stays busy until a send already on the wire completes");
            st.activeRuns++;
        }
        List<HttpRequest> todo;
        List<String> labels;
        Run run;
        try {
            // Copy both lists before clearing either, under the queue lock,
            // so a failure here leaves the queue exactly as the caller left
            // it; only the Run construction can fail after the clear.
            List<HttpRequest> reqs;
            List<String> labs;
            synchronized (st.queued) {
                reqs = new ArrayList<>(st.queued);
                labs = new ArrayList<>(st.labels);
                st.queued.clear();
                st.labels.clear();
            }
            todo = reqs;
            labels = labs;
            try {
                run = new Run(st, todo, labels, deadline, source, handler);
                run.execObj = executionObj(run);
            } catch (Throwable t) {
                // Both lists were taken: give the caller's batch back.
                synchronized (st.queued) {
                    st.queued.addAll(0, todo);
                    st.labels.addAll(0, labels);
                }
                throw t;
            }
        } catch (Throwable t) {
            // Startup failed before a run owned the claim: hand it back, so
            // the engine is not refused for good (#867 review).
            st.runEnded();
            throw t;
        }
        if (todo.isEmpty() && source == null) {
            // completeLocked hands the claim back via runEnded.
            List<burp.api.montoya.http.execution.CompletionHandler> none;
            synchronized (run) { none = run.completeLocked(); }
            run.fireHandlers(none);
            return run;
        }
        try {
            boolean startedDuringUnload;
            synchronized (RUNS) {
                RUNS.add(run);
                startedDuringUnload = unloading;
            }
            // #713 h: a run registered after stopEngines took its snapshot (an
            // unloading handler that calls sendAll) is stopped here, before its
            // workers start: it holds the claim taken at the top of sendAll and
            // ends with no submit, so the pool accounting matches a normal run
            // and no pool is created for a finished run. Outside the RUNS lock:
            // stop takes the run's lock, and completeLocked takes RUNS while
            // holding it.
            if (startedDuringUnload) {
                run.stop();
                return run;
            }
            // #713 j review: every submit happens under the engine monitor, and
            // runEnded takes the same monitor, so a fast first worker cannot end
            // the run and shut the pool before the remaining submits (which would
            // fail them with RejectedExecutionException). The claim was taken at
            // the top of sendAll (#713 t).
            // A source can feed every worker; a plain queue needs at most
            // one per request.
            int threads = source != null ? st.workers : Math.min(st.workers, todo.size());
            run.runningWorkers = threads;
            synchronized (st) {
                for (int k = 0; k < threads; k++) st.poolLocked().execute(() -> work(run));
            }
            if (run.deadlineNanos != Long.MAX_VALUE) {
                long delay = Math.max(1, run.deadlineNanos - System.nanoTime());
                // Cancelled when the run ends early (completeLocked), so a
                // finished run does not sit in the scheduler until its
                // deadline. Assigned under the run lock, as is every read; a
                // run that already finished schedules no timer at all.
                synchronized (run) {
                    if (!run.finished) {
                        run.sweepFuture = DEADLINES.schedule(run::sweepDeadline, delay, java.util.concurrent.TimeUnit.NANOSECONDS);
                    }
                }
            }
        } catch (Throwable t) {
            // The start failed: ending the run hands the claim back (#713 t).
            run.cancel();
            throw t;
        }
        return run;
    }

    private static void work(Run run) {
        try {
            while (run.awaitRunnable()) {
                java.util.concurrent.atomic.AtomicReference<List<burp.api.montoya.http.execution.CompletionHandler>> fire =
                        new java.util.concurrent.atomic.AtomicReference<>();
                // Another run of this engine may hold every permit past this
                // run's deadline: wake to sweep the unstarted requests, so
                // the run ends at its deadline and not when a permit frees.
                boolean left = true;
                while (!run.engine.permits.tryAcquire(100, java.util.concurrent.TimeUnit.MILLISECONDS)) {
                    if (!run.awaitRunnable()) { left = false; break; }
                }
                if (!left) break;
                Sent sent;
                try {
                    sent = workOne(run, fire);
                } finally {
                    run.engine.permits.release();
                }
                // The response handler runs after the permit is back, so a
                // handler that waits on this engine cannot hold the slot it
                // needs (as for completion handlers, #713 i).
                if (sent != null) run.deliver(sent, fire);
                run.fireHandlers(fire.get());
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (Throwable t) {
            Logs.error("request engine worker failed: " + Logs.trace(t));
        } finally {
            run.workerExited();
        }
    }

    /** How long an engine send waits for response data when the caller gave
     *  no timeout: the bridge's own 120 s wire wait, so a host that stops
     *  answering frees the worker instead of holding it (#868). */
    static final long ENGINE_SEND_TIMEOUT_MS = 120_000;

    static ReqOpts engineSendOpts() {
        ReqOpts o = new ReqOpts();
        o.timeoutMs = ENGINE_SEND_TIMEOUT_MS;
        return o;
    }

    /** A request that went on the wire and what came back. */
    record Sent(int i, HttpRequestResponse rr, boolean responded) {}

    /** Take a request and send it (with the pool's throttle and retries);
     *  null when nothing was sent. The caller records the result. */
    private static Sent workOne(Run run,
            java.util.concurrent.atomic.AtomicReference<List<burp.api.montoya.http.execution.CompletionHandler>> fire) {
        int i = run.take(fire);
        if (i < 0) return null;
        // take() refuses a cancelled run, but the cancel can land in the
        // gap before the send: recheck here, so a cancel that already
        // returned is never followed by a new request on the wire (#713 g).
        if (run.dropIfEnded(i, fire)) return null;
        HttpRequest req = run.reqAt(i);
        PoolSpec pool = run.engine.resourcePool;
        HttpRequestResponse rr = null;
        for (int attempt = 0; ; attempt++) {
            // #633: the pool's throttle spaces send starts, retries included.
            boolean myTurn = pool.awaitTurn();
            // The wait for a turn can outlast a cancel or the deadline:
            // check again, so nothing goes on the wire after the run ended
            // (#633 review). A retry that is stopped keeps the last attempt.
            if (attempt == 0) {
                if (run.dropIfEnded(i, fire)) return null;
                if (!myTurn) return new Sent(i, Messages.requestResponse(req, null, Messages.annotations("", HighlightColor.NONE)), false);
            } else if (!myTurn || run.ending()) {
                break;
            }
            // The 120 s wait for the answer starts here, when this
            // send goes on the wire, not when it was queued.
            try {
                rr = sendWith(req, engineSendOpts());
            } catch (Throwable t) {
                Logs.error("request engine send failed: " + Logs.trace(t));
                rr = Messages.requestResponse(req, null, Messages.annotations("", HighlightColor.NONE));
            }
            // #633: no response (connect, TLS, timeout, reset) is tried
            // again up to the pool's retry count, unless the run is ending.
            if (answered(rr) || attempt >= pool.maxRetries || run.ending()) break;
        }
        return new Sent(i, rr, answered(rr));
    }

    /** A send got an answer: a response with at least one byte. A server
     *  that closes the connection without a byte gives an empty response,
     *  which counts as a failed connection (#633), as nothing came back. */
    static boolean answered(HttpRequestResponse rr) {
        return rr.response() != null && rr.response().toByteArray().length() > 0;
    }

    /** Set when unload begins, under RUNS. A run registered after that is
     *  stopped as it registers (#713 h). Never reset: an extension that
     *  unloaded does not load again in this process. */
    private static boolean unloading;

    /** Called when the extension is unloading: stop every running execution. */
    static void stopEngines() {
        List<Run> runs;
        synchronized (RUNS) {
            unloading = true;
            runs = new ArrayList<>(RUNS);
        }
        for (Run r : runs) r.stop();
    }

    /** SourcedRequest.sourcedRequest(request[, label]) (#633). No label reads as "". */
    static Object sourcedRequest(HttpRequest request, Object label) {
        String l = label == null ? "" : String.valueOf(label);
        return Api.obj()
                .on("request", a -> request)
                .on("label", a -> l)
                .as(burp.api.montoya.http.execution.SourcedRequest.class);
    }

    static Object requestResult(String label, burp.api.montoya.http.execution.RequestStatus status, HttpRequestResponse rr) {
        return Api.obj()
                .on("label", a -> label)
                .on("status", a -> status)
                .on("requestResponse", a -> rr)
                .as(burp.api.montoya.http.execution.RequestResult.class);
    }

    /** One snapshot: the five numbers and the time belong to the same moment. */
    static Object statsObj(Run run) {
        final int[] c;
        final java.time.Duration elapsed;
        synchronized (run) {
            c = run.counts();
            elapsed = run.elapsed();
        }
        return Api.obj()
                .on("requested", a -> c[0])
                .on("completed", a -> c[1])
                .on("failed", a -> c[2])
                .on("inFlight", a -> c[3])
                .on("pending", a -> c[4])
                .on("elapsed", a -> elapsed)
                .as(burp.api.montoya.http.execution.ExecutionStats.class);
    }

    static Object resultObj(Run run) {
        return Api.obj()
                .on("results", a -> run.completionResults())
                .on("stats", a -> statsObj(run))
                .on("cancelled", a -> run.wasCancelled())
                .as(burp.api.montoya.http.execution.RequestExecutionResult.class);
    }

    static Object executionObj(Run run) {
        Object lifetime = Api.obj()
                .on("pause", a -> { run.pause(); return null; })
                .on("resume", a -> { run.resume(); return null; })
                .on("cancel", a -> { run.cancel(); return null; })
                .on("finished", a -> run.isFinished())
                .on("awaitCompletion", a -> run.await())
                .on("onComplete", a -> { run.onComplete((burp.api.montoya.http.execution.CompletionHandler) a[0]); return null; })
                .as(burp.api.montoya.http.execution.RequestExecutionLifetime.class);
        return Api.obj()
                .on("queue", a -> { run.queueMore((HttpRequest) a[0], a.length > 1 ? String.valueOf(a[1]) : ""); return null; })
                .on("stats", a -> statsObj(run))
                .on("lifetime", a -> lifetime)
                .as(burp.api.montoya.http.execution.RequestExecution.class);
    }

    static ReqOpts optsFromSendArgs(Object[] a) {
        ReqOpts o = new ReqOpts();
        if (a.length > 1) {
            if (a[1] instanceof burp.api.montoya.http.HttpMode m) o.mode = m;
            else if (a[1] instanceof String cid) o.connectionId = cid;
            else if (a[1] instanceof burp.api.montoya.http.RequestOptions) o = optsOf(a[1]);
        }
        if (a.length > 2 && a[2] instanceof String cid) o.connectionId = cid;
        return o;
    }

    static Http http() {
        return Api.obj()
                .on("registerHttpHandler", a -> register(HTTP_HANDLERS, (HttpHandler) a[0]))
                .on("cookieJar", a -> Engine.cookieJar())
                .on("createResponseKeywordsAnalyzer", a -> keywordAnalyzer(a[0]))
                .on("createResponseVariationsAnalyzer", a -> new VariationAnalysis())
                .on("registerSessionHandlingAction", a -> Engine.reg(Engine.SESSION_ACTIONS, (burp.api.montoya.http.sessions.SessionHandlingAction) a[0]))
                // Burp 2026.7.1's argument checks (golden montoya-runtime).
                .on("sendRequest", a -> {
                    if (a[0] == null) throw new IllegalArgumentException("Request cannot be null");
                    if (a.length == 2 && a[1] == null) throw new IllegalArgumentException("HttpMode cannot be null");
                    return sendWith((HttpRequest) a[0], optsFromSendArgs(a));
                })
                .on("sendRequests", a -> {
                    if (a[0] == null) throw new IllegalArgumentException("Requests list cannot be null");
                    if (a[0] instanceof List<?> l && l.isEmpty()) throw new IllegalArgumentException("Requests list cannot be empty");
                    ReqOpts o = a.length > 1 && a[1] instanceof burp.api.montoya.http.HttpMode m ? modeOpts(m) : new ReqOpts();
                    List<HttpRequestResponse> out = new ArrayList<>();
                    for (Object r : Messages.many(new Object[] { a[0] })) out.add(sendWith((HttpRequest) r, o));
                    return out;
                })
                .on("createRequestEngine", a -> {
                    // Burp 2026.7.1: a null options object is refused.
                    if (a.length > 0 && a[0] == null) throw new IllegalArgumentException("Invalid RequestEngineOptions");
                    return createRequestEngine(a.length > 0 ? a[0] : null);
                })
                .as(Http.class);
    }

    @SuppressWarnings("unchecked")
    private static Object keywordAnalyzer(Object keywords) {
        return new KeywordAnalysis((List<String>) keywords);
    }

    /** Http.sendRequest: through WebProbe's own sender (upstream proxy,
     *  session rules and cookie jar as for any WebProbe tool). A failed send
     *  gives a request/response with no response, as in Burp. */
    static HttpRequestResponse send(HttpRequest req) {
        return sendWith(req, new ReqOpts());
    }

    static HttpRequestResponse sendWith(HttpRequest req, ReqOpts o) {
        burp.api.montoya.http.HttpService svc = req.httpService();
        if (svc == null) throw new IllegalArgumentException("HTTP service cannot be null");
        if (o.connectionId != null) Logs.error("sendRequest: connectionId is not pinned by this sender; the pooled connection is used");
        if (o.upstreamTls) Logs.error("sendRequest: withUpstreamTLSVerification is always on in this sender");
        String[] err = { null };
        Object[] timing = { null, null };
        byte[] resp = Wire.sendRequest(req.toByteArray().getBytes(), svc.host(), svc.port(), svc.secure(), err,
                o.mode == null ? null : o.mode.name(), o.sni, o.timeoutMs < 0 ? null : o.timeoutMs,
                o.redirect == null ? null : o.redirect.name(), timing);
        if (resp == null) Logs.error("sendRequest to " + svc + " failed: " + err[0]);
        HttpResponse response = resp == null ? null : (HttpResponse) Messages.response(resp, null, HttpResponse.class);
        // Burp's timingData() on a sent message: the exchange's own timer,
        // in nanoseconds; empty when no response came back.
        // Burp answers with the request the HTTP handlers sent and the
        // annotations they left (golden montoya-http-handlers).
        HttpRequest sent = req;
        Annotations ann = Messages.annotations("", HighlightColor.NONE);
        if (timing[1] instanceof java.util.Map<?, ?> reply && reply.get("request") instanceof String raw) {
            sent = (HttpRequest) Messages.request(Wire.unb64(raw),
                    new Messages.Svc(svc.host(), svc.port(), svc.secure()), null, HttpRequest.class);
            Object notes = reply.get("notes");
            Object colour = reply.get("highlight");
            ann = Messages.annotations(notes instanceof String n ? n : "",
                    MontoyaBridge.color(colour instanceof String c ? c : ""));
        }
        return Messages.requestResponse(sent, response, ann,
                response == null ? null : Messages.timing(timing[0], false));
    }
}
