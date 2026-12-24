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
    static Annotations currentAnnotations() {
        Annotations a = CURRENT.get();
        return a != null ? a : Messages.annotations("", HighlightColor.NONE);
    }

    static void setCurrent(Annotations a) {
        CURRENT.set(a);
    }

    static <T> Object register(List<T> list, T item) {
        list.add(item);
        boolean messages = list == HTTP_HANDLERS || list == PROXY_REQUEST || list == PROXY_RESPONSE;
        if (messages) tellHandlers();
        return Api.registration(() -> { list.remove(item); if (messages) tellHandlers(); });
    }

    private static final Object TELLING = new Object();

    /** Tell WebProbe how many message handlers there are, and wait until it
     *  knows: it sends no message to a stage that has none (MX-5). The lists
     *  here decide. They are counted and sent under one lock, so the last
     *  count WebProbe gets is the newest, and a handler counts before its
     *  registration returns. Before the first count WebProbe sends all. */
    static void tellHandlers() {
        synchronized (TELLING) {
            try {
                Wire.call("handlers", "{\"http\":" + HTTP_HANDLERS.size() + ",\"proxyRequest\":" + PROXY_REQUEST.size()
                        + ",\"proxyResponse\":" + PROXY_RESPONSE.size() + "}");
            } catch (IllegalStateException e) {
                Logs.error("[bridge] handler registration: " + e.getMessage());
            }
        }
    }

    static void unloadHandlers() {
        // Request engine runs end first: an unloading handler that waits for
        // a paused run would otherwise wait for good (#713 p).
        try { EngineRun.stopAll(); } catch (Throwable t) { Logs.error("stopping request engines failed: " + Logs.trace(t)); }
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
                    Wire.send("{\"type\":\"event\",\"level\":\"info\",\"message\":\"extension unloaded itself\",\"unloaded\":true}");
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
     *  pools by route, it does not pin connections); TLS
     *  verification is the project's setting (logged if asked for); the
     *  timeout goes to the sender, whose own deadlines govern (logged). */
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
        /** The resource pool named; the default pool when none was. */
        PoolSpec pool = DEFAULT_POOL;
        EngOpts copy() {
            EngOpts o = new EngOpts();
            o.name = name;
            o.pool = pool;
            return o;
        }
    }

    /** What a ResourcePool carries: the concurrent request limit, a
     *  throttle and a retry count (#633). The places under the limit and the
     *  throttle's clock are WebProbe's (ext_engine, MX-1), by the ids here;
     *  every engine on the pool shares them (#713 r). */
    static final class PoolSpec {
        private static final java.util.concurrent.atomic.AtomicLong NEXT = new java.util.concurrent.atomic.AtomicLong(1);
        /** 0 is the default pool, which WebProbe knows. */
        long id = NEXT.getAndIncrement();
        int limit = -1;
        /** Pools with the same number here share their places. */
        long places = id;
        /** Minimum time between two sends starting from this pool; 0 for none. */
        long throttleNanos;
        /** Extra attempts for a send that got no response; 0 for none. */
        int maxRetries;
        /** The project's pool this is, or null. */
        String named;
        /** Burp's default and named pools: Burp manages them, so they cannot be tuned. */
        boolean managed;
        private boolean told;
        PoolSpec copy() {
            PoolSpec n = new PoolSpec();
            n.limit = limit;
            n.places = places;
            n.throttleNanos = throttleNanos;
            n.maxRetries = maxRetries;
            return n;
        }
        /** Tell WebProbe of this pool, once, before an engine uses it. */
        synchronized void tell() {
            if (told || id == 0) return;
            told = true;
            Wire.send("{\"type\":\"engine.pool\",\"pool\":" + id + (named != null ? ",\"name\":" + Wire.Json.esc(named)
                    : ",\"places\":" + places + (limit > 0 ? ",\"limit\":" + limit : "") + ",\"throttleNanos\":" + throttleNanos) + "}");
        }
    }

    static Object requestEngineOptions() { return engOptsObj(new EngOpts()); }

    static Object engOptsObj(EngOpts st) {
        Api.Obj o = Api.obj().state(st);
        o.onP("withName", (self, px, a) -> { EngOpts n = ((EngOpts) self.state).copy(); n.name = String.valueOf(a[0]); return engOptsObj(n); });
        o.onP("withResourcePool", (self, px, a) -> {
            if (a[0] == null) throw new IllegalArgumentException("resourcePool must not be null");
            EngOpts n = ((EngOpts) self.state).copy();
            if (Api.stateOf(a[0]) instanceof PoolSpec p) n.pool = p;
            return engOptsObj(n);
        });
        return o.as(burp.api.montoya.http.execution.RequestEngineOptions.class);
    }

    static Object resourcePool() { return poolObj(new PoolSpec()); }

    /** The default resource pool, one per bridge: every engine created
     *  without a pool shares its capacity, as in Burp (#713 r). */
    private static final PoolSpec DEFAULT_POOL = defaultPool();

    private static PoolSpec defaultPool() {
        PoolSpec p = new PoolSpec();
        p.id = 0;
        p.managed = true;
        return p;
    }

    static Object defaultResourcePool() { return poolObj(DEFAULT_POOL); }

    /** The name Burp gives its default pool. */
    static final String DEFAULT_POOL_NAME = "Default resource pool";

    /** ResourcePool.existingResourcePool(name) (#633): the default pool or
     *  one of the project's, whose limit, delays and back-off the Scanner's
     *  tasks in it share. A name the project does not have gets the default
     *  pool, with an event-log line, so an extension that names a pool
     *  configured in Burp still runs (WebProbe's choice; unverified against
     *  Burp). */
    static Object existingResourcePool(Object name) {
        if (name == null || String.valueOf(name).isBlank()) throw new IllegalArgumentException("resource pool name must not be null or blank");
        String n = String.valueOf(name);
        if (n.trim().equalsIgnoreCase(DEFAULT_POOL_NAME)) return poolObj(DEFAULT_POOL);
        boolean known = false;
        try { known = Boolean.TRUE.equals(Wire.call("engine.pool-exists", "{\"name\":" + Wire.Json.esc(n) + "}")); }
        catch (IllegalStateException e) { /* no WebProbe to ask */ }
        if (known) {
            PoolSpec p = new PoolSpec();
            p.named = n;
            p.managed = true;
            return poolObj(p);
        }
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
            n.places = n.id;
            return poolObj(n);
        });
        // #633: the throttle spaces the starts of sends from this pool; a
        // pool built from another keeps its places but gets its own clock.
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

    static Object createRequestEngine(Object options) {
        EngOpts o = Api.stateOf(options) instanceof EngOpts e ? e : new EngOpts();
        o.pool.tell();
        return engineObj(new EngineRun.EngineState(o.pool));
    }

    static Object engineObj(EngineRun.EngineState st) {
        Api.Obj o = Api.obj().state(st);
        o.onP("queue", (self, px, a) -> {
            // Burp 2026.7.1's message for a null request.
            if (a[0] == null) throw new IllegalArgumentException("Request cannot be null");
            ((EngineRun.EngineState) self.state).queue((HttpRequest) a[0], a.length > 1 ? String.valueOf(a[1]) : "");
            return null;
        });
        o.onP("sendAll", 0, (self, px, a) -> EngineRun.sendAll((EngineRun.EngineState) self.state, null, null, null).execObj);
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
                return EngineRun.sendAll((EngineRun.EngineState) self.state, d, src, handler).execObj;
            });
        }
        return o.as(burp.api.montoya.http.execution.RequestExecutionEngine.class);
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
        if (o.upstreamTls) Logs.error("sendRequest: withUpstreamTLSVerification has no effect; the setting \"Verify upstream server certificates\" decides");
        String[] err = { null };
        Object[] timing = { null, null };
        byte[] resp = Wire.sendRequest(req.toByteArray().getBytes(), svc.host(), svc.port(), svc.secure(), err,
                o.mode == null ? null : o.mode.name(), o.sni, o.timeoutMs < 0 ? null : o.timeoutMs,
                o.redirect == null ? null : o.redirect.name(), timing);
        return answer(req, resp, timing[1] instanceof java.util.Map<?, ?> reply ? reply : java.util.Map.of("error", err[0]));
    }

    /** What WebProbe's reply to a send says: the response (raw, null when
     *  none came), its timing, and what the HTTP handlers made of it. */
    static HttpRequestResponse answer(HttpRequest req, byte[] raw, java.util.Map<?, ?> reply) {
        burp.api.montoya.http.HttpService svc = req.httpService();
        if (raw == null) Logs.error("sendRequest to " + svc + " failed: " + reply.get("error"));
        HttpResponse response = raw == null ? null : (HttpResponse) Messages.response(raw, null, HttpResponse.class);
        // Burp's timingData() on a sent message: the exchange's own timer,
        // in nanoseconds; empty when no response came back.
        // Burp answers with the request the HTTP handlers sent and the
        // annotations they left (golden montoya-http-handlers).
        HttpRequest sent = req;
        Annotations ann = Messages.annotations("", HighlightColor.NONE);
        if (reply.get("request") instanceof String changed)
            sent = (HttpRequest) Messages.request(Wire.unb64(changed),
                    new Messages.Svc(svc.host(), svc.port(), svc.secure()), null, HttpRequest.class);
        if (reply.get("notes") instanceof String notes)
            ann = Messages.annotations(notes, MontoyaBridge.color(reply.get("highlight") instanceof String c ? c : ""));
        return Messages.requestResponse(sent, response, ann,
                response == null ? null : Messages.timing(reply.get("timing"), false));
    }
}
