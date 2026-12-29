// MontoyaBridge.java: the sidecar JVM that runs a Burp Montoya extension
// (.jar) for WebProbe. The Montoya API classes come from the jar WebProbe's
// resource resolver finds (montoya-api or burpsuite.jar); the bridge itself
// is several source files in one directory. WebProbe compiles them once per
// version (the JDK's javac) and runs the classes:
//
//   java -cp montoya-api.jar:CLASSES MontoyaBridge [--startup] [--data FILE]
//        [--prefs DIR] <ext.jar>
//
// (Java's multi-file source launcher, `java -cp montoya-api.jar
// MontoyaBridge.java ...`, runs them too, compiling on every start.)
//
// --startup: loaded with WebProbe (its window opens on demand only);
// --data: the extension's saved extensionData() (JSON) from the project;
// --prefs: where preferences() files live.
//
// Files: Api (proxy helper, Unsupported), Wire (protocol), Logs (logging()),
// Messages (HTTP value types), Factory (MontoyaObjectFactory), Bridge
// (MontoyaApi, extension(), burpSuite(), http(), proxy()), Ui
// (userInterface()), Persist (persistence()), Utils (utilities()).
//
// Protocol: one JSON object per line. Messages travel as Base64 bytes.
//   -> {"type":"ping"}                         <= {"type":"pong","name":..,"handlers":{..}}
//   -> {"type":"request","id":N,"raw":b64,"host","port","secure","tool",
//       "notes","highlight"}
//   <= {"id":N,"action":"continue"|"drop","raw":b64 (only when edited),
//       "notes","highlight"}
//   -> {"type":"response","id":N,"raw":b64,"request":b64,...same}
//   <= same as for a request
//   <= {"type":"send","sid":K,"raw":b64,"host","port","secure"}   (Http.sendRequest)
//   -> {"type":"sent","sid":K,"raw":b64}  or  {"type":"sent","sid":K,"error":".."}
//   <= {"type":"abort","sid":K}                 (the bridge's 120 s wait for
//       "sent" ran out; WebProbe drops sid if it is still queued and sends
//       no reply - nobody is listening)
//   <= {"type":"event","level":"info"|..,"message":..}             (raise*Event)
//   -> {"type":"shutdown"}  (unloading handlers run, bridge exits 0)
//   <= {"type":"ui","tabs":[..],"headless","visible","menus","requestEditors","responseEditors"}
//   <= {"type":"persist.put","path":[..],"kind":K,"key":k,"value":v}
//   <= {"type":"persist.delete","path":[..],"kind":K,"key":k}  (extensionData() changed)
//   <= {"type":"persist.list","path":[..],"kind":K,"key":k,"op":"splice"|"drop"|"order",..}
//                                        (a PersistedList edited in place; also "prefs.list")
//   -> {"type":"persist-snapshot"}       <= {"type":"persist","data":{..}}
//                                        (whole store; WebProbe asks after a "restore" only)
//   <= {"type":"prefs.put"|"prefs.delete","file":F,"path":[..],"kind":K,"key":k[,"value":v]}
//                                                      (preferences() changed; WebProbe writes F)
//   -> {"type":"show"}                                (open / raise the window)
//   -> {"type":"restore","data":{..}}                 (a project was loaded)
//   -> {"type":"menu","id":N,"tool","invocation","messages":[{request,response,host,port,secure}],
//       "editor":{"context","start","end","caret"}}   <= {"id":N,"items":[{"id","label"}]}
//   -> {"type":"menu-invoke","id":N,"item":id}         <= {"id":N,"ok","request"?,"response"?}
//   -> {"type":"hotkey","id":N,"hotkey":id, ...as "menu"} <= {"id":N,"ok","request"?,"response"?}
//   -> {"type":"editors","id":N,request,response,host,port,secure,tool,show?}
//                                                      <= {"id":N,"editors":[{"caption","title","enabled","request"}]}
//   -> {"type":"editor-get","id":N}                    <= {"id":N,"request"?}
//   -> {"type":"points","id":N,request,response?,host,port,secure}
//                                                      <= {"id":N,"points":[{"name","base"}]}
//       (the extension's own insertion points; kept as N until "points-drop")
//   -> {"type":"point-build","id":M,"set":N,"point":I,"payload":b64} <= {"id":M,"request"}
//   <= {"type":"call","sid":K,"op":"scan-send"|"scan-build","scan":N,"args":{..}}
//       (a scan check's request; N is the id of the "scan-active" message
//       it runs for, which WebProbe routes it by)
//
// Lanes: messages of one kind (HTTP and Proxy handlers; active checks;
// passive checks; insertion points; menus and editors; Intruder; WebSockets; session actions)
// run one at a time in arrival order on that kind's thread; kinds run side
// by side, so a scan check waiting for its requests does not hold up
// proxied messages. Replies carry the request's id and may come in any
// order across lanes.
//
// Handler order follows Burp: for a request the Proxy's
// handleRequestReceived, its handleRequestToBeSent, then every HTTP
// handler's handleHttpRequestToBeSent; for a response the HTTP handlers'
// handleHttpResponseReceived, then the Proxy's handleResponseReceived and
// handleResponseToBeSent. Each sees the previous one's edits.

import burp.api.montoya.BurpExtension;
import burp.api.montoya.core.Annotations;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.internal.ObjectFactoryLocator;
import burp.api.montoya.proxy.http.InterceptedRequest;
import burp.api.montoya.proxy.http.InterceptedResponse;
import burp.api.montoya.proxy.http.ProxyRequestHandler;
import burp.api.montoya.proxy.http.ProxyResponseHandler;

import java.io.File;
import java.lang.reflect.Method;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.ServiceLoader;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

public class MontoyaBridge {

    public static void main(String[] args) throws Exception {
        // First, before any extension code runs (ServiceLoader constructs
        // extensions before the first log call): Logs captures the real
        // stderr in its class initializer.
        Logs.captureSink();
        Wire.start();
        String jar = null;
        String jython = null;
        String pythonModules = null;
        String jruby = null;
        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--startup": Ui.startup = true; break;
                case "--jython": jython = args[++i]; break;
                case "--python-modules": pythonModules = args[++i]; break;
                case "--jruby": jruby = args[++i]; break;
                case "--data": {
                    String text = java.nio.file.Files.readString(java.nio.file.Path.of(args[++i]), StandardCharsets.UTF_8);
                    @SuppressWarnings("unchecked")
                    Map<String, Object> data = (Map<String, Object>) Wire.Json.parseExact(text);
                    Persist.fromJson(Persist.ROOT, data);
                    break;
                }
                case "--prefs": Persist.prefsDir = java.nio.file.Path.of(args[++i]); break;
                default: jar = args[i];
            }
        }
        if (jar == null) {
            Logs.error("usage: java -cp montoya-api.jar MontoyaBridge.java [--startup] [--data FILE] [--prefs DIR] <ext.jar>");
            System.exit(2);
        }
        // M5 (#635, ADR 0004): each extensionData() change is one delta frame.
        Persist.ROOT.deltaSink = Wire::send;
        Bridge.jarPath = new File(jar).getAbsolutePath();
        ObjectFactoryLocator.FACTORY = Factory.create();
        List<Object> entries = new ArrayList<>();
        if (jar.toLowerCase(java.util.Locale.ROOT).endsWith(".py")) {
            // A Python (Jython) extension: legacy API only, as in Burp.
            try {
                entries.add(Python.load(jar, jython, pythonModules));
            } catch (Throwable t) {
                Logs.error("[bridge] the Python extension could not be loaded: " + Logs.trace(t));
                Wire.out.flush();
                System.exit(2);
            }
        } else if (jar.toLowerCase(java.util.Locale.ROOT).endsWith(".rb")) {
            try {
                entries.add(Ruby.load(jar, jruby));
            } catch (Throwable t) {
                Logs.error("[bridge] the Ruby extension could not be loaded: " + Logs.trace(t));
                Wire.out.flush();
                System.exit(2);
            }
        } else {
            List<BurpExtension> exts = discover(jar);
            Set<Class<?>> seen = new HashSet<>();
            for (BurpExtension e : exts) if (seen.add(e.getClass())) entries.add(e);
            Object legacyOnly = Legacy.findLegacyOnly(entries);
            if (legacyOnly != null) entries.add(legacyOnly);
        }
        if (entries.isEmpty()) {
            Logs.error("[bridge] no burp.api.montoya.BurpExtension or burp.BurpExtender (burp.IBurpExtender) implementation found in " + jar);
            System.exit(2);
        }
        // Order as real Burp does it for a class with both entries (probe in
        // docs/specs/legacy-shim-probe.md, Burp Community 2026.3.3 build
        // 47134): one instance, registerExtenderCallbacks first, then
        // initialize(MontoyaApi). A failure of one entry does not stop the
        // other; the bridge exits only when no entry loaded.
        // initialize() runs here: give this thread the extension's loader, and
        // every thread it starts inherits it.
        Thread.currentThread().setContextClassLoader(extensionLoader());
        int loaded = 0;
        for (Object ext : entries) {
            Logs.output("[bridge] initializing " + ext.getClass().getName());
            if (Legacy.isLegacy(ext)) {
                try {
                    Legacy.enter(ext);
                    loaded++;
                } catch (Throwable t) {
                    Logs.error("[bridge] the extension's registerExtenderCallbacks() failed: " + Logs.trace(t));
                }
            }
            if (ext instanceof BurpExtension be) {
                try {
                    be.initialize(Bridge.api());
                    loaded++;
                } catch (Throwable t) {
                    Logs.error("[bridge] the extension's initialize() failed: " + Logs.trace(t));
                }
            }
        }
        if (loaded == 0) {
            Wire.out.flush();
            System.exit(3);
        }
        // Also when there is none, which nothing has said yet.
        Bridge.tellHandlers();
        Logs.output("[bridge] ready: " + Bridge.HTTP_HANDLERS.size() + " HTTP handler(s), " + Bridge.PROXY_REQUEST.size()
                + " proxy request handler(s), " + Bridge.PROXY_RESPONSE.size() + " proxy response handler(s)");
        Wire.lanes = true;
        for (boolean first = true; ; first = false) {
            // The message before this one is dealt with, or on its lane.
            if (!first) Wire.QUEUED.decrementAndGet();
            Map<String, Object> msg = Wire.INBOX.take();
            String type = Wire.str(msg, "type", "");
            if (type.equals("shutdown")) break;
            if (type.equals("show")) { Ui.show(); continue; }
            if (type.equals("project-opened")) { Engine.projectOpened(); continue; }
            if (type.equals("issues-added")) { Engine.issuesAdded((java.util.List<Object>) msg.get("issues")); continue; }
            if (type.equals("issues-removed")) { Engine.issuesRemoved((java.util.List<java.util.List<String>>) msg.get("issues")); continue; }
            if (type.equals("restore")) {
                @SuppressWarnings("unchecked")
                Map<String, Object> data = (Map<String, Object>) msg.get("data");
                Persist.fromJson(Persist.ROOT, data);
                continue;
            }
            if (type.equals("persist-snapshot")) { Wire.send("{\"type\":\"persist\",\"data\":" + Persist.toJson(Persist.ROOT) + "}"); continue; }
            if (type.equals("ping")) {
                Ui.pushState();
                Wire.send("{\"type\":\"pong\",\"name\":" + Wire.Json.esc(Bridge.name) + ",\"httpHandlers\":" + Bridge.HTTP_HANDLERS.size()
                        + ",\"proxyHandlers\":" + (Bridge.PROXY_REQUEST.size() + Bridge.PROXY_RESPONSE.size()) + "}");
                continue;
            }
            dispatch(type, msg);
        }
        Wire.lanes = false;
        // Messages already queued finish before the unloading handlers run,
        // but a hung handler does not keep them from running (WebProbe stops
        // the JVM 5 s after asking it to shut down).
        for (ExecutorService e : LANES.values()) e.shutdown();
        long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(3);
        for (ExecutorService e : LANES.values()) {
            if (!e.awaitTermination(Math.max(0, until - System.nanoTime()), TimeUnit.NANOSECONDS)) break;
        }
        Bridge.unloadHandlers();
        Ui.dispose();
        Wire.out.flush();
        System.exit(0);
    }

    /** A "scope-change" message is queued and not yet running. */
    static final java.util.concurrent.atomic.AtomicBoolean SCOPE_PENDING = new java.util.concurrent.atomic.AtomicBoolean();

    /** One thread per lane; the stdin reader and the main loop use this map. */
    static final Map<String, ExecutorService> LANES = new java.util.concurrent.ConcurrentHashMap<>();

    /** Put a message on its lane, if it has one. Does not wait: the stdin
     *  reader calls this. */
    static void dispatch(String type, Map<String, Object> msg) {
        String lane = lane(type);
        // A scope change already waiting on its lane covers this one: the
        // event carries no detail and the handlers read the scope when they
        // run, so a burst is delivered as one call after the last change.
        if (lane == null || type.equals("scope-change") && !SCOPE_PENDING.compareAndSet(false, true)) return;
        try {
            LANES.computeIfAbsent(lane, MontoyaBridge::newLane).execute(() -> handle(type, msg));
        } catch (java.util.concurrent.RejectedExecutionException e) {
            // Unloading: this message is not handled, but the reader goes on,
            // since the unloading handlers may be waiting for answers.
        }
    }

    /** The lane a message runs on (WebProbe's ext_host Lane mirrors it for the messages that WebProbe waits on; "scope-change" is a fire-and-forget message with no Lane there), or
     *  null for a message the bridge does not handle. */
    static String lane(String type) {
        switch (type) {
            case "request": case "response": return "http";
            // A scan's receipt runs on the scan's lane, after its handler.
            case "scan-active": case "scan-active-received": return "active";
            case "scan-passive": case "scan-passive-received": return "passive";
            case "points": case "point-build": case "points-drop": return "points";
            case "menu": case "menu-invoke": case "hotkey": case "editors": case "editor-get": return "ui";
            // Its own lane: a slow scope change handler must not hold up menus and hotkeys.
            case "scope-change": return "scope";
            case "intruder-generate": case "intruder-process": return "intruder";
            case "ws-open": case "ws-message": case "ws-close": return "ws";
            case "session-action": return "session";
            default: return null;
        }
    }

    static ExecutorService newLane(String name) {
        return Executors.newSingleThreadExecutor(r -> daemon(r, "bridge-" + name));
    }

    /** The loader that defined the extension's classes, once discovery has
     *  run (else the bridge's own). */
    static ClassLoader extensionLoader() {
        ClassLoader l = Legacy.loader;
        return l != null ? l : MontoyaBridge.class.getClassLoader();
    }

    /** A daemon thread that runs extension code. Its context class loader is
     *  the extension's, as on Burp's threads: libraries the extension bundles
     *  resolve its classes by name through it (Jackson's polymorphic types,
     *  ServiceLoader). With the bridge's loader instead, Reshaper could not
     *  read back its own saved rules and failed to start (#881). */
    static Thread daemon(Runnable r, String name) {
        Thread t = new Thread(r, name);
        t.setDaemon(true);
        t.setContextClassLoader(extensionLoader());
        return t;
    }

    /** One message on its lane; a failure is reported and answered with
     *  its error, so WebProbe lets the message through. */
    static void handle(String type, Map<String, Object> msg) {
        int mid = (int) Wire.num(msg.get("id"));
        long started = Wire.TRACE ? System.nanoTime() : 0;
        Wire.HANDLED.set(mid);
        if (type.equals("session-action")) Wire.SESSION_ACTION.set(mid);
        try {
            String reply = switch (type) {
                case "menu" -> Ui.menu(mid, msg);
                case "menu-invoke" -> Ui.invoke(mid, Wire.str(msg, "item", ""));
                case "hotkey" -> Ui.hotkey(mid, msg);
                case "editors" -> Ui.editors(mid, msg);
                case "editor-get" -> Ui.edited(mid, Boolean.TRUE.equals(msg.get("now")));
                case "scan-active" -> Engine.scanActive(mid, msg);
                case "scan-passive" -> Engine.scanPassive(mid, msg);
                case "points" -> Engine.points(mid, msg);
                case "point-build" -> Engine.buildPoint(mid, msg);
                case "points-drop" -> { Engine.SCAN_POINTS.remove(mid); yield null; }
                case "scan-active-received", "scan-passive-received" -> {
                    Legacy.received(mid, Boolean.TRUE.equals(msg.get("ok")));
                    yield null;
                }
                case "intruder-generate" -> Engine.generate(mid, msg);
                case "intruder-process" -> Engine.process(mid, msg);
                case "ws-open" -> Engine.wsOpen(mid, msg);
                case "session-action" -> Engine.sessionAction(mid, msg);
                case "ws-message" -> Engine.wsMessage(mid, msg);
                case "request", "response" -> exchange(msg, type.equals("request"));
                case "ws-close" -> { Engine.wsClose(msg); yield null; }
                case "scope-change" -> { SCOPE_PENDING.set(false); Engine.scopeChanged(); yield null; }
                default -> null;
            };
            if (Wire.TRACE && reply != null) reply = reply.substring(0, reply.length() - 1)
                    + ",\"stamps\":\"" + msg.get("stamps") + "," + started + "," + System.nanoTime() + "\"}";
            if (reply != null) Wire.send(reply);
        } catch (Throwable t) {
            Logs.error("[bridge] " + type + " failed: " + Logs.trace(t));
            if (!type.equals("ws-close") && !type.equals("scope-change")) Wire.send("{\"id\":" + mid + ",\"error\":" + Wire.Json.esc(String.valueOf(t)) + "}");
        } finally {
            Wire.HANDLED.remove();
            Wire.SESSION_ACTION.remove();
        }
    }

    /** The extension classes: those named in META-INF/services, else (as
     *  Burp does) every class of the jar that implements BurpExtension. */
    static List<BurpExtension> discover(String jar) throws Exception {
        List<File> jars = new ArrayList<>();
        List<File> nestedTmps = new ArrayList<>();
        List<java.net.URL> urls = new ArrayList<>();
        File outer = new File(jar);
        jars.add(outer);
        urls.add(outer.toURI().toURL());
        URLClassLoader cl = new URLClassLoader(urls.toArray(new java.net.URL[0]), MontoyaBridge.class.getClassLoader());
        Legacy.loader = cl;
        List<BurpExtension> out = new ArrayList<>();
        for (BurpExtension e : ServiceLoader.load(BurpExtension.class, cl)) out.add(e);
        if (!out.isEmpty()) return out;
        // BApp-store downloads wrap the real jar (param-miner-all.jar plus
        // BappManifest.bmf inside the downloaded file); Burp unpacks it, so
        // nested jars join the classpath and the scan like top-level ones.
        // Only regular files can be bundles: a class directory (the stage
        // tests pass one) has no nested jars and is not a zip to open.
        if (outer.isFile()) {
            try (JarFile jf = new JarFile(outer)) {
                for (Enumeration<JarEntry> en = jf.entries(); en.hasMoreElements();) {
                    JarEntry je = en.nextElement();
                    if (!je.getName().toLowerCase(java.util.Locale.ROOT).endsWith(".jar")) continue;
                    File tmp = File.createTempFile("bapp-inner-", ".jar");
                    nestedTmps.add(tmp);
                    try (var in = jf.getInputStream(je); var out2 = new java.io.FileOutputStream(tmp)) {
                        in.transferTo(out2);
                    }
                    jars.add(tmp);
                    urls.add(tmp.toURI().toURL());
                }
            }
            if (jars.size() > 1) {
                URLClassLoader nested = new URLClassLoader(urls.toArray(new java.net.URL[0]), MontoyaBridge.class.getClassLoader());
                // The outer-only loader found nothing and no instances from
                // it are kept, so close it instead of leaking it (issue
                // #583). The nested loader stays open: the returned
                // extensions' classes were defined by it.
                cl.close();
                cl = nested;
                Legacy.loader = cl;
                for (BurpExtension e : ServiceLoader.load(BurpExtension.class, cl)) out.add(e);
                if (!out.isEmpty()) return finishDiscovery(out, nestedTmps);
            }
        }
        byte[] marker = "burp/api/montoya/BurpExtension".getBytes(StandardCharsets.ISO_8859_1);
        for (File f : jars) {
            if (!f.isFile()) continue;
            try (JarFile jf = new JarFile(f)) {
                for (Enumeration<JarEntry> en = jf.entries(); en.hasMoreElements();) {
                    JarEntry je = en.nextElement();
                    String n = je.getName();
                    if (!n.endsWith(".class") || n.startsWith("burp/api/montoya/") || n.contains("META-INF/")) continue;
                    // A class file is never this big; skip it instead of
                    // reading a hostile or odd entry whole into memory.
                    if (je.getSize() > (8L << 20)) continue;
                    byte[] b = jf.getInputStream(je).readAllBytes();
                    if (Messages.find(b, marker, true, 0, b.length) < 0) continue;
                    Class<?> c = Class.forName(n.substring(0, n.length() - 6).replace('/', '.'), false, cl);
                    if (BurpExtension.class.isAssignableFrom(c) && !c.isInterface() && !java.lang.reflect.Modifier.isAbstract(c.getModifiers())) {
                        out.add((BurpExtension) c.getDeclaredConstructor().newInstance());
                    }
                }
            }
        }
        return finishDiscovery(out, nestedTmps);
    }

    /** Release what discovery no longer needs (issue #583). Nested temp jars
     *  that contributed a loaded extension class must stay for the life of
     *  the extension's classloader (classes still load lazily from them), so
     *  those are deleted by a shutdown hook; jars that contributed nothing
     *  are deleted now instead of lingering until JVM exit. */
    static List<BurpExtension> finishDiscovery(List<BurpExtension> out, List<File> nestedTmps) {
        if (nestedTmps.isEmpty()) return out;
        Set<URL> used = new HashSet<>();
        for (BurpExtension e : out) {
            var cs = e.getClass().getProtectionDomain().getCodeSource();
            if (cs != null && cs.getLocation() != null) used.add(cs.getLocation());
        }
        List<File> keep = new ArrayList<>();
        for (File tmp : nestedTmps) {
            boolean contributed;
            try {
                contributed = used.contains(tmp.toURI().toURL());
            } catch (Exception e) {
                contributed = true;
            }
            if (contributed) {
                keep.add(tmp);
            } else {
                try {
                    Files.deleteIfExists(tmp.toPath());
                } catch (Exception ignored) {
                    keep.add(tmp);
                }
            }
        }
        if (!keep.isEmpty()) {
            List<File> doomed = List.copyOf(keep);
            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                for (File f : doomed) {
                    try {
                        Files.deleteIfExists(f.toPath());
                    } catch (Exception ignored) {
                    }
                }
            }));
        }
        return out;
    }

    static HighlightColor color(String name) {
        if (name == null || name.isEmpty()) return HighlightColor.NONE;
        try { return HighlightColor.valueOf(name.toUpperCase(java.util.Locale.ROOT)); } catch (Exception e) { return HighlightColor.NONE; }
    }

    /** Run every handler on one message and answer with the verdict. */
    static String exchange(Map<String, Object> msg, boolean isRequest) {
        int id = (int) Wire.num(msg.get("id"));
        // The message's own id, the same for its request and its response
        // (messageId()); the exchange id only routes this call.
        int messageId = msg.get("message") == null ? id : (int) Wire.num(msg.get("message"));
        // "proxy": the proxy handlers ("received", "send": one of their passes,
        // interception lies between); "http": the HTTP handlers; "": both.
        String stage = Wire.str(msg, "stage", "");
        Messages.Svc svc = new Messages.Svc(Wire.str(msg, "host", ""), (int) Wire.num(msg.get("port")), Boolean.TRUE.equals(msg.get("secure")));
        String tool = Wire.str(msg, "tool", "Proxy");
        // The proxy listener the message arrived on, in the Proxy Listeners
        // UI format ("127.0.0.1:8080"): InterceptedHttpMessage.listenerInterface().
        String listener = Wire.str(msg, "listener", "");
        // The proxied client's address (the connection's peer), and the
        // target host: sourceIpAddress() / destinationIpAddress() (#885).
        Net net = new Net(Wire.str(msg, "source", ""), Wire.str(msg, "destination", ""));
        byte[] original = Wire.unb64(Wire.str(msg, "raw", ""));
        byte[] initiating = isRequest ? null : Wire.unb64(Wire.str(msg, "request", ""));
        String notesIn = Wire.str(msg, "notes", "");
        // An HTTP handler's annotations hold no notes until one is set: Burp
        // answers null there, and "" to a proxy handler (goldens montoya-proxy
        // and montoya-http-handlers).
        Annotations[] ann = { new Messages.Ann(stage.equals("http") && notesIn.isEmpty() ? null : notesIn, color(Wire.str(msg, "highlight", "")), "") };
        byte[] raw = original;
        boolean drop = false;
        byte[] spoof = null;
        Boolean hold = null;
        Messages.Svc target = svc;
        boolean proxy = tool.equalsIgnoreCase("proxy") && !stage.equals("http");
        List<HttpHandler> http = stage.isEmpty() || stage.equals("http") ? Bridge.HTTP_HANDLERS : List.of();
        try {
            if (isRequest) {
                for (int pass = stage.equals("send") ? 1 : 0; proxy && pass < (stage.equals("received") ? 1 : 2) && !drop; pass++) {
                    for (ProxyRequestHandler h : Bridge.PROXY_REQUEST) {
                        InterceptedRequest ir = (InterceptedRequest) Messages.request(raw, target, extras(messageId, ann, tool, null, listener, net), InterceptedRequest.class);
                        Object act = pass == 0 ? h.handleRequestReceived(ir) : h.handleRequestToBeSent(ir);
                        Verdict v = verdict(act, ann);
                        // Burp acts only on the received stage's drop: the
                        // to-be-sent action is stored and never read
                        // (burp.Zhsq.Zq, ProxyHandlerStageRunner), so its
                        // edits and annotations apply and a drop does not.
                        if (v.drop && pass == 0) { drop = true; break; }
                        if (pass == 0) hold = v.hold;
                        if (v.raw != null) raw = v.raw;
                        if (v.svc != null) target = v.svc;
                    }
                }
                for (HttpHandler h : drop ? List.<HttpHandler>of() : http) {
                    HttpRequestToBeSent r = (HttpRequestToBeSent) Messages.request(raw, target, extras(messageId, ann, tool, null, listener, net), HttpRequestToBeSent.class);
                    Verdict v = verdict(h.handleHttpRequestToBeSent(r), ann);
                    // A spoof ends the chain: later handlers never see the request (Burp 2026.7).
                    if (v.spoof != null) { spoof = v.spoof; break; }
                    if (v.drop) { drop = true; break; }
                    if (v.raw != null) raw = v.raw;
                }
            } else {
                HttpRequest init = (HttpRequest) Messages.request(initiating, svc, null, HttpRequest.class);
                for (HttpHandler h : http) {
                    HttpResponseReceived r = (HttpResponseReceived) Messages.response(raw, extras(messageId, ann, tool, init, listener, net), HttpResponseReceived.class);
                    Verdict v = verdict(h.handleHttpResponseReceived(r), ann);
                    if (v.raw != null) raw = v.raw;
                }
                for (int pass = 0; proxy && pass < 2 && !drop; pass++) {
                    for (ProxyResponseHandler h : Bridge.PROXY_RESPONSE) {
                        InterceptedResponse ir = (InterceptedResponse) Messages.response(raw, extras(messageId, ann, tool, init, listener, net), InterceptedResponse.class);
                        Object act = pass == 0 ? h.handleResponseReceived(ir) : h.handleResponseToBeSent(ir);
                        Verdict v = verdict(act, ann);
                        if (v.drop && pass == 0) { drop = true; break; }
                        if (pass == 0) hold = v.hold;
                        if (v.raw != null) raw = v.raw;
                    }
                }
            }
        } catch (Throwable t) {
            // One failing handler must not end the bridge: report it and let
            // this message through unchanged.
            Logs.error("[bridge] handler failed on message " + id + ": " + Logs.trace(t));
            raw = original;
            drop = false;
            spoof = null;
            hold = null;
            target = svc;
        }
        String verdict = spoof != null ? "spoof" : drop ? "drop" : "continue";
        StringBuilder reply = new StringBuilder("{\"id\":" + id + ",\"action\":\"" + verdict + "\"");
        if (spoof != null) reply.append(",\"response\":").append(Wire.Json.esc(Wire.b64(spoof)));
        else if (!drop && !Arrays.equals(raw, original)) reply.append(",\"raw\":").append(Wire.Json.esc(Wire.b64(raw)));
        if (hold != null) reply.append(",\"intercept\":").append(hold);
        if (!target.equals(svc)) reply.append(",\"service\":{\"host\":").append(Wire.Json.esc(target.host())).append(",\"port\":").append(target.port()).append(",\"secure\":").append(target.secure()).append('}');
        reply.append(",\"notes\":").append(Wire.Json.esc(ann[0].notes() == null ? "" : ann[0].notes()));
        HighlightColor c = ann[0].highlightColor();
        reply.append(",\"highlight\":").append(c == null || c == HighlightColor.NONE ? "null" : Wire.Json.esc(c.name()));
        return reply.append('}').toString();
    }

    /** The subtype methods of a handler's message: id, annotations, tool,
     *  initiating request. */
    static Api.Obj extras(int id, Annotations[] ann, String tool, HttpRequest initiating, String listener, Net net) {
        Api.Obj o = Api.obj()
                .on("messageId", a -> id)
                .on("annotations", a -> ann[0])
                .on("toolSource", a -> Messages.tool(tool))
                .on("listenerInterface", a -> listener)
                .on("sourceIpAddress", a -> net.source())
                .on("destinationIpAddress", a -> net.destination());
        if (initiating != null) {
            o.on("initiatingRequest", a -> initiating).on("request", a -> initiating);
        }
        return o;
    }

    /** A handler's verdict: drop, the message to continue with, (an HTTP
     *  handler's spoof) the response to answer with instead of sending, whether
     *  to intercept (null: the user's rules), and the request's service. */
    record Verdict(boolean drop, byte[] raw, byte[] spoof, Boolean hold, Messages.Svc svc) {
        Verdict(boolean drop, byte[] raw, byte[] spoof) { this(drop, raw, spoof, null, null); }
    }

    /** The addresses of one intercepted message (#885). The source is the
     *  client's address as WebProbe saw it; the destination is the address
     *  the exchange really goes to (after a listener redirect; empty when an
     *  upstream proxy resolves the target). Both come from the engine as IP
     *  literals, the destination from the engine's own DNS answer (#1095
     *  review): nothing here resolves a host name, so anything that is not
     *  a literal reads as unknown (null). */
    record Net(String from, String to) {
        java.net.InetAddress source() { return literal(from); }
        java.net.InetAddress destination() { return literal(to); }

        /** An IPv4 dotted quad or an IPv6 literal, never a DNS lookup. */
        static java.net.InetAddress literal(String s) {
            if (s == null || s.isEmpty()) return null;
            boolean v4 = s.matches("\\d{1,3}(\\.\\d{1,3}){3}");
            boolean v6 = s.indexOf(':') >= 0 && s.matches("[0-9A-Fa-f:.%\\[\\]]+");
            if (!v4 && !v6) return null;
            try { return java.net.InetAddress.getByName(s); } catch (Exception e) { return null; }
        }
    }

    /** A handler result: drop, or the message to continue with; its
     *  annotations become the exchange's. */
    static Verdict verdict(Object act, Annotations[] ann) {
        if (act == null) return new Verdict(false, null, null);
        Object kind = call(act, "action");
        String k = kind instanceof Enum<?> e ? e.name() : "CONTINUE";
        Object a = call(act, "annotations");
        if (a instanceof Annotations an && an != ann[0]) {
            ann[0].setNotes(an.notes());
            ann[0].setHighlightColor(an.highlightColor());
        }
        if (k.equals("DROP")) return new Verdict(true, null, null);
        if (k.startsWith("SPOOF")) {
            // RequestToBeSentAction has no response accessor: the response
            // is in the action's state (Factory.action), as in burp.Ziv7.
            Object r = null;
            if (Api.stateOf(act) instanceof Factory.Value fv) for (Object f : fv.fields()) if (f instanceof HttpResponse) r = f;
            return r == null ? new Verdict(true, null, null) : new Verdict(false, null, Messages.rawOf(r));
        }
        Object m = call(act, "request");
        if (m == null) m = call(act, "response");
        return new Verdict(false, m instanceof HttpRequest || m instanceof HttpResponse ? Messages.rawOf(m) : null, null,
                k.equals("INTERCEPT") ? Boolean.TRUE : k.equals("DO_NOT_INTERCEPT") ? Boolean.FALSE : null,
                m instanceof HttpRequest q && q.httpService() != null ? Messages.svcOf(q.httpService()) : null);
    }

    private static Object call(Object o, String method) {
        try {
            Method m = findMethod(o.getClass(), method);
            return m == null ? null : m.invoke(o);
        } catch (java.lang.reflect.InvocationTargetException e) {
            if (e.getCause() instanceof UnsupportedOperationException) return null;
            throw new RuntimeException(e.getCause());
        } catch (Exception e) {
            return null;
        }
    }

    private static Method findMethod(Class<?> c, String name) {
        for (Class<?> i : c.getInterfaces()) {
            try { return i.getMethod(name); } catch (NoSuchMethodException ignored) { }
        }
        try { return c.getMethod(name); } catch (NoSuchMethodException e) { return null; }
    }
}
