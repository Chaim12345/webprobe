// Engine.java: the Montoya APIs WebProbe's engine answers (R-03 stages 4-5):
// scanner() checks run inside WebProbe's active and passive scans (their
// requests go through the scan's own send path); proxy() history, intercept
// and WebSocket handlers; scope(), siteMap(), repeater(), organizer(),
// comparer(), decoder(), intruder() payload generators and processors,
// collaborator(), websockets(), session handling actions and
// http().cookieJar(). Each call that needs WebProbe goes over the wire as
// {"type":"call","op":..}; WebProbe asks this JVM to run extension code
// with "scan-active", "scan-passive", "intruder-generate",
// "intruder-process", "ws-open", "ws-message" and "session-action".

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.Annotations;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.organizer.OrganizerItem;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import burp.api.montoya.proxy.ProxyWebSocketMessage;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ScanCheck;
import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint;
import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPointProvider;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.scanner.scancheck.ActiveScanCheck;
import burp.api.montoya.scanner.scancheck.PassiveScanCheck;
import burp.api.montoya.scanner.scancheck.ScanCheckType;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Function;
import java.util.function.Predicate;

@SuppressWarnings("deprecation")
final class Engine {
    private Engine() {}

    // ------------------------------------------------------------ JSON helpers

    /** #663: the Intruder tab title, when sendToIntruder was given one. */
    static String withTabName(String m, Object name) {
        if (!(name instanceof String s) || s.isBlank()) return m;
        return m.substring(0, m.length() - 1) + ",\"tab_name\":" + Wire.Json.esc(s) + "}";
    }

    static String msg(HttpRequest q, HttpResponse r) {
        HttpService s = q.httpService();
        return "{\"request\":" + Wire.Json.esc(Wire.b64(Messages.rawOf(q))) + ",\"host\":" + Wire.Json.esc(s == null ? "" : s.host())
                + ",\"port\":" + (s == null ? 80 : s.port()) + ",\"secure\":" + (s != null && s.secure())
                + (r == null ? "" : ",\"response\":" + Wire.Json.esc(Wire.b64(Messages.rawOf(r)))) + "}";
    }

    /** The items of a list WebProbe sends a page at a time (#1860) that
     *  `keep` accepts; what it refuses is let go of with its page. */
    @SuppressWarnings("unchecked")
    static <T> List<T> paged(String op, Function<Map<String, Object>, T> make, Predicate<? super T> keep) {
        List<T> out = new ArrayList<>();
        Object next = "";
        do {
            Map<String, Object> page = (Map<String, Object>) Wire.call(op, "{\"next\":" + Wire.Json.esc((String) next) + "}");
            for (Object o : (List<?>) page.get("items")) {
                T item = make.apply((Map<String, Object>) o);
                if (keep.test(item)) out.add(item);
            }
            next = page.get("next");
        } while (next != null);
        return out;
    }

    /** An extension's filter; an item it fails on is left out. */
    static <T> Predicate<T> safely(Predicate<T> filter) {
        return item -> {
            try { return filter.test(item); }
            catch (Exception e) { Logs.error("[bridge] history filter failed: " + e); return false; }
        };
    }

    // ------------------------------------------------------------ proxy(), scope(), siteMap(), tools

    static final List<Object> SCOPE_HANDLERS = new CopyOnWriteArrayList<>();

    @SuppressWarnings("unchecked")
    static Object historyItem(Map<String, Object> m) {
        HttpRequestResponse rr = Ui.pair(m);
        int id = (int) Wire.num(m.get("id"));
        // As Burp 2026.7.3 builds the item (burp.Ziv6): request() and
        // finalRequest() are the request as sent, edits included; response()
        // and originalResponse() are the response as the server sent it,
        // before any rule, hook or interception changed it; contains()
        // searches the notes before the messages; time() is in the system
        // zone (qa/burp-captures-2026-12-09/proxy-history/).
        Object orig = m.get("originalResponse");
        HttpResponse resp = orig instanceof String s && !s.isEmpty() ? (HttpResponse) Messages.response(Wire.unb64(s), null, HttpResponse.class) : rr.response();
        return Api.obj()
                .on("request", a -> rr.request()).on("finalRequest", a -> rr.request())
                .on("response", a -> resp).on("originalResponse", a -> resp)
                .on("hasResponse", a -> resp != null)
                .on("mimeType", a -> rr.response() == null ? burp.api.montoya.http.message.MimeType.NONE : rr.response().mimeType())
                .on("annotations", a -> rr.annotations())
                .on("httpService", a -> rr.request().httpService())
                .on("url", a -> rr.request().url()).on("method", a -> rr.request().method()).on("path", a -> rr.request().path())
                .on("host", a -> Messages.svcOf(rr.request().httpService()).host()).on("port", a -> Messages.svcOf(rr.request().httpService()).port())
                .on("secure", a -> Messages.svcOf(rr.request().httpService()).secure())
                .on("httpServiceString", a -> String.valueOf(rr.request().httpService()))
                .on("requestHttpVersion", a -> rr.request().httpVersion()).on("requestBody", a -> rr.request().bodyToString())
                .on("edited", a -> Boolean.TRUE.equals(m.get("edited")))
                .on("time", a -> java.time.ZonedDateTime.ofInstant(java.time.Instant.ofEpochSecond((long) Wire.num(m.get("time"))), java.time.ZoneId.systemDefault()))
                .on("listenerPort", a -> (int) Wire.num(m.get("listenerPort")))
                .on("timingData", a -> Messages.timing(m.get("timing")))
                .on("id", a -> id)
                .on("contains", a -> a[0] instanceof java.util.regex.Pattern p ? p.matcher(java.util.Objects.toString(rr.annotations().notes(), "")).find() || rr.request().contains(p) || (resp != null && resp.contains(p))
                        : notesContain(rr.annotations().notes(), (String) a[0], (Boolean) a[1]) || rr.request().contains((String) a[0], (Boolean) a[1]) || (resp != null && resp.contains((String) a[0], (Boolean) a[1])))
                .text(rr.request().url())
                .as(ProxyHttpRequestResponse.class);
    }

    /** Burp's notes search in a history item's contains (burp.Zg7w). */
    static boolean notesContain(String notes, String term, boolean caseSensitive) {
        if (notes == null || term == null) return false;
        return caseSensitive ? notes.contains(term) : notes.toLowerCase(java.util.Locale.UK).contains(term.toLowerCase(java.util.Locale.UK));
    }

    static List<ProxyHttpRequestResponse> history(burp.api.montoya.proxy.ProxyHistoryFilter filter) {
        return paged("proxy.history", m -> (ProxyHttpRequestResponse) historyItem(m), filter == null ? item -> true : safely(filter::matches));
    }

    @SuppressWarnings("unchecked")
    static List<ProxyWebSocketMessage> wsHistory() {
        List<ProxyWebSocketMessage> out = new ArrayList<>();
        Object r = Wire.call("proxy.ws-history", null);
        if (r instanceof List<?> l) {
            for (Object o : l) {
                Map<String, Object> m = (Map<String, Object>) o;
                String dir = Wire.str(m, "direction", "");
                byte[] bytes = Wire.unb64(Wire.str(m, "bytes", ""));
                String upgrade = Wire.str(m, "upgrade", "");
                Messages.Svc svc = wsService(Wire.str(m, "host", ""), Boolean.TRUE.equals(m.get("secure")));
                Annotations ann = Messages.annotations(m);
                out.add(Api.obj()
                        .on("id", a -> (int) Wire.num(m.get("id")))
                        .on("webSocketId", a -> (int) Wire.num(m.get("socket")))
                        .on("upgradeRequest", a -> upgrade.isEmpty() ? null : Messages.request(Wire.unb64(upgrade), svc, null, HttpRequest.class))
                        // Burp's edited payload is an intercept edit; none is kept here.
                        .on("editedPayload", a -> null)
                        .on("payload", a -> Messages.bytes(bytes))
                        .on("direction", a -> Enum.valueOf(burp.api.montoya.websocket.Direction.class, dir.toLowerCase().startsWith("out") || dir.toLowerCase().startsWith("client") ? "CLIENT_TO_SERVER" : "SERVER_TO_CLIENT"))
                        .on("time", a -> java.time.ZonedDateTime.ofInstant(java.time.Instant.ofEpochSecond((long) Wire.num(m.get("time"))), java.time.ZoneOffset.UTC))
                        .on("annotations", a -> ann)
                        .text(Wire.str(m, "payload", ""))
                        .as(ProxyWebSocketMessage.class));
            }
        }
        return out;
    }

    /** The service of a WebSockets history row's "host" ("name:port" or "name"). */
    static Messages.Svc wsService(String host, boolean secure) {
        int colon = host.lastIndexOf(':');
        if (colon > 0 && host.substring(colon + 1).matches("\\d{1,5}")) return new Messages.Svc(host.substring(0, colon), Integer.parseInt(host.substring(colon + 1)), secure);
        return new Messages.Svc(host, secure ? 443 : 80, secure);
    }

    static void proxyApi(Api.Obj o) {
        o.on("history", 0, a -> history(null))
         .on("history", 1, a -> history((burp.api.montoya.proxy.ProxyHistoryFilter) a[0]))
         .on("webSocketHistory", 0, a -> wsHistory())
         .on("webSocketHistory", 1, a -> {
             List<ProxyWebSocketMessage> all = wsHistory();
             if (a[0] != null) all.removeIf(safely(((burp.api.montoya.proxy.ProxyWebSocketHistoryFilter) a[0])::matches).negate());
             return all;
         })
         .on("enableIntercept", a -> { Wire.call("proxy.intercept", "{\"on\":true}"); return null; })
         .on("disableIntercept", a -> { Wire.call("proxy.intercept", "{\"on\":false}"); return null; })
         .on("isInterceptEnabled", a -> Boolean.TRUE.equals(Wire.call("proxy.intercept-state", null)))
         .on("registerWebSocketCreationHandler", a -> reg(WS_PROXY_CREATION, (burp.api.montoya.proxy.websocket.ProxyWebSocketCreationHandler) a[0]));
    }

    // ------------------------------------------------------------ WebSockets

    static final List<burp.api.montoya.proxy.websocket.ProxyWebSocketCreationHandler> WS_PROXY_CREATION = new CopyOnWriteArrayList<>();
    static final List<burp.api.montoya.websocket.WebSocketCreatedHandler> WS_CREATED = new CopyOnWriteArrayList<>();
    /** Message handlers per proxied socket WebProbe announced ("ws-open"). */
    static final Map<Long, List<burp.api.montoya.proxy.websocket.ProxyMessageHandler>> WS_PROXY_HANDLERS = new java.util.concurrent.ConcurrentHashMap<>();
    static final Map<Long, List<burp.api.montoya.websocket.MessageHandler>> WS_HANDLERS = new java.util.concurrent.ConcurrentHashMap<>();

    static int wsCount() { return WS_PROXY_CREATION.size() + WS_CREATED.size(); }

    static burp.api.montoya.websocket.WebSockets websockets() {
        return Api.obj()
                .on("registerWebSocketCreatedHandler", a -> reg(WS_CREATED, (burp.api.montoya.websocket.WebSocketCreatedHandler) a[0]))
                .on("createWebSocket", a -> createWebSocket(a))
                .as(burp.api.montoya.websocket.WebSockets.class);
    }

    private static Object wsCreation(burp.api.montoya.websocket.extension.ExtensionWebSocketCreationStatus status, Object socket, byte[] response) {
        Object upgrade = response == null ? null : Messages.response(response, null, burp.api.montoya.http.message.responses.HttpResponse.class);
        return Api.obj()
                .on("status", a -> status)
                .on("webSocket", a -> java.util.Optional.ofNullable(socket))
                .on("upgradeResponse", a -> java.util.Optional.ofNullable(upgrade))
                .as(burp.api.montoya.websocket.extension.ExtensionWebSocketCreation.class);
    }

    /** WebSockets.createWebSocket: a WebSocket the extension owns, over
     *  WsSocket: WebProbe holds the connection, and it does not go through
     *  the proxy listener, as in Burp. The arguments are checked as Burp
     *  2026.7.1 checks them (burp.Zeeo); a request is sent as given, and
     *  createWebSocket(service, path) sends Burp's own handshake. Whenever
     *  the server answered, its response is upgradeResponse(), a refusal
     *  included, as in Burp. */
    static Object createWebSocket(Object[] a) {
        HttpService svc;
        byte[] handshake;
        if (a.length == 2) {
            if (a[1] == null) throw new IllegalArgumentException("Path cannot be null.");
            if (a[0] == null) throw new IllegalArgumentException("HttpService cannot be null.");
            svc = (HttpService) a[0];
            handshake = null;
        } else {
            if (a.length != 1 || a[0] == null) throw new IllegalArgumentException("HttpRequest cannot be null.");
            HttpRequest q = (HttpRequest) a[0];
            if (q.httpService() == null) throw new IllegalArgumentException("HttpRequest must have an HttpService to create a WebSocket.");
            svc = q.httpService();
            handshake = q.toByteArray().getBytes();
        }
        if (svc.host() == null || svc.host().isEmpty())
            return wsCreation(burp.api.montoya.websocket.extension.ExtensionWebSocketCreationStatus.INVALID_HOST, null, null);
        if (svc.port() < 1 || svc.port() > 65535)
            return wsCreation(burp.api.montoya.websocket.extension.ExtensionWebSocketCreationStatus.INVALID_PORT, null, null);
        if (handshake == null) handshake = WsSocket.handshake(svc.host(), svc.secure(), String.valueOf(a[1]));
        // Burp 2026.7.1 connects an extension's WebSocket itself: it is tool
        // Extensions, the proxy's handlers and WebSockets history never see
        // it, and the WebSocketCreatedHandlers' MessageHandlers run on its
        // messages (golden montoya-websocket).
        WsSocket.Result r = WsSocket.connect(svc.host(), svc.port(), svc.secure(), handshake);
        switch (r.status()) {
            case "OPEN" -> { }
            case "NOT_UPGRADED" -> { return wsCreation(burp.api.montoya.websocket.extension.ExtensionWebSocketCreationStatus.NON_UPGRADE_RESPONSE, null, r.response()); }
            case "UNKNOWN_HOST" -> { return wsCreation(burp.api.montoya.websocket.extension.ExtensionWebSocketCreationStatus.UNKNOWN_HOST, null, null); }
            default -> { return wsCreation(burp.api.montoya.websocket.extension.ExtensionWebSocketCreationStatus.CONNECTION_FAILED, null, null); }
        }
        final WsSocket ws = r.socket();
        List<burp.api.montoya.websocket.extension.ExtensionWebSocketMessageHandler> handlers = new CopyOnWriteArrayList<>();
        List<burp.api.montoya.websocket.MessageHandler> messageHandlers = new CopyOnWriteArrayList<>();
        var incoming = burp.api.montoya.websocket.Direction.SERVER_TO_CLIENT;
        var outgoing = burp.api.montoya.websocket.Direction.CLIENT_TO_SERVER;
        ws.start(new WsSocket.Listener() {
            @Override public void text(String whole) {
                byte[][] data = { whole.getBytes(java.nio.charset.StandardCharsets.UTF_8) };
                if (runMessageHandlers(messageHandlers, false, incoming, data)) return;
                String text = new String(data[0], java.nio.charset.StandardCharsets.UTF_8);
                Object msg = Api.obj().on("payload", x -> text).on("direction", x -> incoming).text(text).as(burp.api.montoya.websocket.TextMessage.class);
                for (var h : handlers) {
                    try { h.textMessageReceived((burp.api.montoya.websocket.TextMessage) msg); }
                    catch (Throwable t) { Logs.error("WebSocket message handler failed: " + Logs.trace(t)); }
                }
            }
            @Override public void binary(byte[] whole) {
                byte[][] data = { whole };
                if (runMessageHandlers(messageHandlers, true, incoming, data)) return;
                byte[] bytes = data[0];
                Object msg = Api.obj().on("payload", x -> Messages.bytes(bytes)).on("direction", x -> incoming).as(burp.api.montoya.websocket.BinaryMessage.class);
                for (var h : handlers) {
                    try { h.binaryMessageReceived((burp.api.montoya.websocket.BinaryMessage) msg); }
                    catch (Throwable t) { Logs.error("WebSocket message handler failed: " + Logs.trace(t)); }
                }
            }
            @Override public void closed() {
                for (var h : messageHandlers) { try { h.onClose(); } catch (Throwable t) { Logs.error("WebSocket close handler failed: " + Logs.trace(t)); } }
                for (var h : handlers) { try { h.onClose(); } catch (Throwable t) { Logs.error("WebSocket close handler failed: " + Logs.trace(t)); } }
            }
        });
        // A message on its way out meets the MessageHandlers first; one that
        // drops it means nothing is sent.
        java.util.function.BiConsumer<byte[], Boolean> sendOut = (payload, binary) -> {
            byte[][] data = { payload };
            if (runMessageHandlers(messageHandlers, binary, outgoing, data)) return;
            try { ws.send(data[0], binary); }
            catch (java.io.IOException e) { throw new java.io.UncheckedIOException(e); }
        };
        String label = "WebSocket " + (svc.secure() ? "wss" : "ws") + "://" + svc.host() + ":" + svc.port();
        Object socket = Api.obj()
                .on("sendTextMessage", x -> { sendOut.accept(String.valueOf(x[0]).getBytes(java.nio.charset.StandardCharsets.UTF_8), false); return null; })
                .on("sendBinaryMessage", x -> { sendOut.accept(((ByteArray) x[0]).getBytes(), true); return null; })
                .on("close", x -> { ws.close(); return null; })
                .on("registerMessageHandler", x -> Bridge.register(handlers, (burp.api.montoya.websocket.extension.ExtensionWebSocketMessageHandler) x[0]))
                .text(label)
                .as(burp.api.montoya.websocket.extension.ExtensionWebSocket.class);
        burp.api.montoya.websocket.WebSocket created = Api.obj()
                .on("sendTextMessage", x -> { sendOut.accept(String.valueOf(x[0]).getBytes(java.nio.charset.StandardCharsets.UTF_8), false); return null; })
                .on("sendBinaryMessage", x -> { sendOut.accept(((ByteArray) x[0]).getBytes(), true); return null; })
                .on("close", x -> { ws.close(); return null; })
                .on("registerMessageHandler", x -> Bridge.register(messageHandlers, (burp.api.montoya.websocket.MessageHandler) x[0]))
                .as(burp.api.montoya.websocket.WebSocket.class);
        HttpRequest upgrade = (HttpRequest) Messages.request(handshake, Messages.svcOf(svc), null, HttpRequest.class);
        for (var h : WS_CREATED) {
            try {
                h.handleWebSocketCreated(Api.obj().on("webSocket", x -> created).on("upgradeRequest", x -> upgrade).on("toolSource", x -> Messages.tool("Extensions"))
                        .as(burp.api.montoya.websocket.WebSocketCreated.class));
            } catch (Throwable t) { Logs.error("[bridge] WebSocket created handler failed: " + Logs.trace(t)); }
        }
        return wsCreation(burp.api.montoya.websocket.extension.ExtensionWebSocketCreationStatus.SUCCESS, socket, r.response());
    }

    /** Send one message over a proxied WebSocket. The message is written
     *  as given: it is not shown to message handlers or the intercept. */
    static Object wsSend(long socket, byte[] payload, boolean binary, boolean toServer) {
        return Wire.call("ws.send", "{\"socket\":" + socket + ",\"toServer\":" + toServer + ",\"binary\":" + binary
                + ",\"payload\":" + Wire.Json.esc(java.util.Base64.getEncoder().encodeToString(payload)) + "}");
    }

    /** "ws-open": WebProbe's proxy upgraded a WebSocket; the creation
     *  handlers may register message handlers on it. */
    static String wsOpen(int id, Map<String, Object> m) {
        long socket = (long) Wire.num(m.get("socket"));
        HttpRequest upgrade = Ui.pair(m).request();
        List<burp.api.montoya.proxy.websocket.ProxyMessageHandler> ph = new CopyOnWriteArrayList<>();
        List<burp.api.montoya.websocket.MessageHandler> mh = new CopyOnWriteArrayList<>();
        burp.api.montoya.proxy.websocket.ProxyWebSocket pws = Api.obj()
                .on("sendTextMessage", a -> wsSend(socket, String.valueOf(a[0]).getBytes(java.nio.charset.StandardCharsets.UTF_8), false, a[1] != burp.api.montoya.websocket.Direction.SERVER_TO_CLIENT))
                .on("sendBinaryMessage", a -> wsSend(socket, ((ByteArray) a[0]).getBytes(), true, a[1] != burp.api.montoya.websocket.Direction.SERVER_TO_CLIENT))
                .on("close", a -> Wire.call("ws.close", "{\"socket\":" + socket + "}"))
                .on("registerProxyMessageHandler", a -> Bridge.register(ph, (burp.api.montoya.proxy.websocket.ProxyMessageHandler) a[0]))
                .as(burp.api.montoya.proxy.websocket.ProxyWebSocket.class);
        burp.api.montoya.websocket.WebSocket ws = Api.obj()
                // websockets() sockets send towards the server.
                .on("sendTextMessage", a -> wsSend(socket, String.valueOf(a[0]).getBytes(java.nio.charset.StandardCharsets.UTF_8), false, true))
                .on("sendBinaryMessage", a -> wsSend(socket, ((ByteArray) a[0]).getBytes(), true, true))
                .on("close", a -> Wire.call("ws.close", "{\"socket\":" + socket + "}"))
                .on("registerMessageHandler", a -> Bridge.register(mh, (burp.api.montoya.websocket.MessageHandler) a[0]))
                .as(burp.api.montoya.websocket.WebSocket.class);
        // Burp 2026.7.1 calls the WebSocketCreatedHandlers first, then the
        // proxy's creation handlers (golden montoya-websocket).
        for (var h : WS_CREATED) {
            try {
                h.handleWebSocketCreated(Api.obj().on("webSocket", a -> ws).on("upgradeRequest", a -> upgrade).on("toolSource", a -> Messages.tool("Proxy"))
                        .as(burp.api.montoya.websocket.WebSocketCreated.class));
            } catch (Throwable t) { Logs.error("[bridge] WebSocket created handler failed: " + Logs.trace(t)); }
        }
        for (var h : WS_PROXY_CREATION) {
            try {
                h.handleWebSocketCreation(Api.obj().on("proxyWebSocket", a -> pws).on("upgradeRequest", a -> upgrade)
                        .as(burp.api.montoya.proxy.websocket.ProxyWebSocketCreation.class));
            } catch (Throwable t) { Logs.error("[bridge] WebSocket creation handler failed: " + Logs.trace(t)); }
        }
        WS_PROXY_HANDLERS.put(socket, ph);
        WS_HANDLERS.put(socket, mh);
        return "{\"id\":" + id + ",\"handlers\":" + (ph.size() + mh.size()) + "}";
    }

    /** "ws-message": one data message of a watched socket at one stage.
     *  "received" (before interception): proxy "received" handlers, whose
     *  verdict may force or skip interception. "send" (after the user's
     *  edit): proxy "to be sent" handlers, then websockets() handlers. */
    static String wsMessage(int id, Map<String, Object> m) {
        long socket = (long) Wire.num(m.get("socket"));
        boolean binary = Boolean.TRUE.equals(m.get("binary"));
        boolean received = "received".equals(Wire.str(m, "stage", "received"));
        boolean toServer = Boolean.TRUE.equals(m.get("toServer"));
        burp.api.montoya.websocket.Direction dir = toServer
                ? burp.api.montoya.websocket.Direction.CLIENT_TO_SERVER : burp.api.montoya.websocket.Direction.SERVER_TO_CLIENT;
        byte[][] data = { Wire.unb64(Wire.str(m, "payload", "")) };
        // The message's annotations: what a proxy handler sets in one stage
        // the next stage and WebSockets history see.
        Annotations ann = Messages.annotations(Wire.str(m, "notes", ""), MontoyaBridge.color(Wire.str(m, "highlight", "")));
        String verdict = "CONTINUE";
        String drop = "{\"id\":" + id + ",\"verdict\":\"DROP\"}";
        // Burp 2026.7.1 (golden montoya-websocket): the WebSocket's own
        // MessageHandlers sit next to the server. A message from the server
        // meets them first, before the proxy handlers; a message to the
        // server meets them last, after the proxy to-be-sent handlers.
        boolean messageHandlers = received ? !toServer : toServer;
        if (received && messageHandlers && runMessageHandlers(socket, binary, dir, data)) return drop;
        for (var h : WS_PROXY_HANDLERS.getOrDefault(socket, List.of())) {
            Object r;
            try {
                if (received) r = binary ? h.handleBinaryMessageReceived(wsMsg(burp.api.montoya.proxy.websocket.InterceptedBinaryMessage.class, data[0], dir, true, ann))
                                         : h.handleTextMessageReceived(wsMsg(burp.api.montoya.proxy.websocket.InterceptedTextMessage.class, data[0], dir, false, ann));
                else r = binary ? h.handleBinaryMessageToBeSent(wsMsg(burp.api.montoya.proxy.websocket.InterceptedBinaryMessage.class, data[0], dir, true, ann))
                                : h.handleTextMessageToBeSent(wsMsg(burp.api.montoya.proxy.websocket.InterceptedTextMessage.class, data[0], dir, false, ann));
            } catch (Throwable t) { Logs.error("[bridge] WebSocket message handler failed: " + Logs.trace(t)); continue; }
            String k = wsApply(r, data);
            if (k.equals("DROP")) return drop;
            if (received && !k.equals("CONTINUE")) verdict = k;
        }
        if (!received && messageHandlers && runMessageHandlers(socket, binary, dir, data)) return drop;
        HighlightColor c = ann.highlightColor();
        return "{\"id\":" + id + ",\"verdict\":\"" + verdict + "\",\"payload\":" + Wire.Json.esc(Wire.b64(data[0]))
                + ",\"notes\":" + Wire.Json.esc(ann.notes() == null ? "" : ann.notes())
                + ",\"highlight\":" + (c == null || c == HighlightColor.NONE ? "null" : Wire.Json.esc(c.name())) + "}";
    }

    /** The WebSocket's MessageHandlers on one message; true when one dropped it. */
    static boolean runMessageHandlers(long socket, boolean binary, burp.api.montoya.websocket.Direction dir, byte[][] data) {
        return runMessageHandlers(WS_HANDLERS.getOrDefault(socket, List.of()), binary, dir, data);
    }

    static boolean runMessageHandlers(List<burp.api.montoya.websocket.MessageHandler> list, boolean binary, burp.api.montoya.websocket.Direction dir, byte[][] data) {
        for (var h : list) {
            Object r;
            try { r = binary ? h.handleBinaryMessage(wsMsg(burp.api.montoya.websocket.BinaryMessage.class, data[0], dir, true, null))
                             : h.handleTextMessage(wsMsg(burp.api.montoya.websocket.TextMessage.class, data[0], dir, false, null)); }
            catch (Throwable t) { Logs.error("[bridge] WebSocket message handler failed: " + Logs.trace(t)); continue; }
            if (wsApply(r, data).equals("DROP")) return true;
        }
        return false;
    }

    static void wsClose(Map<String, Object> m) {
        long socket = (long) Wire.num(m.get("socket"));
        var ph = WS_PROXY_HANDLERS.remove(socket);
        var mh = WS_HANDLERS.remove(socket);
        if (ph != null) for (var h : ph) try { h.onClose(); } catch (Throwable t) { Logs.error("[bridge] onClose failed: " + Logs.trace(t)); }
        if (mh != null) for (var h : mh) try { h.onClose(); } catch (Throwable t) { Logs.error("[bridge] onClose failed: " + Logs.trace(t)); }
    }

    static <T> T wsMsg(Class<T> iface, byte[] payload, burp.api.montoya.websocket.Direction dir, boolean binary, Annotations ann) {
        Object p = binary ? Messages.bytes(payload.clone()) : new String(payload, java.nio.charset.StandardCharsets.UTF_8);
        Annotations a0 = ann != null ? ann : Messages.annotations("", HighlightColor.NONE);
        return Api.obj().on("payload", a -> p).on("direction", a -> dir)
                .on("annotations", a -> a0).as(iface);
    }

    /** A handler's action: its payload replaces the message; the verdict
     *  (CONTINUE, INTERCEPT, DO_NOT_INTERCEPT, DROP) is returned. */
    static String wsApply(Object action, byte[][] data) {
        if (action == null) return "CONTINUE";
        try {
            // Through the action's public interface (its class may not be accessible).
            Class<?> i = action.getClass().getInterfaces()[0];
            Object kind = i.getMethod("action").invoke(action);
            Object p = i.getMethod("payload").invoke(action);
            if (p instanceof String str) data[0] = str.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            else if (p instanceof ByteArray b) data[0] = b.getBytes();
            return kind == null ? "CONTINUE" : ((Enum<?>) kind).name();
        } catch (ReflectiveOperationException e) {
            return "CONTINUE";
        }
    }

    static burp.api.montoya.scope.Scope scope() {
        return Api.obj()
                // Burp 2026.7.1's checks (golden montoya-scope).
                .on("isInScope", a -> {
                    if (a[0] == null) throw new IllegalArgumentException("URL cannot be null");
                    if (!isUrl((String) a[0])) throw new IllegalArgumentException("Invalid URL");
                    return Boolean.TRUE.equals(Wire.call("scope.in", "{\"url\":" + Wire.Json.esc((String) a[0]) + "}"));
                })
                .on("includeInScope", a -> {
                    if (!isUrl((String) a[0])) throw new IllegalArgumentException("Invalid URL");
                    Wire.call("scope.include", "{\"url\":" + Wire.Json.esc((String) a[0]) + "}"); scopeChanged(); return null;
                })
                .on("excludeFromScope", a -> {
                    if (!isUrl((String) a[0])) throw new IllegalArgumentException("URL is invalid");
                    Wire.call("scope.exclude", "{\"url\":" + Wire.Json.esc((String) a[0]) + "}"); scopeChanged(); return null;
                })
                .on("registerScopeChangeHandler", a -> Bridge.register(SCOPE_HANDLERS, a[0]))
                .as(burp.api.montoya.scope.Scope.class);
    }

    /** Scope change handlers hear changes made through the API and, as a
     *  "scope-change" message from WebProbe, changes made in its own UI. */
    static void scopeChanged() {
        Object ev = Api.obj().as(burp.api.montoya.scope.ScopeChange.class);
        for (Object h : SCOPE_HANDLERS) {
            // A handler that throws does not keep the later ones from hearing.
            try { ((burp.api.montoya.scope.ScopeChangeHandler) h).scopeChanged((burp.api.montoya.scope.ScopeChange) ev); }
            catch (Throwable t) { Logs.error("scope change handler failed: " + Logs.trace(t)); }
        }
    }

    /** An absolute URL Java can read (Burp's test for scope URLs). */
    static boolean isUrl(String s) {
        if (s == null) return false;
        try { java.net.URI.create(s).toURL(); return true; }
        catch (IllegalArgumentException | java.net.MalformedURLException e) { return false; }
    }

    static burp.api.montoya.sitemap.SiteMap siteMap() {
        return Api.obj()
                .on("requestResponses", 0, a -> paged("sitemap.items", Ui::pair, rr -> true))
                .on("requestResponses", 1, a -> {
                    if (a[0] == null) return new ArrayList<>(); // Burp: no filter, no items
                    return paged("sitemap.items", Ui::pair, rr -> ((burp.api.montoya.sitemap.SiteMapFilter) a[0]).matches(node(rr)));
                })
                .on("issues", 0, a -> issues())
                .on("issues", 1, a -> {
                    List<AuditIssue> out = new ArrayList<>();
                    if (a[0] == null) return out;
                    for (AuditIssue i : issues()) if (((burp.api.montoya.sitemap.SiteMapFilter) a[0]).matches(node(i.baseUrl()))) out.add(i);
                    return out;
                })
                .on("add", AuditIssue.class, a -> {
                    if (a[0] == null) throw new IllegalArgumentException("Issue cannot be null");
                    Wire.call("scanner.add-issues", "{\"issues\":[" + issueJson((AuditIssue) a[0]) + "]}");
                    return null;
                })
                .on("add", HttpRequestResponse.class, a -> {
                    if (a[0] == null) throw new NullPointerException("Cannot invoke \"burp.api.montoya.http.message.HttpRequestResponse.request()\" because \"<parameter1>\" is null");
                    HttpRequestResponse rr = (HttpRequestResponse) a[0];
                    Wire.call("sitemap.add", msg(rr.request(), rr.response()));
                    return null;
                })
                .as(burp.api.montoya.sitemap.SiteMap.class);
    }

    static burp.api.montoya.sitemap.SiteMapNode node(HttpRequestResponse rr) { return node(rr.request().url()); }

    static burp.api.montoya.sitemap.SiteMapNode node(String url) {
        return Api.obj().on("url", a -> url).as(burp.api.montoya.sitemap.SiteMapNode.class);
    }

    @SuppressWarnings("unchecked")
    static List<AuditIssue> issues() {
        return issues(null);
    }

    /** The scanner's issues; with {@code args} {"tasks":[...]}, only those
     *  the given scan tasks reported (#1105). */
    @SuppressWarnings("unchecked")
    static List<AuditIssue> issues(String args) {
        List<AuditIssue> out = new ArrayList<>();
        Object r = Wire.call("scanner.issues", args);
        if (r instanceof List<?> l) {
            for (Object o : l) {
                Map<String, Object> m = (Map<String, Object>) o;
                out.add(readIssue(m));
            }
        }
        return out;
    }

    static AuditIssueSeverity severity(String s) {
        return switch (s.toLowerCase(java.util.Locale.ROOT)) { case "high" -> AuditIssueSeverity.HIGH; case "medium" -> AuditIssueSeverity.MEDIUM; case "low" -> AuditIssueSeverity.LOW; case "false positive" -> AuditIssueSeverity.FALSE_POSITIVE; default -> AuditIssueSeverity.INFORMATION; };
    }

    static AuditIssueConfidence confidence(String s) {
        return switch (s.toLowerCase(java.util.Locale.ROOT)) { case "certain" -> AuditIssueConfidence.CERTAIN; case "tentative" -> AuditIssueConfidence.TENTATIVE; default -> AuditIssueConfidence.FIRM; };
    }

    static burp.api.montoya.repeater.Repeater repeater() {
        return Api.obj()
                .on("sendToRepeater", a -> {
                    HttpRequest q = (HttpRequest) a[0];
                    String m = msg(q, null);
                    Wire.call("repeater.send", m.substring(0, m.length() - 1) + ",\"name\":" + Wire.Json.esc(a.length > 1 ? String.valueOf(a[1]) : "") + "}");
                    return null;
                })
                .as(burp.api.montoya.repeater.Repeater.class);
    }

    static burp.api.montoya.comparer.Comparer comparer() {
        return Api.obj().on("sendToComparer", a -> {
            Object[] items = a[0] instanceof Object[] arr ? arr : a;
            StringBuilder j = new StringBuilder("{\"items\":[");
            int k = 0;
            for (Object o : items) j.append(k++ > 0 ? "," : "").append(Wire.Json.esc(Wire.b64(((ByteArray) o).getBytes())));
            Wire.call("comparer.send", j.append("]}").toString());
            return null;
        }).as(burp.api.montoya.comparer.Comparer.class);
    }

    static burp.api.montoya.decoder.Decoder decoder() {
        return Api.obj().on("sendToDecoder", a -> {
            Wire.call("decoder.send", "{\"items\":[" + Wire.Json.esc(Wire.b64(((ByteArray) a[0]).getBytes())) + "]}");
            return null;
        }).as(burp.api.montoya.decoder.Decoder.class);
    }

    static burp.api.montoya.organizer.Organizer organizer() {
        return Api.obj()
                // Burp 2026.7.1's argument checks (golden montoya-runtime).
                .on("sendToOrganizer", HttpRequestResponse.class, a -> {
                    if (a[0] == null) throw new IllegalArgumentException("RequestResponse cannot be null");
                    HttpRequestResponse rr = (HttpRequestResponse) a[0];
                    Wire.call("organizer.send", msg(rr.request(), rr.response()));
                    return null;
                })
                .on("sendToOrganizer", HttpRequest.class, a -> {
                    if (a[0] == null) throw new IllegalArgumentException("Request cannot be null");
                    Wire.call("organizer.send", msg((HttpRequest) a[0], null));
                    return null;
                })
                .on("items", 0, a -> organizerItems())
                .on("items", 1, a -> {
                    if (a[0] == null) throw new NullPointerException();
                    List<OrganizerItem> all = organizerItems();
                    all.removeIf(safely(((burp.api.montoya.organizer.OrganizerItemFilter) a[0])::matches).negate());
                    return all;
                })
                .as(burp.api.montoya.organizer.Organizer.class);
    }

    /** The item's status as WebProbe names it; an unknown name reads as NEW. */
    static burp.api.montoya.organizer.OrganizerItemStatus organizerStatus(String name) {
        try { return burp.api.montoya.organizer.OrganizerItemStatus.valueOf(name); }
        catch (IllegalArgumentException e) { return burp.api.montoya.organizer.OrganizerItemStatus.NEW; }
    }

    @SuppressWarnings("unchecked")
    static List<OrganizerItem> organizerItems() {
        List<OrganizerItem> out = new ArrayList<>();
        Object r = Wire.call("organizer.items", null);
        if (r instanceof List<?> l) {
            for (Object o : l) {
                Map<String, Object> m = (Map<String, Object>) o;
                HttpRequestResponse rr = Ui.pair(m);
                out.add(Api.obj()
                        .on("id", a -> (int) Wire.num(m.get("id")))
                        .on("status", a -> organizerStatus(Wire.str(m, "status", "NEW")))
                        .on("request", a -> rr.request()).on("response", a -> rr.response()).on("hasResponse", a -> rr.response() != null)
                        .on("httpService", a -> rr.request().httpService()).on("url", a -> rr.request().url())
                        .on("annotations", a -> Messages.annotations(Wire.str(m, "notes", ""), HighlightColor.NONE))
                        .as(OrganizerItem.class));
            }
        }
        return out;
    }

    static burp.api.montoya.http.sessions.CookieJar cookieJar() {
        return Api.obj()
                .on("cookies", a -> {
                    List<Object> out = new ArrayList<>();
                    Object r = Wire.call("cookiejar.cookies", null);
                    if (r instanceof List<?> l) {
                        for (Object o : l) {
                            @SuppressWarnings("unchecked") Map<String, Object> m = (Map<String, Object>) o;
                            out.add(Api.obj().on("name", x -> Wire.str(m, "name", "")).on("value", x -> Wire.str(m, "value", ""))
                                    .on("domain", x -> Wire.str(m, "domain", "")).on("path", x -> Wire.str(m, "path", "/"))
                                    .on("expiration", x -> m.get("expires") == null ? java.util.Optional.empty()
                                            : java.util.Optional.of(java.time.ZonedDateTime.ofInstant(java.time.Instant.ofEpochSecond((long) Wire.num(m.get("expires"))), java.time.ZoneOffset.UTC)))
                                    .as(burp.api.montoya.http.message.Cookie.class));
                        }
                    }
                    return out;
                })
                // setCookie(name, value, path, domain, expiration), as Burp
                // reads its arguments (golden montoya-runtime).
                .on("setCookie", a -> {
                    if (a[0] == null) throw new IllegalArgumentException("Name must not be null.");
                    Long exp = a[4] instanceof java.time.ZonedDateTime z ? z.toEpochSecond() : null;
                    Wire.call("cookiejar.set", "{\"name\":" + Wire.Json.esc((String) a[0]) + ",\"value\":" + Wire.Json.esc((String) a[1]) + ",\"domain\":"
                            + Wire.Json.esc((String) a[3]) + ",\"path\":" + Wire.Json.esc(a[2] == null ? "/" : (String) a[2]) + ",\"expires\":" + exp + "}");
                    return null;
                })
                .as(burp.api.montoya.http.sessions.CookieJar.class);
    }

    // ------------------------------------------------------------ intruder()

    static final List<burp.api.montoya.intruder.PayloadGeneratorProvider> GENERATORS = new CopyOnWriteArrayList<>();
    static final List<burp.api.montoya.intruder.PayloadProcessor> PROCESSORS = new CopyOnWriteArrayList<>();
    /** Most payloads one generator may hand to an attack. */
    static final int MAX_GENERATED = 100_000;

    static burp.api.montoya.intruder.Intruder intruder() {
        return Api.obj()
                .on("registerPayloadGeneratorProvider", a -> reg(GENERATORS, (burp.api.montoya.intruder.PayloadGeneratorProvider) a[0]))
                .on("registerPayloadProcessor", a -> reg(PROCESSORS, (burp.api.montoya.intruder.PayloadProcessor) a[0]))
                .on("sendToIntruder", a -> {
                    // (request[, tab name]) or (service, template[, tab name]).
                    if (a[0] instanceof HttpRequest q) {
                        String m = withTabName(msg(q, null), a.length > 1 ? a[1] : null);
                        Wire.call("intruder.send", m);
                        return null;
                    }
                    HttpService svc = (HttpService) a[0];
                    burp.api.montoya.intruder.HttpRequestTemplate t = (burp.api.montoya.intruder.HttpRequestTemplate) a[1];
                    String m = msg((HttpRequest) Messages.request(marked(t, java.nio.charset.StandardCharsets.UTF_8), Messages.svcOf(svc), null, HttpRequest.class), null);
                    Wire.call("intruder.send", withTabName(m, a.length > 2 ? a[2] : null));
                    return null;
                })
                .as(burp.api.montoya.intruder.Intruder.class);
    }

    /** A template's content with § around its positions, in `cs` (WebProbe's
     *  own markers are UTF-8, the old API's one byte). */
    static byte[] marked(burp.api.montoya.intruder.HttpRequestTemplate t, java.nio.charset.Charset cs) {
        byte[] c = t.content().getBytes();
        byte[] mark = "§".getBytes(cs);
        List<int[]> at = new ArrayList<>();
        for (burp.api.montoya.core.Range r : t.insertionPointOffsets()) at.add(new int[] { r.startIndexInclusive(), r.endIndexExclusive() });
        at.sort((x, y) -> Integer.compare(x[0], y[0]));
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        int pos = 0;
        for (int[] r : at) {
            int s = Math.max(pos, Math.min(r[0], c.length)), e = Math.max(s, Math.min(r[1], c.length));
            out.write(c, pos, s - pos);
            out.writeBytes(mark);
            out.write(c, s, e - s);
            out.writeBytes(mark);
            pos = e;
        }
        out.write(c, pos, c.length - pos);
        return out.toByteArray();
    }

    /** HttpRequestTemplate.httpRequestTemplate(content | request, offsets). */
    @SuppressWarnings("unchecked")
    static burp.api.montoya.intruder.HttpRequestTemplate template(Object content, List<?> offsets) {
        // burp.Zcry: the offsets are kept as given (null becomes empty).
        if (content == null) throw new IllegalArgumentException(content instanceof HttpRequest ? "HttpRequest cannot be null." : "ByteArray cannot be null.");
        ByteArray c = content instanceof HttpRequest q ? Messages.bytes(Messages.rawOf(q)) : (ByteArray) content;
        List<burp.api.montoya.core.Range> ranges = offsets == null ? java.util.Collections.emptyList() : (List<burp.api.montoya.core.Range>) offsets;
        Object[] key = { c, ranges };
        return Api.obj().on("content", a -> c).on("insertionPointOffsets", a -> ranges)
                .state(key)
                .on("equals", a -> a[0] != null && Api.stateOf(a[0]) instanceof Object[] k && k.length == 2
                        && a[0] instanceof burp.api.montoya.intruder.HttpRequestTemplate && java.util.Arrays.equals(k, key))
                .on("hashCode", a -> java.util.Objects.hash(c, ranges))
                .on("toString", 0, a -> "HttpRequestTemplate{content=" + c + ", insertionPointOffsets=" + ranges + "}")
                .as(burp.api.montoya.intruder.HttpRequestTemplate.class);
    }

    /** httpRequestTemplate(content | request, options): Burp's positions are the
     *  value ranges of the request's parameters, sorted by start; APPEND puts an
     *  empty range at each value's end (burp.Zcry over Zhjs). */
    static burp.api.montoya.intruder.HttpRequestTemplate template(Object content, burp.api.montoya.intruder.HttpRequestTemplateGenerationOptions opt) {
        if (content == null) throw new IllegalArgumentException(content instanceof HttpRequest ? "HttpRequest cannot be null." : "Content cannot be null.");
        if (opt == null) throw new IllegalArgumentException("HttpRequestTemplateGenerationOptions cannot be null.");
        byte[] raw = content instanceof HttpRequest q ? Messages.rawOf(q) : ((ByteArray) content).getBytes();
        List<BurpHttp.P> ps = new ArrayList<>(BurpHttp.params(raw));
        ps.sort((x, y) -> Integer.compare(x.vs, y.vs));
        List<burp.api.montoya.core.Range> out = new ArrayList<>();
        for (BurpHttp.P p : ps) {
            out.add(opt == burp.api.montoya.intruder.HttpRequestTemplateGenerationOptions.REPLACE_BASE_PARAMETER_VALUE_WITH_OFFSETS
                    ? Ui.range(p.vs, p.ve) : Ui.range(p.ve, p.ve));
        }
        return template(content, List.copyOf(out));
    }

    static List<String> names(List<?> l) {
        List<String> out = new ArrayList<>();
        for (Object o : l) {
            try {
                out.add(o instanceof burp.api.montoya.intruder.PayloadGeneratorProvider g ? g.displayName()
                        : o instanceof burp.api.montoya.http.sessions.SessionHandlingAction s ? s.name()
                        : ((burp.api.montoya.intruder.PayloadProcessor) o).displayName());
            } catch (Throwable t) {
                out.add(o.getClass().getSimpleName());
            }
        }
        return out;
    }

    /** GeneratedPayload.payload(..) / end() (value null). */
    static burp.api.montoya.intruder.GeneratedPayload generated(ByteArray v) {
        return Api.obj().on("value", a -> v).as(burp.api.montoya.intruder.GeneratedPayload.class);
    }

    static burp.api.montoya.intruder.PayloadProcessingResult processed(ByteArray v, burp.api.montoya.intruder.PayloadProcessingAction act) {
        return Api.obj().on("processedPayload", a -> v).on("action", a -> act)
                .as(burp.api.montoya.intruder.PayloadProcessingResult.class);
    }

    /** "intruder-generate": the payloads of generator `provider` for an
     *  attack on `request` (with § markers), first position base `base`. */
    static String generate(int id, Map<String, Object> m) {
        String want = Wire.str(m, "provider", "");
        burp.api.montoya.intruder.PayloadGeneratorProvider p = null;
        for (burp.api.montoya.intruder.PayloadGeneratorProvider g : GENERATORS) if (want.equals(names(List.of(g)).get(0))) p = g;
        if (p == null) return "{\"id\":" + id + ",\"error\":" + Wire.Json.esc("No payload generator named " + want + " is registered") + "}";
        byte[] raw = Wire.unb64(Wire.str(m, "request", ""));
        Messages.Svc svc = new Messages.Svc(Wire.str(m, "host", ""), (int) Wire.num(m.get("port")), Boolean.TRUE.equals(m.get("secure")));
        burp.api.montoya.intruder.HttpRequestTemplate t = unmarked(raw);
        HttpService service = svc.host().isEmpty() ? null : Messages.service(svc);
        burp.api.montoya.intruder.AttackConfiguration cfg = Api.obj()
                .on("httpService", a -> java.util.Optional.ofNullable(service))
                .on("requestTemplate", a -> t)
                .as(burp.api.montoya.intruder.AttackConfiguration.class);
        ByteArray base = Messages.bytes(Wire.str(m, "base", "").getBytes(java.nio.charset.StandardCharsets.UTF_8));
        burp.api.montoya.intruder.IntruderInsertionPoint point = Api.obj().on("baseValue", a -> base)
                .as(burp.api.montoya.intruder.IntruderInsertionPoint.class);
        burp.api.montoya.intruder.PayloadGenerator gen = p.providePayloadGenerator(cfg);
        StringBuilder out = new StringBuilder("{\"id\":" + id + ",\"payloads\":[");
        for (int n = 0; n < MAX_GENERATED; n++) {
            burp.api.montoya.intruder.GeneratedPayload g = gen.generatePayloadFor(point);
            ByteArray v = g == null ? null : g.value();
            if (v == null) break;
            out.append(n > 0 ? "," : "").append(Wire.Json.esc(new String(v.getBytes(), java.nio.charset.StandardCharsets.UTF_8)));
        }
        return out.append("]}").toString();
    }

    /** "intruder-process": payloads through processor `processor` (base
     *  value `base`); skipped ones are left out. */
    @SuppressWarnings("unchecked")
    static String process(int id, Map<String, Object> m) {
        String want = Wire.str(m, "processor", "");
        burp.api.montoya.intruder.PayloadProcessor p = null;
        for (burp.api.montoya.intruder.PayloadProcessor x : PROCESSORS) if (want.equals(names(List.of(x)).get(0))) p = x;
        if (p == null) return "{\"id\":" + id + ",\"error\":" + Wire.Json.esc("No payload processor named " + want + " is registered") + "}";
        ByteArray base = Messages.bytes(Wire.str(m, "base", "").getBytes(java.nio.charset.StandardCharsets.UTF_8));
        burp.api.montoya.intruder.IntruderInsertionPoint point = Api.obj().on("baseValue", a -> base)
                .as(burp.api.montoya.intruder.IntruderInsertionPoint.class);
        StringBuilder out = new StringBuilder("{\"id\":" + id + ",\"payloads\":[");
        int n = 0;
        for (Object o : (List<Object>) m.getOrDefault("payloads", List.of())) {
            ByteArray v = Messages.bytes(String.valueOf(o).getBytes(java.nio.charset.StandardCharsets.UTF_8));
            var data = Api.obj().on("currentPayload", a -> v).on("originalPayload", a -> v).on("insertionPoint", a -> point)
                    .as(burp.api.montoya.intruder.PayloadData.class);
            var r = p.processPayload(data);
            if (r == null || r.action() == burp.api.montoya.intruder.PayloadProcessingAction.SKIP_PAYLOAD) continue;
            ByteArray done = r.processedPayload() == null ? v : r.processedPayload();
            out.append(n++ > 0 ? "," : "").append(Wire.Json.esc(new String(done.getBytes(), java.nio.charset.StandardCharsets.UTF_8)));
        }
        return out.append("]}").toString();
    }

    /** The template of a request with § markers: markers removed, their
     *  spans as insertion point offsets. */
    static burp.api.montoya.intruder.HttpRequestTemplate unmarked(byte[] raw) {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        List<Object> ranges = new ArrayList<>();
        int open = -1;
        for (int i = 0; i < raw.length; i++) {
            if ((raw[i] & 0xff) == 0xc2 && i + 1 < raw.length && (raw[i + 1] & 0xff) == 0xa7) {
                if (open < 0) open = out.size(); else { ranges.add(Ui.range(open, out.size())); open = -1; }
                i++;
                continue;
            }
            out.write(raw[i]);
        }
        return template(Messages.bytes(out.toByteArray()), ranges);
    }

    // ------------------------------------------------------------ session handling actions

    static final List<burp.api.montoya.http.sessions.SessionHandlingAction> SESSION_ACTIONS = new CopyOnWriteArrayList<>();

    /** "session-action": a session rule invokes action `name` on a request. */
    @SuppressWarnings("unchecked") static String sessionAction(int id, Map<String, Object> m) {
        String want = Wire.str(m, "name", "");
        for (var a : SESSION_ACTIONS) {
            if (!want.equals(names(List.of(a)).get(0))) continue;
            HttpRequest req = Ui.pair(m).request();
            List<HttpRequestResponse> ran = ((List<?>) m.getOrDefault("macro", List.of())).stream().map(o -> Ui.pair((Map<String, Object>) o)).toList();
            var data = Api.obj().on("request", x -> req).on("macroRequestResponses", x -> ran)
                    .on("annotations", x -> Messages.annotations("", HighlightColor.NONE))
                    .as(burp.api.montoya.http.sessions.SessionHandlingActionData.class);
            var r = a.performAction(data);
            HttpRequest out = r == null || r.request() == null ? req : r.request();
            return "{\"id\":" + id + ",\"request\":" + Wire.Json.esc(Wire.b64(Messages.rawOf(out))) + "}";
        }
        return "{\"id\":" + id + ",\"error\":" + Wire.Json.esc("No session handling action named " + want + " is registered") + "}";
    }

    // ------------------------------------------------------------ scanner()

    record Active(ActiveScanCheck check, ScanCheckType type) {}
    static final List<Active> ACTIVE = new CopyOnWriteArrayList<>();
    static final List<Passive> PASSIVE = new CopyOnWriteArrayList<>();
    record Passive(PassiveScanCheck check, ScanCheckType type) {}
    /** Hosts an audit has reached ("host:port:tls"). Burp runs PER_HOST
     *  checks, passive and active alike, for a host's first audited item
     *  only (golden montoya-scanner: a second passive audit and a later
     *  active audit of the same host call no PER_HOST check). */
    static final java.util.Set<String> HOSTS_AUDITED = java.util.concurrent.ConcurrentHashMap.newKeySet();

    static Object notNull(Object o, String message) {
        if (o == null) throw new IllegalArgumentException(message);
        return o;
    }

    static boolean firstForHost(HttpRequestResponse base) {
        HttpService s = base.request().httpService();
        return s != null && HOSTS_AUDITED.add(s.host() + ":" + s.port() + ":" + s.secure());
    }
    static final List<ScanCheck> LEGACY = new CopyOnWriteArrayList<>();
    static final List<AuditInsertionPointProvider> POINT_PROVIDERS = new CopyOnWriteArrayList<>();

    static void scannerApi(Api.Obj o) {
        // Argument checks and messages as Burp 2026.7.1's (golden
        // montoya-scanner): a passive check is per host or per request only.
        o.on("registerActiveScanCheck", a -> reg(ACTIVE, new Active((ActiveScanCheck) notNull(a[0], "Scan check cannot be null."), (ScanCheckType) a[1])))
         .on("registerPassiveScanCheck", a -> {
             notNull(a[0], "Scan check cannot be null.");
             if (a[1] == ScanCheckType.PER_INSERTION_POINT) throw new IllegalArgumentException("Scan check type must be PER_HOST or PER_REQUEST");
             return reg(PASSIVE, new Passive((PassiveScanCheck) a[0], (ScanCheckType) a[1]));
         })
         .on("registerScanCheck", a -> reg(LEGACY, (ScanCheck) notNull(a[0], "Scan check cannot be null.")))
         .on("registerInsertionPointProvider", a -> reg(POINT_PROVIDERS, (AuditInsertionPointProvider) notNull(a[0], "Insertion point provider cannot be null.")))
         .on("registerAuditIssueHandler", a -> Bridge.register(ISSUE_HANDLERS, (burp.api.montoya.scanner.audit.AuditIssueHandler) notNull(a[0], "Handler cannot be null.")))
         .on("startCrawl", a -> startCrawl((burp.api.montoya.scanner.CrawlConfiguration) a[0]))
         .on("startAudit", a -> startAudit(a.length > 0 ? a[0] : null))
         .on("generateReport", a -> { report((List<AuditIssue>) a[0], String.valueOf(a[1]), (java.nio.file.Path) a[2]); return null; })
         .on("bChecks", a -> bchecks());
    }

    static Object bchecks() {
        return Api.obj()
                .on("importBCheck", a -> importBCheck(a))
                .as(burp.api.montoya.scanner.bchecks.BChecks.class);
    }

    @SuppressWarnings("unchecked")
    static Object importBCheck(Object[] a) {
        if (a[0] == null) throw new NullPointerException("Cannot invoke \"java.lang.CharSequence.length()\" because \"this.text\" is null");
        String script = (String) a[0];
        boolean loadAnyway = a.length > 1 && Boolean.TRUE.equals(a[1]);
        Map<String, Object> r = (Map<String, Object>) Wire.call("scanner.import-bcheck",
                "{\"script\":" + Wire.Json.esc(script) + ",\"loadAnyway\":" + loadAnyway + "}");
        String status = Wire.str(r, "status", "LOADED_WITH_ERRORS");
        List<String> errors = new ArrayList<>();
        Object errs = r.get("errors");
        if (errs instanceof List<?> l) for (Object e : l) errors.add(String.valueOf(e));
        return Api.obj()
                .on("status", x -> burp.api.montoya.scanner.bchecks.BCheckImportResult.Status.valueOf(status))
                .on("importErrors", x -> List.copyOf(errors))
                .as(burp.api.montoya.scanner.bchecks.BCheckImportResult.class);
    }

    /** Scanner.startAudit: an audit the extension feeds with requests. Each
     *  added request becomes a task in WebProbe's task queue (visible,
     *  pausable and cancellable in the Dashboard). The configuration decides
     *  whether the audit may send anything (LEGACY_PASSIVE_AUDIT_CHECKS sends
     *  nothing, LEGACY_ACTIVE_AUDIT_CHECKS scans under WebProbe's settings;
     *  anything else is refused) and the ranges of addRequest(request,
     *  ranges) restrict the insertion points attacked.
     *  requestCount is the requests the audit sent, insertionPointCount
     *  Burp's count of candidate points; errorCount is the probe
     *  requests that got no response (connect, TLS, timeout, reset);
     *  issues() lists the issues this audit's own tasks reported. */
    @SuppressWarnings("unchecked")
    static Object startAudit(Object configuration) {
        // The built-in configuration decides what the audit may send. Only
        // the two values of the pinned Montoya API are known; anything else
        // (or no configuration) is refused by WebProbe, never run as active.
        String cfg = String.valueOf(configuration);
        String name = cfg.startsWith("AuditConfiguration ") ? cfg.substring("AuditConfiguration ".length()) : cfg;
        String mode = "LEGACY_PASSIVE_AUDIT_CHECKS".equals(name) ? "passive"
                : "LEGACY_ACTIVE_AUDIT_CHECKS".equals(name) ? "active" : name;
        try {
            Wire.call("scanner.audit-start", "{\"mode\":" + Wire.Json.esc(mode) + "}");
        } catch (RuntimeException refused) {
            // Burp 2026.7.1 (burp.Zemw.startAudit) refuses any other
            // configuration with this exception; the host has logged it.
            throw new IllegalStateException("Configuration not supported: " + configuration);
        }
        List<Long> tasks = new CopyOnWriteArrayList<>();
        java.util.function.Supplier<String> ids = () -> {
            StringBuilder b = new StringBuilder("{\"ids\":[");
            for (int i = 0; i < tasks.size(); i++) b.append(i > 0 ? "," : "").append(tasks.get(i));
            return b.append("]}").toString();
        };
        java.util.function.Supplier<Map<String, Object>> status = () -> {
            Object r = Wire.call("scanner.audit-status", ids.get());
            return r instanceof Map<?, ?> m ? (Map<String, Object>) m : Map.of();
        };
        final String auditMode = mode;
        java.util.function.Function<Object[], Object> add = a -> {
            HttpRequest q;
            HttpResponse r = null;
            List<burp.api.montoya.core.Range> ranges = null;
            // Burp 2026.7.1's argument checks (burp.Zbp8, burp.Zhsw).
            if (a[0] == null) throw new IllegalArgumentException("HttpRequest cannot be null");
            if (a[0] instanceof HttpRequestResponse rr) { q = rr.request(); r = rr.response(); }
            else { q = (HttpRequest) a[0]; if (a.length > 1) ranges = (List<burp.api.montoya.core.Range>) a[1]; }
            if (q.httpService() == null) throw new IllegalArgumentException("HttpRequest must have an HttpService.");
            String m = msg(q, r);
            StringBuilder extra = new StringBuilder(",\"mode\":" + Wire.Json.esc(auditMode));
            if (ranges != null && !ranges.isEmpty()) {
                extra.append(",\"ranges\":[");
                for (int i = 0; i < ranges.size(); i++)
                    extra.append(i > 0 ? "," : "").append('[').append(ranges.get(i).startIndexInclusive())
                            .append(',').append(ranges.get(i).endIndexExclusive()).append(']');
                extra.append(']');
            }
            Object id = Wire.call("scanner.audit-add", m.substring(0, m.length() - 1) + extra + "}");
            tasks.add((long) Wire.num(id));
            return null;
        };
        return Api.obj()
                .on("addRequest", add::apply)
                .on("addRequestResponse", a -> {
                    if (a[0] == null) throw new IllegalArgumentException("HttpRequestResponse cannot be null");
                    return add.apply(a);
                })
                // As in Burp: requests the audit sent (none for a passive one).
                .on("requestCount", a -> (int) Wire.num(status.get().get("sent")))
                .on("errorCount", a -> (int) Wire.num(status.get().get("errors")))
                .on("insertionPointCount", a -> (int) Wire.num(status.get().get("count")))
                // Only what this audit's own tasks found (#1105), not every
                // issue on the hosts it audited.
                // The scanner's own findings, not what extension checks
                // reported; none throws, as Burp's does (burp.Zbp8:
                // "Currently unsupported.").
                .on("issues", a -> {
                    List<AuditIssue> found = tasks.isEmpty() ? List.of()
                            : issues(ids.get().replace("{\"ids\":", "{\"builtin\":true,\"tasks\":"));
                    if (found.isEmpty()) throw new UnsupportedOperationException("Currently unsupported.");
                    return java.util.Collections.unmodifiableList(found);
                })
                // Each item's state ("waiting", "scanning", "finished"),
                // joined, as Burp's statusMessage() does.
                .on("statusMessage", a -> {
                    if (tasks.isEmpty()) return "";
                    Object states = status.get().get("states");
                    java.util.Set<String> seen = new java.util.LinkedHashSet<>();
                    if (states instanceof List<?> l) for (Object s : l) seen.add(String.valueOf(s));
                    return String.join(",", seen);
                })
                .on("delete", a -> { Object r = Wire.call("scanner.audit-delete", ids.get()); tasks.clear(); return r; })
                .text("Audit")
                .as(burp.api.montoya.scanner.audit.Audit.class);
    }

    /** Scanner.startCrawl: WebProbe crawls the seed URLs in the background
     *  (crawl only, no audit) and adds what it finds to the site map.
     *  requestCount is the requests it sent, errorCount those that got no
     *  response; delete stops the crawl and forgets it. */
    @SuppressWarnings("unchecked")
    static Object startCrawl(burp.api.montoya.scanner.CrawlConfiguration cfg) {
        StringBuilder urls = new StringBuilder("{\"urls\":[");
        List<String> seeds = cfg.seedUrls();
        for (int i = 0; i < seeds.size(); i++) urls.append(i > 0 ? "," : "").append(Wire.Json.esc(seeds.get(i)));
        long id = (long) Wire.num(Wire.call("scanner.start-crawl", urls.append("]}").toString()));
        String key = "{\"id\":" + id + "}";
        java.util.function.Supplier<Map<String, Object>> status = () -> {
            Object r = Wire.call("scanner.crawl-status", key);
            return r instanceof Map<?, ?> m ? (Map<String, Object>) m : Map.of();
        };
        return Api.obj()
                .on("requestCount", a -> (int) Wire.num(status.get().get("sent")))
                .on("errorCount", a -> (int) Wire.num(status.get().get("errors")))
                .on("statusMessage", a -> {
                    Map<String, Object> s = status.get();
                    if (Boolean.TRUE.equals(s.get("deleted"))) return "Deleted";
                    return Boolean.TRUE.equals(s.get("done")) ? "Crawl finished" : "Crawling";
                })
                .on("delete", a -> Wire.call("scanner.crawl-delete", key))
                .text("Crawl " + id)
                .as(burp.api.montoya.scanner.Crawl.class);
    }

    private static String xmlText(String s) {
        return s == null ? "" : s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }

    /** CDATA cannot hold "]]>"; it is split across two sections. */
    private static String cdata(String s) {
        return "<![CDATA[" + (s == null ? "" : s.replace("]]>", "]]]]><![CDATA[>")) + "]]>";
    }

    /** The exchanges an issue carries; none for an issue built without any. */
    private static List<HttpRequestResponse> exchanges(AuditIssue i) {
        List<HttpRequestResponse> l = i.requestResponses();
        return l == null ? List.of() : l;
    }

    private static String label(Object level) {
        String name = String.valueOf(level).toLowerCase(java.util.Locale.ROOT).replace('_', ' ');
        return name.isEmpty() ? name : Character.toUpperCase(name.charAt(0)) + name.substring(1);
    }

    /** Scanner.generateReport: the given issues as a report file. XML uses
     *  the element names of Burp's issue export (serialNumber, name, host,
     *  path, severity, confidence, issueDetail, remediationDetail) so tools
     *  that read one read the other; HTML is one section per issue. The
     *  sidecar writes it itself, so it works wherever extensions run.
     *  Each issue's requests and responses are included: XML as
     *  requestresponse elements (base64, as in Burp's DTD, which
     *  app/report/src/report.rs carries), HTML as escaped request and
     *  response blocks. */
    static void report(List<AuditIssue> issues, String format, java.nio.file.Path path) {
        if (issues == null || path == null) throw new IllegalArgumentException("generateReport needs issues and a path");
        StringBuilder b = new StringBuilder();
        boolean xml = "XML".equals(format);
        if (xml) b.append("<?xml version=\"1.0\"?>\r\n<issues burpVersion=\"WebProbe\" exportTime=\"").append(xmlText(new java.util.Date().toString())).append("\">\r\n");
        else b.append("<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>Scan report</title></head><body>\n<h1>Scan report</h1>\n<p>").append(issues.size()).append(" issue(s)</p>\n");
        int serial = 0;
        for (AuditIssue i : issues) {
            serial++;
            String base = i.baseUrl() == null ? "" : i.baseUrl();
            String origin = base, pathPart = "/";
            int scheme = base.indexOf("://");
            int slash = scheme < 0 ? -1 : base.indexOf('/', scheme + 3);
            if (slash >= 0) { origin = base.substring(0, slash); pathPart = base.substring(slash); }
            if (xml) {
                b.append("  <issue>\r\n    <serialNumber>").append(serial).append("</serialNumber>\r\n")
                 .append("    <name>").append(cdata(i.name())).append("</name>\r\n")
                 .append("    <host ip=\"\">").append(xmlText(origin)).append("</host>\r\n")
                 .append("    <path>").append(cdata(pathPart)).append("</path>\r\n")
                 .append("    <location>").append(cdata(pathPart)).append("</location>\r\n")
                 .append("    <severity>").append(xmlText(label(i.severity()))).append("</severity>\r\n")
                 .append("    <confidence>").append(xmlText(label(i.confidence()))).append("</confidence>\r\n");
                if (i.detail() != null && !i.detail().isEmpty()) b.append("    <issueDetail>").append(cdata(i.detail())).append("</issueDetail>\r\n");
                if (i.remediation() != null && !i.remediation().isEmpty()) b.append("    <remediationDetail>").append(cdata(i.remediation())).append("</remediationDetail>\r\n");
                for (HttpRequestResponse rr : exchanges(i)) {
                    b.append("    <requestresponse>\r\n");
                    if (rr.request() != null) b.append("      <request method=\"").append(xmlText(String.valueOf(rr.request().method()))).append("\" base64=\"true\">")
                            .append(cdata(java.util.Base64.getEncoder().encodeToString(rr.request().toByteArray().getBytes()))).append("</request>\r\n");
                    if (rr.response() != null) b.append("      <response base64=\"true\">")
                            .append(cdata(java.util.Base64.getEncoder().encodeToString(rr.response().toByteArray().getBytes()))).append("</response>\r\n");
                    b.append("      <responseRedirected>false</responseRedirected>\r\n    </requestresponse>\r\n");
                }
                b.append("  </issue>\r\n");
            } else {
                // Detail and remediation are the HTML an issue carries, as in Burp's report.
                b.append("<h2>").append(serial).append(". ").append(xmlText(i.name())).append("</h2>\n<table>")
                 .append("<tr><td>Severity</td><td>").append(xmlText(label(i.severity()))).append("</td></tr>")
                 .append("<tr><td>Confidence</td><td>").append(xmlText(label(i.confidence()))).append("</td></tr>")
                 .append("<tr><td>Host</td><td>").append(xmlText(origin)).append("</td></tr>")
                 .append("<tr><td>Path</td><td>").append(xmlText(pathPart)).append("</td></tr></table>\n");
                if (i.detail() != null && !i.detail().isEmpty()) b.append("<h3>Issue detail</h3>\n<div>").append(i.detail()).append("</div>\n");
                if (i.remediation() != null && !i.remediation().isEmpty()) b.append("<h3>Remediation detail</h3>\n<div>").append(i.remediation()).append("</div>\n");
                for (HttpRequestResponse rr : exchanges(i)) {
                    if (rr.request() != null) b.append("<h3>Request</h3>\n<pre>").append(xmlText(rr.request().toString())).append("</pre>\n");
                    if (rr.response() != null) b.append("<h3>Response</h3>\n<pre>").append(xmlText(rr.response().toString())).append("</pre>\n");
                }
            }
        }
        b.append(xml ? "</issues>\r\n" : "</body></html>\n");
        try { java.nio.file.Files.writeString(path, b.toString(), java.nio.charset.StandardCharsets.UTF_8); }
        catch (java.io.IOException e) { throw new java.io.UncheckedIOException(e); }
    }

    static final List<burp.api.montoya.scanner.audit.AuditIssueHandler> ISSUE_HANDLERS = new CopyOnWriteArrayList<>();
    /** Runs the issue handlers, one issue after the other. */
    private static final java.util.concurrent.ExecutorService ISSUE_NEWS =
            java.util.concurrent.Executors.newSingleThreadExecutor(r -> MontoyaBridge.daemon(r, "audit-issues"));

    /** Issues came to WebProbe's list: the handlers registered by now are told
     *  of each (#1857). */
    @SuppressWarnings("unchecked")
    static void issuesAdded(List<Object> issues) {
        List<burp.api.montoya.scanner.audit.AuditIssueHandler> handlers = List.copyOf(ISSUE_HANDLERS);
        if (handlers.isEmpty()) return;
        for (Object o : issues) {
            AuditIssue i = readIssue((Map<String, Object>) o);
            ISSUE_NEWS.execute(() -> {
                for (var h : handlers) {
                    try { h.handleNewAuditIssue(i); }
                    catch (Throwable t) { Logs.error("audit issue handler failed: " + Logs.trace(t)); }
                }
            });
        }
    }

    static <T> Object reg(List<T> l, T item) {
        Object r = Bridge.register(l, item);
        Ui.pushState();
        return r;
    }

    static int activeCount() { return ACTIVE.size() + LEGACY.size(); }
    static int passiveCount() { return PASSIVE.size() + LEGACY.size(); }

    /** An issue of WebProbe's list; its messages are read when asked for. */
    @SuppressWarnings("unchecked")
    static AuditIssue readIssue(Map<String, Object> m) {
        String name = Wire.str(m, "name", ""), detail = Wire.str(m, "detail", ""), remediation = Wire.str(m, "remediation", ""), baseUrl = Wire.str(m, "baseUrl", "");
        AuditIssueSeverity sev = severity(Wire.str(m, "severity", "info"));
        AuditIssueConfidence conf = confidence(Wire.str(m, "confidence", "Firm"));
        List<HttpRequestResponse> rrs = new ArrayList<>();
        boolean[] read = { false };
        return Api.obj()
                .on("name", a -> name).on("detail", a -> detail).on("remediation", a -> remediation).on("baseUrl", a -> baseUrl)
                .on("httpService", a -> Messages.service(Messages.svcFromUrl(baseUrl)))
                .on("severity", a -> sev).on("confidence", a -> conf)
                .on("definition", a -> issueDefinition(name, null, null, sev, (int) Wire.num(m.get("type"))))
                .on("requestResponses", a -> {
                    synchronized (rrs) {
                        if (!read[0]) for (Object o : (List<?>) Wire.call("scanner.issue-messages", "{\"id\":" + (long) Wire.num(m.get("id")) + "}")) rrs.add(Ui.pair((Map<String, Object>) o));
                        read[0] = true;
                    }
                    return java.util.Collections.unmodifiableList(rrs);
                })
                .on("collaboratorInteractions", a -> List.of())
                .text(name + " @ " + baseUrl)
                .as(AuditIssue.class);
    }

    @SuppressWarnings("unchecked")
    /** Burp's type index for issues an extension makes (Zcot.EXTENSION_GENERATED). */
    static final int EXTENSION_GENERATED_TYPE = 0x08000000;

    /** AuditIssue.auditIssue(...) as burp.Zpwe: fields kept as given, the
     *  service parsed from the base URL (a bad URL throws), and a definition
     *  of the extension-generated type. */
    @SuppressWarnings("unchecked")
    static AuditIssue issueFromFactory(Object[] a, boolean varargs) {
        String name = (String) a[0], detail = (String) a[1], remediation = (String) a[2], baseUrl = (String) a[3];
        AuditIssueSeverity sev = (AuditIssueSeverity) a[4];
        AuditIssueConfidence conf = (AuditIssueConfidence) a[5];
        // The array overload wraps the array (Arrays.asList: a null array
        // throws, null items stay); the list overload keeps the caller's list,
        // null included, as burp.Zpwe does.
        List<HttpRequestResponse> rrs = varargs ? java.util.Arrays.asList((HttpRequestResponse[]) a[9]) : (List<HttpRequestResponse>) a[9];
        burp.api.montoya.scanner.audit.issues.AuditIssueDefinition def = issueDefinition(name, (String) a[6], (String) a[7], (AuditIssueSeverity) a[8], EXTENSION_GENERATED_TYPE);
        if (baseUrl == null || !baseUrl.contains("://")) throw new IllegalArgumentException(baseUrl + " is invalid");
        HttpService svc = Messages.service(Messages.svcFromUrl(baseUrl));
        List<burp.api.montoya.collaborator.Interaction> none = java.util.Collections.emptyList();
        Object[] key = { def, name, detail, remediation, svc, baseUrl, sev, conf, rrs, none };
        return Api.obj()
                .on("name", x -> name).on("detail", x -> detail).on("remediation", x -> remediation)
                .on("httpService", x -> svc).on("baseUrl", x -> baseUrl)
                .on("severity", x -> sev).on("confidence", x -> conf)
                .on("requestResponses", x -> rrs).on("collaboratorInteractions", x -> none)
                .on("definition", x -> def)
                .state(key)
                .on("equals", x -> x[0] != null && Api.stateOf(x[0]) instanceof Object[] k && k.length == 10 && x[0] instanceof AuditIssue
                        && java.util.Arrays.equals(k, key))
                .on("hashCode", x -> java.util.Arrays.hashCode(key))
                .on("toString", 0, x -> "AuditIssue{definition=" + def + ", name='" + name + "', detail='" + detail + "', remediation='" + remediation
                        + "', httpService=" + svc + ", baseUrl='" + baseUrl + "', severity=" + sev + ", confidence=" + conf
                        + ", requestResponses=" + rrs + ", collaboratorInteractions=" + none + "}")
                .as(AuditIssue.class);
    }

    /** burp.Zeko. */
    static burp.api.montoya.scanner.audit.issues.AuditIssueDefinition issueDefinition(String name, String background, String remediation, AuditIssueSeverity sev, int type) {
        Object[] key = { name, background, remediation, sev, type };
        return Api.obj()
                .on("name", x -> name).on("background", x -> background).on("remediation", x -> remediation)
                .on("typicalSeverity", x -> sev).on("typeIndex", x -> type)
                .state(key)
                .on("equals", x -> x[0] != null && Api.stateOf(x[0]) instanceof Object[] k && k.length == 5
                        && x[0] instanceof burp.api.montoya.scanner.audit.issues.AuditIssueDefinition && java.util.Arrays.equals(k, key))
                .on("hashCode", x -> java.util.Objects.hash(name, background, remediation, sev, type))
                .on("toString", 0, x -> "AuditIssueDefinition{name='" + name + "', background='" + background + "', remediation='" + remediation
                        + "', severity=" + sev + ", typeIndex=" + type + "}")
                .as(burp.api.montoya.scanner.audit.issues.AuditIssueDefinition.class);
    }

    /** The markers of one side of an issue's message, which WebProbe
     *  highlights in it; nothing when there are none. */
    private static String marks(String side, List<burp.api.montoya.core.Marker> l) {
        return l == null || l.isEmpty() ? "" : ",\"" + side + "Marks\":" + l.stream().map(burp.api.montoya.core.Marker::range)
                .map(r -> "[" + r.startIndexInclusive() + "," + r.endIndexExclusive() + "]").toList();
    }

    static String issueJson(AuditIssue i) {
        StringBuilder b = new StringBuilder("{\"name\":").append(Wire.Json.esc(i.name()))
                .append(",\"detail\":").append(Wire.Json.esc(i.detail() == null ? "" : i.detail()))
                .append(",\"remediation\":").append(Wire.Json.esc(i.remediation() == null ? "" : i.remediation()))
                .append(",\"baseUrl\":").append(Wire.Json.esc(i.baseUrl() == null ? "" : i.baseUrl()))
                .append(",\"severity\":").append(Wire.Json.esc(String.valueOf(i.severity())))
                .append(",\"confidence\":").append(Wire.Json.esc(String.valueOf(i.confidence())))
                .append(",\"evidence\":[");
        List<HttpRequestResponse> rrs = i.requestResponses() == null ? List.of() : i.requestResponses();
        // Burp keeps the extension's list as given, so it may hold nulls or
        // pairs without a request; those carry no evidence to send.
        boolean firstRr = true;
        for (HttpRequestResponse rr : rrs) {
            if (rr == null || rr.request() == null) continue;
            String m = msg(rr.request(), rr.response());
            b.append(firstRr ? "" : ",").append(m, 0, m.length() - 1).append(marks("request", rr.requestMarkers())).append(marks("response", rr.responseMarkers())).append('}');
            firstRr = false;
        }
        return b.append("]}").toString();
    }

    /** The Http a scan check gets: its requests go through the running
     *  scan's send path (stop, pause, progress, stored-input detection).
     *  `scan` is the scan-active message's id, which WebProbe routes the
     *  call by (held here, not per thread: a check may send from its own
     *  threads). */
    static burp.api.montoya.http.Http scanHttp(int scan) {
        return Api.obj()
                .on("sendRequest", a -> {
                    HttpRequest q = (HttpRequest) a[0];
                    Object r = Wire.call("scan-send", msg(q, null), scan);
                    HttpResponse resp = r instanceof String s && !s.isEmpty() ? (HttpResponse) Messages.response(Wire.unb64(s), null, HttpResponse.class) : null;
                    return Messages.requestResponse(q, resp, Messages.annotations("", HighlightColor.NONE));
                })
                .as(burp.api.montoya.http.Http.class);
    }

    /** One of WebProbe's insertion points: payloads are placed (and
     *  encoded) by WebProbe. */
    static AuditInsertionPoint hostPoint(int scan, int index, String name, String base, String type, HttpService svc) {
        var kind = pointType(type);
        java.util.function.Function<ByteArray, byte[]> build = p ->
                Wire.unb64(String.valueOf(Wire.call("scan-build", "{\"point\":" + index + ",\"payload\":" + Wire.Json.esc(Wire.b64(p.getBytes())) + "}", scan)));
        return Api.obj()
                .on("name", a -> name)
                .on("baseValue", a -> base)
                .on("buildHttpRequestWithPayload", a -> Messages.request(build.apply((ByteArray) a[0]), Messages.svcOf(svc), null, HttpRequest.class))
                // Where the payload sits in the request it builds, as Burp's
                // (golden montoya-scanner: [12, 14] for "ZZ" in GET /scan?a=ZZ):
                // the span that differs from the request built with an empty
                // payload, so earlier equal text is not taken for it and an
                // encoded payload still gets its span.
                .on("issueHighlights", a -> {
                    byte[] p = ((ByteArray) a[0]).getBytes();
                    if (p.length == 0) return List.of();
                    int[] s = Legacy.payloadSpan(build.apply((ByteArray) a[0]), build.apply(ByteArray.byteArray(new byte[0])));
                    return s[1] > s[0] ? List.of(Ui.range(s[0], s[1])) : List.of();
                })
                .on("type", a -> kind)
                .text(name)
                .as(AuditInsertionPoint.class);
    }

    /** The Montoya type WebProbe named for one of its points (#968);
     *  EXTENSION_PROVIDED when it named none or one this API lacks. */
    static burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPointType pointType(String type) {
        try {
            return burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPointType.valueOf(type);
        } catch (IllegalArgumentException | NullPointerException e) {
            return burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPointType.EXTENSION_PROVIDED;
        }
    }

    /** AuditInsertionPoint.auditInsertionPoint(name, request, start, end). */
    static AuditInsertionPoint rangePoint(String name, HttpRequest req, int start, int end) {
        byte[] raw = Messages.rawOf(req);
        String base = new String(raw, start, end - start, Messages.L1);
        return Api.obj()
                .on("name", a -> name)
                .on("baseValue", a -> base)
                .on("buildHttpRequestWithPayload", a -> {
                    byte[] p = ((ByteArray) a[0]).getBytes();
                    byte[] out = new byte[raw.length - (end - start) + p.length];
                    System.arraycopy(raw, 0, out, 0, start);
                    System.arraycopy(p, 0, out, start, p.length);
                    System.arraycopy(raw, end, out, start + p.length, raw.length - end);
                    return Messages.request(out, Messages.svcOf(req.httpService()), null, HttpRequest.class);
                })
                // Burp highlights the point's own span, whatever the payload
                // (golden montoya-scanner: [5, 9] for a 2-byte payload).
                .on("issueHighlights", a -> List.of(Ui.range(start, end)))
                .on("type", a -> burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPointType.EXTENSION_PROVIDED)
                .as(AuditInsertionPoint.class);
    }

    /** Issues each Montoya check has reported, by origin, URL path and name,
     *  for consolidation (bounded per check). */
    static final Map<Object, Map<String, List<AuditIssue>>> REPORTED = new java.util.IdentityHashMap<>();

    /** Another project is open (#1854): its issue list has none of the issues
     *  the checks reported so far, and no audit has reached a host in it. */
    static void projectOpened() {
        synchronized (REPORTED) { REPORTED.clear(); }
        HOSTS_AUDITED.clear();
        Legacy.MEMORIES.forEach(Legacy.Memory::clear);
    }

    /** Issues were deleted in WebProbe, each as [url, name, "host:port:tls"]
     *  (#1854): the checks may report them again. */
    static void issuesRemoved(List<List<String>> issues) {
        for (List<String> i : issues) {
            String path = Legacy.urlPath(i.get(0)), name = i.get(1);
            synchronized (REPORTED) { REPORTED.values().forEach(seen -> seen.remove(path + "\n" + name)); }
            HOSTS_AUDITED.remove(i.get(2));
            try { Legacy.MEMORIES.forEach(m -> m.forget(path, name)); }
            catch (RuntimeException e) { Logs.error("[bridge] a deleted issue may not be reported again: " + Logs.trace(e)); }
        }
    }

    /** A Montoya check's issues, consolidated as Burp does (burp.Zwf_ over
     *  ExtensionPassiveScanCheckAdapter / ExtensionActiveScanCheckAdapter):
     *  a new issue at the same origin and URL path as one this check already
     *  reported is passed to consolidateIssues(new, existing) for each such
     *  issue. KEEP_EXISTING drops it; KEEP_NEW reports it and makes it the
     *  one later issues are compared with (a reported issue cannot be taken
     *  back); KEEP_BOTH reports it. A failing call keeps both. */
    private static void collect(Object check, java.util.function.BinaryOperator<Object> consolidate, AuditResult r, List<String> out) {
        if (r == null || r.auditIssues() == null) return;
        synchronized (REPORTED) {
            Map<String, List<AuditIssue>> seen = REPORTED.computeIfAbsent(check, k -> new java.util.HashMap<>());
            for (AuditIssue i : r.auditIssues()) {
                if (i == null) continue;
                String key = consolidationKey(i);
                List<AuditIssue> existing = seen.computeIfAbsent(key, k -> new ArrayList<>());
                boolean drop = false;
                List<AuditIssue> replaced = new ArrayList<>();
                for (AuditIssue e : List.copyOf(existing)) {
                    Object action;
                    try { action = consolidate.apply(i, e); }
                    catch (Throwable t) { Logs.error("[bridge] consolidateIssues failed; both issues are kept: " + Logs.trace(t)); action = null; }
                    if (action == burp.api.montoya.scanner.ConsolidationAction.KEEP_EXISTING) { drop = true; break; }
                    if (action == burp.api.montoya.scanner.ConsolidationAction.KEEP_NEW) replaced.add(e);
                }
                if (drop) continue;
                existing.removeAll(replaced);
                if (existing.size() < 64) existing.add(i);
                out.add(issueJson(i));
            }
        }
    }

    static String consolidationKey(AuditIssue i) {
        return Legacy.urlPath(i.baseUrl()) + "\n" + i.name();
    }

    /** All or nothing (#1100 review): an issue that cannot be serialized leaves
     *  the reply, and what a legacy check remembers, as they were. */
    private static void collect(AuditResult r, List<String> out) {
        if (r == null || r.auditIssues() == null) return;
        out.addAll(r.auditIssues().stream().map(Engine::issueJson).toList());
    }

    private static List<AuditInsertionPoint> provided(HttpRequestResponse base) {
        List<AuditInsertionPoint> out = new ArrayList<>();
        for (AuditInsertionPointProvider p : POINT_PROVIDERS) {
            try { List<AuditInsertionPoint> more = p.provideInsertionPoints(base); if (more != null) for (var x : more) if (x != null) out.add(x); }
            catch (Throwable t) { Logs.error("[bridge] insertion point provider failed: " + Logs.trace(t)); }
        }
        return out;
    }

    /** The extension's points that WebProbe's own checks are using, by the
     *  id of the message that asked for them. A long crawl and audit holds on
     *  to its points, so only the latest are kept. Used on the lane "points". */
    static final Map<Integer, List<AuditInsertionPoint>> SCAN_POINTS = new java.util.LinkedHashMap<>() {
        @Override protected boolean removeEldestEntry(Map.Entry<Integer, List<AuditInsertionPoint>> e) { return size() > 4096; }
    };

    /** What the provider gave for a request, until the extension's own checks
     *  run on it: Burp asks a provider once for each audited request. */
    private record Given(String request, List<AuditInsertionPoint> points) {}
    private static final java.util.ArrayDeque<Given> GIVEN = new java.util.ArrayDeque<>();

    private static String requestKey(Map<String, Object> m) {
        return m.get("secure") + " " + m.get("host") + " " + m.get("port") + " " + m.get("request");
    }

    private static List<AuditInsertionPoint> given(Map<String, Object> m, HttpRequestResponse base) {
        String key = requestKey(m);
        synchronized (GIVEN) {
            for (var i = GIVEN.descendingIterator(); i.hasNext(); ) {
                Given g = i.next();
                if (g.request().equals(key)) { i.remove(); return g.points(); }
            }
        }
        return provided(base);
    }

    static String points(int id, Map<String, Object> m) {
        List<AuditInsertionPoint> points = new ArrayList<>();
        List<String> said = new ArrayList<>();
        List<AuditInsertionPoint> all = provided(Ui.pair(m));
        if (!ACTIVE.isEmpty() || !LEGACY.isEmpty()) synchronized (GIVEN) {
            GIVEN.addLast(new Given(requestKey(m), all));
            if (GIVEN.size() > 256) GIVEN.removeFirst();
        }
        for (AuditInsertionPoint p : all) {
            try {
                String base = p.baseValue();
                said.add("{\"name\":" + Wire.Json.esc(String.valueOf(p.name())) + ",\"base\":" + Wire.Json.esc(base == null ? "" : base) + "}");
                points.add(p);
            } catch (Throwable t) { Logs.error("[bridge] an insertion point is left out: " + Logs.trace(t)); }
        }
        if (!points.isEmpty()) SCAN_POINTS.put(id, points);
        return "{\"id\":" + id + ",\"points\":" + said + "}";
    }

    static String buildPoint(int id, Map<String, Object> m) {
        AuditInsertionPoint p = SCAN_POINTS.get((int) Wire.num(m.get("set"))).get((int) Wire.num(m.get("point")));
        byte[] built = Messages.rawOf(p.buildHttpRequestWithPayload(ByteArray.byteArray(Wire.unb64(Wire.str(m, "payload", "")))));
        return "{\"id\":" + id + ",\"request\":" + Wire.Json.esc(Wire.b64(built)) + "}";
    }

    /** WebProbe's active scan reached the extension checks for one request. */
    @SuppressWarnings("unchecked")
    static String scanActive(int id, Map<String, Object> m) {
        HttpRequestResponse base = Ui.pair(m);
        List<AuditInsertionPoint> points = new ArrayList<>();
        Object ps = m.get("points");
        if (ps instanceof List<?> l) {
            int k = 0;
            for (Object o : l) {
                Map<String, Object> p = (Map<String, Object>) o;
                points.add(hostPoint(id, k++, Wire.str(p, "name", ""), Wire.str(p, "base", ""), Wire.str(p, "type", ""), base.request().httpService()));
            }
        }
        points.addAll(given(m, base));
        List<String> issues = new ArrayList<>();
        burp.api.montoya.http.Http http = scanHttp(id);
        AuditInsertionPoint whole = points.isEmpty() ? null : points.get(0);
        boolean firstForHost = firstForHost(base);
        for (Active a : ACTIVE) {
            if (a.type() == ScanCheckType.PER_HOST && !firstForHost) continue;
            try {
                java.util.function.BinaryOperator<Object> cons = (n, e) -> a.check().consolidateIssues((AuditIssue) n, (AuditIssue) e);
                if (a.type() == ScanCheckType.PER_INSERTION_POINT) { for (AuditInsertionPoint p : points) collect(a.check(), cons, a.check().doCheck(base, p, http), issues); }
                else if (whole != null) collect(a.check(), cons, a.check().doCheck(base, whole, http), issues);
            } catch (Throwable t) { Logs.error("[bridge] active scan check " + a.check().checkName() + " failed: " + Logs.trace(t)); }
        }
        for (ScanCheck c : LEGACY) {
            // A legacy check's issues count as reported once they are in the
            // reply (#962).
            try { for (AuditInsertionPoint p : points) { collect(c.activeAudit(base, p), issues); Legacy.delivered(id); } }
            catch (Throwable t) { Legacy.undelivered(); Logs.error("[bridge] scan check failed: " + Logs.trace(t)); }
        }
        return "{\"id\":" + id + ",\"issues\":[" + String.join(",", issues) + "]}";
    }

    static String scanPassive(int id, Map<String, Object> m) {
        HttpRequestResponse base = Ui.pair(m);
        List<String> issues = new ArrayList<>();
        boolean firstForHost = firstForHost(base);
        for (Passive c : PASSIVE) {
            if (c.type() == ScanCheckType.PER_HOST && !firstForHost) continue;
            try { collect(c.check(), (n, e) -> c.check().consolidateIssues((AuditIssue) n, (AuditIssue) e), c.check().doCheck(base), issues); }
            catch (Throwable t) { Logs.error("[bridge] passive scan check " + c.check().checkName() + " failed: " + Logs.trace(t)); }
        }
        for (ScanCheck c : LEGACY) {
            try { collect(c.passiveAudit(base), issues); Legacy.delivered(id); }
            catch (Throwable t) { Legacy.undelivered(); Logs.error("[bridge] scan check failed: " + Logs.trace(t)); }
        }
        return "{\"id\":" + id + ",\"issues\":[" + String.join(",", issues) + "]}";
    }

    // ------------------------------------------------------------ collaborator()

    /** Payload ids per client secret key made in this JVM. The project's
     *  extension data has them too, for a client that is restored later;
     *  these stay when another project is opened. */
    static final Map<String, List<String>> CLIENT_IDS = new java.util.concurrent.ConcurrentHashMap<>();

    /** The server a client's payloads point to, "" when it made none. */
    private static String serverOf(String key) {
        return Persist.savedCollaborator("String", key) instanceof String s ? s : "";
    }

    static burp.api.montoya.collaborator.Collaborator collaborator() {
        return Api.obj()
                .on("createClient", a -> client(java.util.UUID.randomUUID().toString()))
                .on("restoreClient", a -> client(String.valueOf(a[0])))
                .on("defaultPayloadGenerator", a -> {
                    Api.Obj o = Api.obj();
                    o.on("generatePayload", x -> payload(null, x));
                    return o.as(burp.api.montoya.collaborator.CollaboratorPayloadGenerator.class);
                })
                .as(burp.api.montoya.collaborator.Collaborator.class);
    }

    static Object server(String domain) {
        return Api.obj().on("address", a -> domain).on("isLiteralAddress", a -> domain.matches("[0-9.]+")).text(domain)
                .as(burp.api.montoya.collaborator.CollaboratorServer.class);
    }

    @SuppressWarnings("unchecked")
    static Object payload(String key, Object[] a) {
        // generatePayload(customData, options...): the custom data travels
        // with the payload (the engine stores it by payload id) and comes
        // back on the payload and on interactions that payload produces.
        String customData = null;
        Object[] opts = a;
        if (a.length > 0 && a[0] instanceof String) {
            customData = (String) a[0];
            opts = java.util.Arrays.copyOfRange(a, 1, a.length);
        }
        Map<String, Object> r = (Map<String, Object>) Wire.call("collab.payload",
                customData == null ? null : "{\"customData\":" + Wire.Json.esc(customData) + "}");
        String id = Wire.str(r, "id", ""), full = Wire.str(r, "payload", ""), domain = Wire.str(r, "server", "");
        if (key != null) {
            CLIENT_IDS.computeIfAbsent(key, k -> new CopyOnWriteArrayList<>()).add(id);
            Persist.child(Persist.collaborator(), key).put("String", id, customData == null ? "" : customData);
            if (!domain.equals(serverOf(key))) Persist.collaborator().put("String", key, domain);
        }
        boolean bare = false;
        for (Object o : Messages.many(opts.length == 0 ? new Object[0] : new Object[] { opts[opts.length - 1] })) if (String.valueOf(o).equals("WITHOUT_SERVER_LOCATION")) bare = true;
        String text = bare ? full.split("\\.")[0] : full;
        java.util.Optional<Object> payloadServer = bare ? java.util.Optional.empty() : java.util.Optional.of(server(domain));
        String stored = Wire.str(r, "customData", "");
        java.util.Optional<Object> payloadCustomData = stored.isEmpty() ? java.util.Optional.empty() : java.util.Optional.of(stored);
        Object idObj = Api.obj().text(id).as(burp.api.montoya.collaborator.InteractionId.class);
        return Api.obj()
                .on("id", x -> idObj)
                .on("customData", x -> payloadCustomData)
                .on("server", x -> payloadServer)
                .text(text)
                .as(burp.api.montoya.collaborator.CollaboratorPayload.class);
    }

    static List<Object> interactions(String key) { return interactions(key, m -> true); }

    /** The interactions of a client's payloads that `want` accepts, by what
     *  WebProbe says of them ("id", and "token" for the payload's). */
    @SuppressWarnings("unchecked")
    static List<Object> interactions(String key, Predicate<Map<String, Object>> want) {
        List<Object> out = new ArrayList<>();
        StringBuilder arr = new StringBuilder("[");
        Persist.Store saved = Persist.savedCollaborator("ChildObject", key) instanceof Persist.Store s ? s : new Persist.Store();
        java.util.Set<String> ids = new java.util.LinkedHashSet<>(CLIENT_IDS.getOrDefault(key, List.of()));
        ids.addAll(saved.keys("String"));
        for (String id : ids) arr.append(arr.length() > 1 ? "," : "").append(Wire.Json.esc(id));
        Object r = Wire.call("collab.interactions", "{\"ids\":" + arr + "]}");
        if (r instanceof List<?> l) for (Object o : l) {
            Map<String, Object> m = (Map<String, Object>) o;
            if (!want.test(m)) continue;
            // WebProbe keeps a payload's custom data until it ends.
            if (saved.get("String", Wire.str(m, "token", "")) instanceof String custom) m.putIfAbsent("customData", custom);
            out.add(interaction(m));
        }
        return out;
    }

    static Object interaction(Map<String, Object> m) {
        String type = Wire.str(m, "type", "DNS");
        Object idObj = Api.obj().text(Wire.str(m, "token", "")).as(burp.api.montoya.collaborator.InteractionId.class);
        java.time.ZonedDateTime at = java.time.ZonedDateTime.ofInstant(java.time.Instant.ofEpochSecond((long) Wire.num(m.get("time"))), java.time.ZoneOffset.UTC);
        // "192.0.2.1:53", "[2001:db8::1]:53", or an address alone.
        String client = Wire.str(m, "client", "0.0.0.0");
        int colon = client.lastIndexOf(':');
        boolean withPort = client.contains("]:") || colon >= 0 && client.indexOf(':') == colon;
        String ip = (withPort ? client.substring(0, colon) : client).replaceAll("[\\[\\]]", "");
        int port = withPort && client.substring(colon + 1).matches("[0-9]{1,5}") ? Integer.parseInt(client.substring(colon + 1)) : 0;
        Object dns = !type.equals("DNS") ? null : Api.obj()
                .on("queryType", a -> dnsType((int) Wire.num(m.get("qtype"))))
                .on("query", a -> Messages.bytes(Wire.unb64(Wire.str(m, "query", ""))))
                .as(burp.api.montoya.collaborator.DnsDetails.class);
        Object http = !type.equals("HTTP") ? null : Api.obj()
                .on("protocol", a -> burp.api.montoya.http.HttpProtocol.HTTP)
                .on("requestResponse", a -> Messages.requestResponse((HttpRequest) Messages.request(Wire.unb64(Wire.str(m, "request", "")), new Messages.Svc("", 80, false), null, HttpRequest.class), null, Messages.annotations("", HighlightColor.NONE)))
                .as(burp.api.montoya.collaborator.HttpDetails.class);
        Object smtp = !type.equals("SMTP") ? null : Api.obj()
                .on("protocol", a -> burp.api.montoya.collaborator.SmtpProtocol.SMTP)
                .on("conversation", a -> Wire.str(m, "conversation", ""))
                .as(burp.api.montoya.collaborator.SmtpDetails.class);
        return Api.obj()
                .on("id", a -> idObj)
                .on("type", a -> burp.api.montoya.collaborator.InteractionType.valueOf(type))
                .on("timeStamp", a -> at)
                .on("clientIp", a -> java.net.InetAddress.getByName(ip))
                .on("clientPort", a -> port)
                .on("dnsDetails", a -> java.util.Optional.ofNullable(dns))
                .on("httpDetails", a -> java.util.Optional.ofNullable(http))
                .on("smtpDetails", a -> java.util.Optional.ofNullable(smtp))
                .on("customData", a -> {
                    String cd = Wire.str(m, "customData", "");
                    return cd.isEmpty() ? java.util.Optional.empty() : java.util.Optional.of(cd);
                })
                .as(burp.api.montoya.collaborator.Interaction.class);
    }

    static Object dnsType(int q) {
        String n = switch (q) { case 1 -> "A"; case 28 -> "AAAA"; case 5 -> "CNAME"; case 15 -> "MX"; case 16 -> "TXT"; case 2 -> "NS"; case 6 -> "SOA"; case 12 -> "PTR"; case 33 -> "SRV"; default -> "A"; };
        try { return Enum.valueOf(burp.api.montoya.collaborator.DnsQueryType.class, n); } catch (Exception e) { return burp.api.montoya.collaborator.DnsQueryType.values()[0]; }
    }

    static Object client(String key) {
        Object secret = Api.obj().text(key).as(burp.api.montoya.collaborator.SecretKey.class);
        return Api.obj()
                .on("generatePayload", a -> payload(key, a))
                .on("getAllInteractions", a -> interactions(key))
                .on("getInteractions", a -> {
                    List<Object> out = new ArrayList<>();
                    burp.api.montoya.collaborator.InteractionFilter f = (burp.api.montoya.collaborator.InteractionFilter) a[0];
                    var server = (burp.api.montoya.collaborator.CollaboratorServer) server(serverOf(key));
                    for (Object i : interactions(key)) if (f.matches(server, (burp.api.montoya.collaborator.Interaction) i)) out.add(i);
                    return out;
                })
                .on("server", a -> {
                    @SuppressWarnings("unchecked") Map<String, Object> r = (Map<String, Object>) Wire.call("collab.payload", null);
                    return server(Wire.str(r, "server", ""));
                })
                .on("getSecretKey", a -> secret)
                .as(burp.api.montoya.collaborator.CollaboratorClient.class);
    }
}
