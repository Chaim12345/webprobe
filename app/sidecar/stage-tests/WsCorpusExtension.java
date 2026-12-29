// Montoya WebSockets against Burp 2026.7.1 (#635): runs the golden corpus
// (qa/burp-captures-2026-12-09/montoya-websocket/WsCorpus.java, kept
// identical below but for the class name) and logs it as one "wscorpus"
// message. Compiled by the ext_host tests; the test serves a WebSocket echo
// server on 127.0.0.1:18778 (and over TLS on 18780) as wssrv.py does and
// starts the proxy listener
// the corpus sends through.

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Annotations;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.core.Registration;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.proxy.ProxyWebSocketMessage;
import burp.api.montoya.proxy.websocket.*;
import burp.api.montoya.websocket.*;
import burp.api.montoya.websocket.extension.*;
import java.io.*;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.function.Supplier;

public class WsCorpusExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("WebSocket corpus");
        // The test changes the scope once the extension is registered: before
        // that, the proxy does not ask its handlers.
        var registered = new java.util.concurrent.CountDownLatch(1);
        api.scope().registerScopeChangeHandler(change -> registered.countDown());
        new Thread(() -> {
            try { registered.await(60, java.util.concurrent.TimeUnit.SECONDS); }
            catch (InterruptedException e) { return; }
            // One message, lines joined by U+001E: the host keeps only an
            // extension's last 200 output lines.
            api.logging().logToError("wscorpus " + String.join("\u001e", WsCorpusRun.run(api)));
            api.logging().logToError("wscorpus end");
        }, "ws-corpus").start();
    }
}

/** Montoya WebSocket corpus (#635): a WebSocketCreatedHandler, proxy
 *  WebSocket creation and message handlers, and an extension-created
 *  WebSocket, against the echo server wssrv.py on 127.0.0.1:18778 (it
 *  answers a text message with "echo:" + text; 127.0.0.1:18780 is the same
 *  over TLS with a self-signed certificate, and /bad-accept answers the
 *  handshake with a wrong Sec-WebSocket-Accept). A raw client sends frames
 *  through the proxy listener read from the project options. Needs a live
 *  MontoyaApi with an empty project. Run inside Burp and through
 *  WebProbe's bridge; the outputs must match line for line. */
final class WsCorpusRun {
    static List<String> out;
    static final List<String> events = Collections.synchronizedList(new ArrayList<>());

    static void t(String name, Supplier<Object> f) {
        String r;
        try { Object v = f.get(); r = v == null ? "null" : String.valueOf(v); }
        catch (Throwable e) { r = e.getClass().getName() + ": " + e.getMessage(); }
        out.add("ws." + name + " = " + r.replace("\r", "\\r").replace("\n", "\\n"));
    }

    static void pause(int ms) { try { Thread.sleep(ms); } catch (InterruptedException e) { Thread.currentThread().interrupt(); } }

    /** Close events: which handlers heard the close. Burp calls them from
     *  more than one thread, so their order and repeats vary run to run. */
    static Set<String> closes() { return new TreeSet<>(drain()); }

    static List<String> drain() { pause(700); synchronized (events) { List<String> l = new ArrayList<>(events); events.clear(); return l; } }

    static int proxyPort(MontoyaApi api) {
        String json = api.burpSuite().exportProjectOptionsAsJson("proxy.request_listeners");
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("\"listener_port\"\\s*:\\s*(\\d+)").matcher(json);
        return m.find() ? Integer.parseInt(m.group(1)) : -1;
    }

    /** A raw WebSocket client through the proxy listener. */
    static final class Client implements Closeable {
        final Socket s;
        final InputStream in;
        final OutputStream o;
        final String status;
        Client(int port, String path) throws IOException {
            s = new Socket("127.0.0.1", port);
            s.setSoTimeout(3000);
            in = s.getInputStream();
            o = s.getOutputStream();
            String req = "GET http://127.0.0.1:18778" + path + " HTTP/1.1\r\nHost: 127.0.0.1:18778\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                + "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
            o.write(req.getBytes(StandardCharsets.ISO_8859_1));
            o.flush();
            StringBuilder h = new StringBuilder();
            while (!h.toString().endsWith("\r\n\r\n")) {
                int b = in.read();
                if (b < 0) break;
                h.append((char) b);
            }
            status = h.toString().split("\r\n")[0];
        }
        void send(int op, byte[] data) throws IOException {
            ByteArrayOutputStream f = new ByteArrayOutputStream();
            f.write(0x80 | op);
            f.write(0x80 | data.length);
            byte[] mask = { 1, 2, 3, 4 };
            f.write(mask);
            for (int i = 0; i < data.length; i++) f.write(data[i] ^ mask[i % 4]);
            o.write(f.toByteArray());
            o.flush();
        }
        /** The next frame as "op:payload", or "timeout". */
        String read() {
            try {
                int b0 = in.read(), b1 = in.read();
                if (b0 < 0 || b1 < 0) return "closed";
                int n = b1 & 127;
                if (n == 126) n = (in.read() << 8) | in.read();
                byte[] d = in.readNBytes(n);
                return (b0 & 15) + ":" + show(d);
            } catch (java.net.SocketTimeoutException e) {
                return "timeout";
            } catch (IOException e) {
                return "io " + e.getClass().getSimpleName();
            }
        }
        public void close() throws IOException { s.close(); }
    }

    /** Text when every byte is printable ASCII, else "hex:" and the bytes. */
    static String show(byte[] d) {
        boolean text = true;
        for (byte b : d) if (b < 0x20 || b > 0x7e) text = false;
        if (text) return new String(d, StandardCharsets.ISO_8859_1);
        StringBuilder h = new StringBuilder("hex:");
        for (byte b : d) h.append(String.format("%02x", b & 0xff));
        return h.toString();
    }

    static String ann(Annotations a) { return a == null ? "none" : a.notes() + "/" + a.highlightColor(); }

    public static List<String> run(MontoyaApi api) {
        out = new ArrayList<>();
        Registration created = api.websockets().registerWebSocketCreatedHandler(c -> {
            events.add("created " + c.toolSource().toolType() + " " + c.upgradeRequest().path());
            c.webSocket().registerMessageHandler(new MessageHandler() {
                public TextMessageAction handleTextMessage(TextMessage m) {
                    events.add("ws.text " + m.direction() + " " + m.payload());
                    if (m.payload().equals("drop-me")) return TextMessageAction.drop();
                    if (m.payload().equals("edit-me")) return TextMessageAction.continueWith("edited");
                    return TextMessageAction.continueWith(m);
                }
                public BinaryMessageAction handleBinaryMessage(BinaryMessage m) {
                    events.add("ws.binary " + m.direction() + " " + m.payload().length());
                    return BinaryMessageAction.continueWith(m);
                }
                public void onClose() { events.add("ws.close"); }
            });
        });
        Registration pcreated = api.proxy().registerWebSocketCreationHandler(c -> {
            events.add("proxy.created " + c.upgradeRequest().path());
            c.proxyWebSocket().registerProxyMessageHandler(new ProxyMessageHandler() {
                public TextMessageReceivedAction handleTextMessageReceived(InterceptedTextMessage m) {
                    events.add("proxy.recv " + m.direction() + " " + m.payload() + " ann=" + ann(m.annotations()));
                    if (m.payload().equals("pdrop")) return TextMessageReceivedAction.drop();
                    if (m.payload().equals("pedit")) return TextMessageReceivedAction.continueWith("pedited");
                    if (m.payload().equals("pnote")) { m.annotations().setNotes("ws-note"); m.annotations().setHighlightColor(HighlightColor.CYAN); }
                    return TextMessageReceivedAction.continueWith(m);
                }
                public TextMessageToBeSentAction handleTextMessageToBeSent(InterceptedTextMessage m) {
                    events.add("proxy.send " + m.direction() + " " + m.payload() + " ann=" + ann(m.annotations()));
                    return TextMessageToBeSentAction.continueWith(m);
                }
                public BinaryMessageReceivedAction handleBinaryMessageReceived(InterceptedBinaryMessage m) {
                    events.add("proxy.recv.binary " + m.direction() + " " + m.payload().length());
                    return BinaryMessageReceivedAction.continueWith(m);
                }
                public BinaryMessageToBeSentAction handleBinaryMessageToBeSent(InterceptedBinaryMessage m) {
                    events.add("proxy.send.binary " + m.direction() + " " + m.payload().length());
                    return BinaryMessageToBeSentAction.continueWith(m);
                }
                public void onClose() { events.add("proxy.close"); }
            });
        });
        int port = proxyPort(api);
        // Through the proxy, one frame at a time; each waits for its answer.
        try (Client c = new Client(port, "/px")) {
            t("proxy.upgrade", () -> c.status);
            t("proxy.events.open", WsCorpusRun::drain);
            for (String m : new String[] { "hello", "pedit", "pnote", "edit-me", "pdrop", "drop-me" }) {
                t("proxy.send " + m, () -> { try { c.send(1, m.getBytes(StandardCharsets.UTF_8)); } catch (IOException e) { return "io"; } return c.read(); });
                t("proxy.events " + m, WsCorpusRun::drain);
            }
            t("proxy.send binary", () -> { try { c.send(2, new byte[] { 1, 2, 3 }); } catch (IOException e) { return "io"; } return c.read(); });
            t("proxy.events binary", WsCorpusRun::drain);
            t("proxy.close", () -> { try { c.send(8, new byte[] { 3, (byte) 232 }); } catch (IOException e) { return "io"; } return c.read(); });
        } catch (IOException e) {
            out.add("ws.proxy.io = " + e);
        }
        t("proxy.events.closed", WsCorpusRun::closes);
        // An extension's own WebSocket.
        ExtensionWebSocketCreation cr = api.websockets().createWebSocket(HttpService.httpService("127.0.0.1", 18778, false), "/ext");
        t("ext.status", cr::status);
        t("ext.upgrade", () -> cr.upgradeResponse().map(r -> r.statusCode() + " " + r.headerValue("Upgrade")).orElse("none"));
        t("ext.events.open", WsCorpusRun::drain);
        cr.webSocket().ifPresent(ws -> {
            ws.registerMessageHandler(new ExtensionWebSocketMessageHandler() {
                public void textMessageReceived(TextMessage m) { events.add("ext.recv " + m.direction() + " " + m.payload()); }
                public void binaryMessageReceived(BinaryMessage m) { events.add("ext.recv.binary " + m.direction() + " " + m.payload().length()); }
                public void onClose() { events.add("ext.onClose"); }
            });
            for (String m : new String[] { "hello-ext", "edit-me", "drop-me" }) {
                ws.sendTextMessage(m);
                t("ext.events " + m, WsCorpusRun::drain);
            }
            ws.close();
            t("ext.events.closed", WsCorpusRun::closes);
        });
        created.deregister();
        pcreated.deregister();
        pause(1500);
        try (Client c = new Client(port, "/after")) {
            t("after.send", () -> { try { c.send(1, "after".getBytes(StandardCharsets.UTF_8)); } catch (IOException e) { return "io"; } return c.read(); });
        } catch (IOException e) {
            out.add("ws.after.io = " + e);
        }
        t("after.events", WsCorpusRun::drain);
        // #1382: an extension's own sockets, with no handler registered but
        // their own: wss:// to a server whose certificate is self-signed,
        // and a 101 whose Sec-WebSocket-Accept is wrong, over ws:// and
        // wss://. Burp checks neither.
        for (String[] c : new String[][] { { "wss", "18780", "true", "/tls" }, { "badaccept", "18778", "false", "/bad-accept" },
                { "wss.badaccept", "18780", "true", "/bad-accept" } }) {
            ExtensionWebSocketCreation w = api.websockets().createWebSocket(
                HttpService.httpService("127.0.0.1", Integer.parseInt(c[1]), Boolean.parseBoolean(c[2])), c[3]);
            t(c[0] + ".status", w::status);
            t(c[0] + ".upgrade", () -> w.upgradeResponse().map(r -> r.statusCode() + " " + r.headerValue("Upgrade")).orElse("none"));
            w.webSocket().ifPresent(ws -> {
                ws.registerMessageHandler(new ExtensionWebSocketMessageHandler() {
                    public void textMessageReceived(TextMessage m) { events.add("ext.recv " + m.direction() + " " + m.payload()); }
                    public void binaryMessageReceived(BinaryMessage m) { events.add("ext.recv.binary " + m.direction() + " " + m.payload().length()); }
                    public void onClose() { events.add("ext.onClose"); }
                });
                ws.sendTextMessage("hello-" + c[0]);
                t(c[0] + ".events", WsCorpusRun::drain);
                ws.close();
                t(c[0] + ".events.closed", WsCorpusRun::closes);
            });
        }
        pause(1000);
        List<ProxyWebSocketMessage> h = api.proxy().webSocketHistory();
        t("history.n", h::size);
        for (ProxyWebSocketMessage m : h) {
            t("history." + m.upgradeRequest().path() + " " + m.direction(), () -> show(m.payload().getBytes())
                + " edited=" + (m.editedPayload() == null ? "null" : show(m.editedPayload().getBytes()))
                + " notes=" + m.annotations().notes() + " hl=" + m.annotations().highlightColor());
        }
        out.add("ws.done = ok");
        return out;
    }
}
