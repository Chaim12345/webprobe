// R-20, #635: websockets().createWebSocket through the public Montoya API
// (upgradeResponse, Burp's handshake and argument checks included),
// against a one-connection echo server this extension runs itself.
// A purpose-built test extension, not evidence of unmodified BApp parity.
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.websocket.BinaryMessage;
import burp.api.montoya.websocket.TextMessage;
import burp.api.montoya.websocket.extension.ExtensionWebSocketCreationStatus;
import burp.api.montoya.websocket.extension.ExtensionWebSocketMessageHandler;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

public class CreateWebSocketExtension implements BurpExtension {
    /** The handshake the echo server received. */
    private static final java.util.concurrent.atomic.AtomicReference<String> HANDSHAKE = new java.util.concurrent.atomic.AtomicReference<>();

    private static void check(boolean ok, String message) {
        if (!ok) throw new AssertionError(message);
    }

    /** Accept one client, do the handshake, echo every data frame. */
    private static void serve(ServerSocket server) {
        try (Socket s = server.accept()) {
            InputStream in = s.getInputStream();
            OutputStream out = s.getOutputStream();
            StringBuilder head = new StringBuilder();
            while (!head.toString().endsWith("\r\n\r\n")) { int c = in.read(); if (c < 0) return; head.append((char) c); }
            HANDSHAKE.set(head.toString());
            String key = null;
            for (String line : head.toString().split("\r\n"))
                if (line.toLowerCase().startsWith("sec-websocket-key:")) key = line.substring(line.indexOf(':') + 1).trim();
            String accept = Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-1")
                    .digest((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").getBytes(StandardCharsets.US_ASCII)));
            out.write(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
            out.flush();
            while (true) {
                int b0 = in.read(), b1 = in.read();
                if (b0 < 0 || b1 < 0) return;
                int opcode = b0 & 0x0f, len = b1 & 0x7f;
                byte[] mask = in.readNBytes(4);
                byte[] data = in.readNBytes(len);
                for (int i = 0; i < data.length; i++) data[i] ^= mask[i % 4];
                if (opcode == 8) { out.write(new byte[] { (byte) 0x88, 0 }); out.flush(); return; }
                out.write(new byte[] { (byte) (0x80 | opcode), (byte) data.length });
                out.write(data);
                out.flush();
            }
        } catch (Exception e) {
            // The test fails on the client side if the server did not answer.
        }
    }

    private static void expectIae(Runnable r, String message) {
        try {
            r.run();
        } catch (IllegalArgumentException e) {
            check(message.equals(e.getMessage()), "message: " + e.getMessage());
            return;
        }
        throw new AssertionError("no IllegalArgumentException: " + message);
    }

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("createWebSocket regression");
        try {
            ServerSocket server = new ServerSocket(0, 1, java.net.InetAddress.getLoopbackAddress());
            int port = server.getLocalPort();
            Thread t = new Thread(() -> serve(server), "ws-echo");
            t.setDaemon(true);
            t.start();
            var creation = api.websockets().createWebSocket(HttpService.httpService("127.0.0.1", port, false), "/echo");
            check(creation.status() == ExtensionWebSocketCreationStatus.SUCCESS, "connected: " + creation.status());
            // #635: the server's 101 is upgradeResponse(), as in Burp, and the
            // handshake is Burp's own (burp.Ze_r): Host without the port,
            // Burp's browser User-Agent, an Origin of scheme and host.
            var up = creation.upgradeResponse().orElseThrow(() -> new AssertionError("no upgradeResponse"));
            check(up.statusCode() == 101 && up.hasHeader("Sec-WebSocket-Accept"), "upgradeResponse is the 101: " + up);
            String hs = HANDSHAKE.get();
            check(hs != null && hs.startsWith("GET /echo HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: Mozilla/5.0 ")
                    && hs.contains("\r\nSec-WebSocket-Version: 13\r\nOrigin: http://127.0.0.1\r\nSec-WebSocket-Key: ")
                    && hs.endsWith("\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"), "Burp's handshake: " + hs);
            var socket = creation.webSocket().orElseThrow();
            LinkedBlockingQueue<String> seen = new LinkedBlockingQueue<>();
            var registration = socket.registerMessageHandler(new ExtensionWebSocketMessageHandler() {
                @Override public void textMessageReceived(TextMessage m) { seen.add("text:" + m.payload()); }
                @Override public void binaryMessageReceived(BinaryMessage m) { seen.add("binary:" + m.payload().length()); }
                @Override public void onClose() { seen.add("closed"); }
            });
            check(registration.isRegistered(), "handler registered");
            socket.sendTextMessage("ping");
            check("text:ping".equals(seen.poll(5, TimeUnit.SECONDS)), "text frame echoed");
            socket.sendBinaryMessage(ByteArray.byteArray(new byte[] { 0, (byte) 0xff, 7 }));
            check("binary:3".equals(seen.poll(5, TimeUnit.SECONDS)), "binary frame echoed");
            socket.close();
            check("closed".equals(seen.poll(5, TimeUnit.SECONDS)), "close reaches the handler");
            server.close();
            var refused = api.websockets().createWebSocket(HttpService.httpService("127.0.0.1", port, false), "/gone");
            check(refused.status() == ExtensionWebSocketCreationStatus.CONNECTION_FAILED && refused.webSocket().isEmpty(), "a closed port fails: " + refused.status());
            check(refused.upgradeResponse().isEmpty(), "no response from a closed port");
            var badPort = api.websockets().createWebSocket(HttpService.httpService("127.0.0.1", 0, false), "/");
            check(badPort.status() == ExtensionWebSocketCreationStatus.INVALID_PORT, "port 0: " + badPort.status());
            // #650 item 1: a 502 the server itself sends is its answer, not a
            // failed connection, also through WebProbe's proxy.
            ServerSocket gateway = new ServerSocket(0, 1, java.net.InetAddress.getLoopbackAddress());
            Thread g = new Thread(() -> {
                try (Socket s = gateway.accept()) {
                    InputStream in = s.getInputStream();
                    StringBuilder head = new StringBuilder();
                    while (!head.toString().endsWith("\r\n\r\n")) { int c = in.read(); if (c < 0) return; head.append((char) c); }
                    s.getOutputStream().write("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                    s.getOutputStream().flush();
                } catch (Exception e) {
                    // The check below fails if the server did not answer.
                }
            }, "ws-502");
            g.setDaemon(true);
            g.start();
            var answered = api.websockets().createWebSocket(HttpService.httpService("127.0.0.1", gateway.getLocalPort(), false), "/");
            check(answered.status() == ExtensionWebSocketCreationStatus.NON_UPGRADE_RESPONSE, "a server's own 502: " + answered.status());
            check(answered.upgradeResponse().map(r -> r.statusCode() == 502).orElse(false), "the refusal is upgradeResponse(): " + answered.upgradeResponse());
            gateway.close();
            // A name that does not resolve is told from a refused connection.
            var unknown = api.websockets().createWebSocket(HttpService.httpService("no-such-host.invalid", 80, false), "/");
            check(unknown.status() == ExtensionWebSocketCreationStatus.UNKNOWN_HOST, "an unknown host: " + unknown.status());
            check(unknown.upgradeResponse().isEmpty(), "no response from an unknown host");
            // Burp's argument checks (burp.Zeeo), in its order.
            expectIae(() -> api.websockets().createWebSocket(null, "/"), "HttpService cannot be null.");
            expectIae(() -> api.websockets().createWebSocket(HttpService.httpService("127.0.0.1", port, false), null), "Path cannot be null.");
            expectIae(() -> api.websockets().createWebSocket(null, null), "Path cannot be null.");
            expectIae(() -> api.websockets().createWebSocket((burp.api.montoya.http.message.requests.HttpRequest) null), "HttpRequest cannot be null.");
            expectIae(() -> api.websockets().createWebSocket(burp.api.montoya.http.message.requests.HttpRequest.httpRequest("GET / HTTP/1.1\r\nHost: x\r\n\r\n")),
                    "HttpRequest must have an HttpService to create a WebSocket.");
            api.logging().logToError("createWebSocket regression passed");
        } catch (Exception e) {
            throw new AssertionError(e);
        }
    }
}
