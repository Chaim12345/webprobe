// #996: an HttpHandler that calls createWebSocket from a thread it started
// must not wait on itself either: the proxy would call the handler again for
// the handshake. Same as HandlerWebSocketExtension, on a worker thread.
// A purpose-built test extension, not evidence of unmodified BApp parity.
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;

public class HandlerThreadWebSocketExtension implements BurpExtension {
    /** Accept one client and complete the WebSocket handshake. */
    private static void serve(ServerSocket server) {
        try (Socket s = server.accept()) {
            InputStream in = s.getInputStream();
            OutputStream out = s.getOutputStream();
            StringBuilder head = new StringBuilder();
            while (!head.toString().endsWith("\r\n\r\n")) { int c = in.read(); if (c < 0) return; head.append((char) c); }
            String key = null;
            for (String line : head.toString().split("\r\n"))
                if (line.toLowerCase().startsWith("sec-websocket-key:")) key = line.substring(line.indexOf(':') + 1).trim();
            String accept = Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-1")
                    .digest((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").getBytes(StandardCharsets.US_ASCII)));
            out.write(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
            out.flush();
            in.read();
        } catch (Exception e) {
            // The handler reports a failed creation.
        }
    }

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("handler thread createWebSocket");
        api.http().registerHttpHandler(new HttpHandler() {
            @Override
            public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent r) {
                try {
                    ServerSocket server = new ServerSocket(0, 1, java.net.InetAddress.getByAddress(new byte[] { 127, 0, 0, 1 }));
                    Thread t = new Thread(() -> serve(server), "ws-hs");
                    t.setDaemon(true);
                    t.start();
                    String[] status = { "none" };
                    Thread worker = new Thread(() -> {
                        var c = api.websockets().createWebSocket(HttpService.httpService("127.0.0.1", server.getLocalPort(), false), "/h");
                        status[0] = String.valueOf(c.status());
                    }, "handler-worker");
                    worker.setDaemon(true);
                    worker.start();
                    worker.join(8000);
                    api.logging().logToError("handler createWebSocket " + status[0]);
                    server.close();
                } catch (Exception e) {
                    api.logging().logToError("handler createWebSocket failed " + e);
                }
                return RequestToBeSentAction.continueWith(r);
            }

            @Override
            public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived r) {
                return ResponseReceivedAction.continueWith(r);
            }
        });
    }
}