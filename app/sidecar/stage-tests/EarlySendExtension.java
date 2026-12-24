// #1995 test extension: registers an HTTP handler in initialize() and sends one
// request there and one from a thread it starts, both before WebProbe has
// listed it. Compiled by the ext_host tests.

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.handler.*;
import burp.api.montoya.http.message.requests.HttpRequest;

import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;

public class EarlySendExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Early send");
        api.http().registerHttpHandler(new HttpHandler() {
            @Override
            public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent req) {
                api.logging().logToError("handled " + req.path());
                return RequestToBeSentAction.continueWith(req);
            }
            @Override
            public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived res) {
                return ResponseReceivedAction.continueWith(res);
            }
        });
        try {
            ServerSocket server = new ServerSocket(0, 5, InetAddress.getByName("127.0.0.1"));
            Thread serving = new Thread(() -> serve(server));
            serving.setDaemon(true);
            serving.start();
            String base = "http://127.0.0.1:" + server.getLocalPort();
            long start = System.nanoTime();
            api.http().sendRequest(HttpRequest.httpRequestFromUrl(base + "/in-initialize"));
            api.logging().logToError("initialize waited " + (System.nanoTime() - start >= 5_000_000_000L));
            new Thread(() -> {
                api.http().sendRequest(HttpRequest.httpRequestFromUrl(base + "/from-thread"));
                api.logging().logToError("early end");
            }).start();
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    private static void serve(ServerSocket server) {
        while (true) {
            try (Socket s = server.accept()) {
                StringBuilder head = new StringBuilder();
                while (head.indexOf("\r\n\r\n") < 0) {
                    int b = s.getInputStream().read();
                    if (b < 0) break;
                    head.append((char) b);
                }
                s.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".getBytes(StandardCharsets.ISO_8859_1));
            } catch (java.io.IOException e) {
                if (server.isClosed()) return;
            }
        }
    }
}
