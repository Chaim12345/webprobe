// MX-5: WebProbe sends no message to a stage without a handler, and never
// leaves one out that was registered. Started by a request with X-Go, one
// thread registers an HTTP handler, sends a request and checks that the handler
// saw it and its response, removes it, sends another and checks that it saw
// nothing; a second thread registers and removes a proxy handler all the
// while, and the test keeps exchanges coming.
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Registration;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.handler.*;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.proxy.http.*;

import java.io.InputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

public class HandlerCountExtension implements BurpExtension {
    private static final int ROUNDS = 200;

    private static void serve(ServerSocket server) {
        while (true) {
            try (Socket s = server.accept()) {
                InputStream in = s.getInputStream();
                StringBuilder head = new StringBuilder();
                while (head.indexOf("\r\n\r\n") < 0) {
                    int b = in.read();
                    if (b < 0) break;
                    head.append((char) b);
                }
                s.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".getBytes(StandardCharsets.ISO_8859_1));
            } catch (java.io.IOException e) {
                if (server.isClosed()) return;
            }
        }
    }

    /** Counts the requests with X-Mine and their responses. */
    private static final class Mine implements HttpHandler {
        final AtomicInteger seen = new AtomicInteger();
        @Override
        public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent req) {
            if (req.hasHeader("X-Mine")) seen.incrementAndGet();
            return RequestToBeSentAction.continueWith(req);
        }
        @Override
        public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived res) {
            if (res.initiatingRequest().hasHeader("X-Mine")) seen.incrementAndGet();
            return ResponseReceivedAction.continueWith(res);
        }
    }

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("handler count");
        CountDownLatch go = new CountDownLatch(1);
        Registration[] starter = new Registration[1];
        starter[0] = api.http().registerHttpHandler(new HttpHandler() {
            @Override
            public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent req) {
                if (req.hasHeader("X-Go")) go.countDown();
                return RequestToBeSentAction.continueWith(req);
            }
            @Override
            public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived res) {
                return ResponseReceivedAction.continueWith(res);
            }
        });
        Thread t = new Thread(() -> {
            try {
                go.await();
                starter[0].deregister();
                api.logging().logToError("handler count: " + rounds(api));
            } catch (Throwable e) {
                api.logging().logToError("handler count: failed " + e);
            }
        });
        t.setDaemon(true);
        t.start();
    }

    private static String rounds(MontoyaApi api) throws Exception {
        try (ServerSocket server = new ServerSocket(0, 50, InetAddress.getLoopbackAddress())) {
            Thread st = new Thread(() -> serve(server));
            st.setDaemon(true);
            st.start();
            AtomicBoolean on = new AtomicBoolean(true);
            Thread toggler = new Thread(() -> {
                while (on.get()) {
                    api.proxy().registerRequestHandler(new ProxyRequestHandler() {
                        @Override
                        public ProxyRequestReceivedAction handleRequestReceived(InterceptedRequest req) { return ProxyRequestReceivedAction.continueWith(req); }
                        @Override
                        public ProxyRequestToBeSentAction handleRequestToBeSent(InterceptedRequest req) { return ProxyRequestToBeSentAction.continueWith(req); }
                    }).deregister();
                }
            });
            toggler.setDaemon(true);
            toggler.start();
            HttpRequest mine = HttpRequest.httpRequest(HttpService.httpService("127.0.0.1", server.getLocalPort(), false),
                    "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Mine: 1\r\n\r\n");
            for (int i = 0; i < ROUNDS; i++) {
                Mine h = new Mine();
                Registration r = api.http().registerHttpHandler(h);
                if (api.http().sendRequest(mine).response() == null) return "failed, no response in round " + i;
                if (h.seen.get() != 2) return "failed, a registered handler saw " + h.seen.get() + " of 2 in round " + i;
                r.deregister();
                api.http().sendRequest(mine);
                if (h.seen.get() != 2) return "failed, a removed handler was called in round " + i;
            }
            on.set(false);
            toggler.join();
            return "passed";
        }
    }
}
