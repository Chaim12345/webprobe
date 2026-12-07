// R-20: Http.sendRequest overloads (HttpMode, RequestOptions with redirect
// following) and createRequestEngine, against a loopback responder this
// extension serves itself.
// A purpose-built test extension, not evidence of unmodified BApp parity.
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpMode;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.RedirectionMode;
import burp.api.montoya.http.RequestOptions;
import burp.api.montoya.http.execution.RequestEngineOptions;
import burp.api.montoya.http.message.requests.HttpRequest;

import java.io.InputStream;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

public class HttpModesExtension implements BurpExtension {
    private static void check(boolean ok, String message) {
        if (!ok) throw new AssertionError(message);
    }

    private static void serve(ServerSocket server) {
        try {
            while (!server.isClosed()) {
                Socket s = server.accept();
                try (s) {
                    InputStream in = s.getInputStream();
                    StringBuilder head = new StringBuilder();
                    int b;
                    while ((b = in.read()) >= 0) {
                        head.append((char) b);
                        if (head.toString().endsWith("\r\n\r\n")) break;
                    }
                    String[] lines = head.toString().split("\r\n");
                    String path = lines.length > 0 && lines[0].contains(" ") ? lines[0].split(" ")[1] : "/";
                    OutputStream out = s.getOutputStream();
                    if (path.startsWith("/redir")) {
                        out.write("HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.UTF_8));
                    } else {
                        byte[] body = ("ok:" + path).getBytes(StandardCharsets.UTF_8);
                        out.write(("HTTP/1.1 200 OK\r\nContent-Length: " + body.length + "\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.UTF_8));
                        out.write(body);
                    }
                    out.flush();
                }
            }
        } catch (Exception e) {
            // Server closed at unload; assertions already ran.
        }
    }

    @Override
    public void initialize(MontoyaApi api) {
        try { run(api); } catch (Exception e) { throw new RuntimeException(e); }
    }

    private void run(MontoyaApi api) throws Exception {
        api.extension().setName("Http modes regression");
        ServerSocket server = new ServerSocket(0);
        int port = server.getLocalPort();
        Thread t = new Thread(() -> serve(server));
        t.setDaemon(true);
        t.start();
        HttpService svc = HttpService.httpService("127.0.0.1", port, false);
        HttpRequest plain = HttpRequest.httpRequest(svc, "GET /plain HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        var rr = api.http().sendRequest(plain);
        check(rr.hasResponse() && rr.response().statusCode() == 200, "plain send: " + rr);
        var h1 = api.http().sendRequest(plain, HttpMode.HTTP_1);
        check(h1.hasResponse() && h1.response().statusCode() == 200, "HTTP_1 send");
        var optsSend = api.http().sendRequest(plain,
                RequestOptions.requestOptions().withHttpMode(HttpMode.HTTP_1)
                        .withResponseTimeout(10000L).withServerNameIndicator("example.test"));
        check(optsSend.hasResponse() && optsSend.response().statusCode() == 200, "options send");
        HttpRequest redir = HttpRequest.httpRequest(svc, "GET /redir HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        var noFollow = api.http().sendRequest(redir);
        check(noFollow.hasResponse() && noFollow.response().statusCode() == 302,
                "default does not follow: " + (noFollow.hasResponse() ? noFollow.response().statusCode() : "none"));
        var followed = api.http().sendRequest(redir, RequestOptions.requestOptions().withRedirectionMode(RedirectionMode.ALWAYS));
        check(followed.hasResponse() && followed.response().statusCode() == 200
                && followed.response().bodyToString().contains("ok:/final"), "ALWAYS follows");
        var sameHost = api.http().sendRequest(redir, RequestOptions.requestOptions().withRedirectionMode(RedirectionMode.SAME_HOST));
        check(sameHost.hasResponse() && sameHost.response().statusCode() == 200, "SAME_HOST follows");
        var never = api.http().sendRequest(redir, RequestOptions.requestOptions().withRedirectionMode(RedirectionMode.NEVER));
        check(never.hasResponse() && never.response().statusCode() == 302, "NEVER does not follow");
        var engine = api.http().createRequestEngine();
        engine.queue(plain);
        engine.queue(HttpRequest.httpRequest(svc, "GET /queued HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"), "second");
        var exec = engine.sendAll();
        exec.lifetime().awaitCompletion(); // sendAll returns at once; wait for the answers
        check(exec.stats().requested() == 2 && exec.stats().completed() == 2 && exec.stats().failed() == 0,
                "engine stats: " + exec.stats().requested() + "/" + exec.stats().completed() + "/" + exec.stats().failed());
        check(exec.lifetime().finished(), "execution finished");
        check(exec.lifetime().awaitCompletion().results().size() == 2, "execution results");
        check(exec.lifetime().awaitCompletion().stats().completed() == 2, "result stats");
        var named = api.http().createRequestEngine(RequestEngineOptions.requestEngineOptions().withName("t"));
        named.queue(plain);
        var exec2 = named.sendAll(Duration.ofSeconds(30));
        exec2.lifetime().awaitCompletion();
        check(exec2.stats().completed() == 1, "named engine with duration completes");
        server.close();
        api.logging().logToOutput("http modes regression passed");
    }
}
