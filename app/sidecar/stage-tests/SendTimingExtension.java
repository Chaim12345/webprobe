// #635: Http.sendRequest gives the exchange's timing, as Burp's does
// (burp.Zgcw over the exchange's own timer): when the request went out, and
// the nanoseconds to the response's first and last byte. A send that got no
// response has no timing. Against a loopback responder the extension serves
// itself, which waits before the head and again before the body.
// A purpose-built test extension, not evidence of unmodified BApp parity.
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.handler.TimingData;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;

import java.io.InputStream;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;

public class SendTimingExtension implements BurpExtension {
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
                    OutputStream out = s.getOutputStream();
                    Thread.sleep(80);
                    out.write("HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.UTF_8));
                    out.flush();
                    Thread.sleep(150);
                    out.write("done".getBytes(StandardCharsets.UTF_8));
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
        ServerSocket server = new ServerSocket(0, 50, java.net.InetAddress.getLoopbackAddress());
        Thread t = new Thread(() -> serve(server));
        t.setDaemon(true);
        t.start();
        api.extension().registerUnloadingHandler(() -> { try { server.close(); } catch (Exception ignored) { } });
        int port = server.getLocalPort();
        HttpService svc = HttpService.httpService("127.0.0.1", port, false);
        long before = System.currentTimeMillis();
        HttpRequestResponse rr = api.http().sendRequest(HttpRequest.httpRequest(svc, "GET /slow HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\n\r\n"));
        long after = System.currentTimeMillis();
        check(rr.hasResponse(), "no response");
        check(rr.timingData().isPresent(), "a sent message has timing");
        TimingData td = rr.timingData().get();
        long start = td.timeBetweenRequestSentAndStartOfResponse().toNanos();
        long end = td.timeBetweenRequestSentAndEndOfResponse().toNanos();
        long sent = td.timeRequestSent().toInstant().toEpochMilli();
        check(start >= 60_000_000L && start < 2_000_000_000L, "start of response " + start);
        check(end >= start + 130_000_000L, "end " + end + " after start " + start);
        check(sent >= before - 5 && sent <= after + 5, "sent " + sent + " outside " + before + ".." + after);
        // Not cut to whole milliseconds, as a history item's is.
        check(start % 1_000_000L != 0 || end % 1_000_000L != 0, "nanoseconds kept: " + start + " " + end);
        check(td.toString().startsWith("TimingData{nanoSecondsBetweenRequestSentAndStartOfResponse=" + start + ", nanoSecondsBetweenRequestSentAndEndOfResponse=" + end + ", timeRequestSentMillis=" + sent + ", isLoadedFromProjectFile=false}"), td.toString());

        // Nothing listens on a closed port: no response, so no timing.
        ServerSocket gone = new ServerSocket(0, 50, java.net.InetAddress.getLoopbackAddress());
        int closed = gone.getLocalPort();
        gone.close();
        HttpRequestResponse failed = api.http().sendRequest(HttpRequest.httpRequest(HttpService.httpService("127.0.0.1", closed, false), "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"));
        check(!failed.hasResponse(), "a refused send has no response");
        check(failed.timingData().isEmpty(), "a refused send has no timing");
        api.logging().logToOutput("send timing regression passed");
    }
}
