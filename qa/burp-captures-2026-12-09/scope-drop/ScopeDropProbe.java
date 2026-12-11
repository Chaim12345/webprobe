import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.handler.*;
import burp.api.montoya.proxy.http.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** #1383: with "Drop all out-of-scope requests" on, which extension
 *  handlers still see an out-of-scope proxy request, and what the client
 *  gets. A purpose-built probe, not a BApp. */
public class ScopeDropProbe implements BurpExtension {
    static final List<String> events = Collections.synchronizedList(new ArrayList<>());
    static List<String> drain() { try { Thread.sleep(800); } catch (InterruptedException e) { } synchronized (events) { List<String> l = new ArrayList<>(events); events.clear(); return l; } }

    static void serve(ServerSocket ss) {
        while (true) {
            try (Socket s = ss.accept()) {
                InputStream in = s.getInputStream();
                StringBuilder h = new StringBuilder();
                while (!h.toString().endsWith("\r\n\r\n")) { int b = in.read(); if (b < 0) break; h.append((char) b); }
                events.add("server " + h.toString().split("\r\n")[0]);
                s.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".getBytes(StandardCharsets.ISO_8859_1));
            } catch (IOException e) { return; }
        }
    }

    static String fetch(int port, String path) {
        try (Socket s = new Socket("127.0.0.1", port)) {
            s.setSoTimeout(5000);
            s.getOutputStream().write(("GET http://127.0.0.1:18781" + path + " HTTP/1.1\r\nHost: 127.0.0.1:18781\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
            byte[] all = s.getInputStream().readAllBytes();
            if (all.length == 0) return "closed, 0 bytes";
            String t = new String(all, StandardCharsets.ISO_8859_1);
            return t.split("\r\n")[0] + " (" + all.length + " bytes)";
        } catch (SocketTimeoutException e) { return "timeout"; }
        catch (IOException e) { return "io " + e.getClass().getSimpleName() + ": " + e.getMessage(); }
    }

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("scope drop probe");
        new Thread(() -> {
            List<String> out = new ArrayList<>();
            try {
                ServerSocket ss = new ServerSocket(18781, 8, InetAddress.getLoopbackAddress());
                Thread t = new Thread(() -> serve(ss)); t.setDaemon(true); t.start();
                api.scope().includeInScope("http://127.0.0.1:18781/in");
                api.proxy().registerRequestHandler(new ProxyRequestHandler() {
                    public ProxyRequestReceivedAction handleRequestReceived(InterceptedRequest r) { events.add("proxy.recv " + r.path()); return ProxyRequestReceivedAction.continueWith(r); }
                    public ProxyRequestToBeSentAction handleRequestToBeSent(InterceptedRequest r) { events.add("proxy.send " + r.path()); return ProxyRequestToBeSentAction.continueWith(r); }
                });
                api.proxy().registerResponseHandler(new ProxyResponseHandler() {
                    public ProxyResponseReceivedAction handleResponseReceived(InterceptedResponse r) { events.add("proxy.resp.recv " + r.initiatingRequest().path()); return ProxyResponseReceivedAction.continueWith(r); }
                    public ProxyResponseToBeSentAction handleResponseToBeSent(InterceptedResponse r) { events.add("proxy.resp.send " + r.initiatingRequest().path()); return ProxyResponseToBeSentAction.continueWith(r); }
                });
                api.http().registerHttpHandler(new HttpHandler() {
                    public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent r) { events.add("http.send " + r.toolSource().toolType() + " " + r.path()); return RequestToBeSentAction.continueWith(r); }
                    public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived r) { events.add("http.resp " + r.toolSource().toolType() + " " + r.initiatingRequest().path()); return ResponseReceivedAction.continueWith(r); }
                });
                String json = api.burpSuite().exportProjectOptionsAsJson("proxy.request_listeners");
                java.util.regex.Matcher m = java.util.regex.Pattern.compile("\"listener_port\"\\s*:\\s*(\\d+)").matcher(json);
                int port = m.find() ? Integer.parseInt(m.group(1)) : -1;
                for (boolean drop : new boolean[] { false, true }) {
                    api.burpSuite().importProjectOptionsFromJson("{\"project_options\":{\"connections\":{\"out_of_scope_requests\":{\"drop_all_out_of_scope\":" + drop + "}}}}");
                    String d = "drop=" + drop;
                    out.add("sd." + d + ".option = " + api.burpSuite().exportProjectOptionsAsJson("project_options.connections.out_of_scope_requests").replaceAll("\\s+", " "));
                    for (String p : new String[] { "/in", "/out" }) {
                        out.add("sd." + d + " " + p + ".client = " + fetch(port, p + "?" + drop));
                        out.add("sd." + d + " " + p + ".events = " + drain());
                    }
                }
                out.add("sd.history = " + api.proxy().history().stream().map(h -> h.finalRequest().path() + " " + (h.hasResponse() ? h.originalResponse().statusCode() : -1)).toList());
                ss.close();
            } catch (Throwable e) { out.add("FAILED " + e); }
            out.add("sd.done = ok");
            try { java.nio.file.Files.writeString(java.nio.file.Path.of("/var/tmp/scopedrop/burp-out.txt"), String.join("\n", out) + "\n"); }
            catch (Exception e) { api.logging().logToError(e.toString()); }
        }, "scope-drop").start();
    }
}
