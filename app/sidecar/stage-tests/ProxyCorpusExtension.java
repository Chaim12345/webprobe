// Montoya proxy handlers against Burp 2026.7.1 (#635): runs the golden
// corpus (qa/burp-captures-2026-12-09/montoya-proxy/ProxyCorpus.java, kept
// identical below) and logs it as one "pxcorpus" message. Compiled by the
// ext_host tests; the test serves 127.0.0.1:18777 as srv.py does and starts
// the proxy listener the corpus sends through.

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Annotations;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.core.Registration;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import burp.api.montoya.proxy.http.*;
import java.io.*;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.function.Supplier;

public class ProxyCorpusExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Proxy corpus");
        // The test changes the scope once the extension is registered: before
        // that, the proxy does not ask its handlers.
        var registered = new java.util.concurrent.CountDownLatch(1);
        api.scope().registerScopeChangeHandler(change -> registered.countDown());
        new Thread(() -> {
            try { registered.await(60, java.util.concurrent.TimeUnit.SECONDS); }
            catch (InterruptedException e) { return; }
            // One message, lines joined by U+001E: the host keeps only an
            // extension's last 200 output lines.
            api.logging().logToError("pxcorpus " + String.join("\u001e", ProxyCorpus.run(api)));
            api.logging().logToError("pxcorpus end");
        }, "proxy-corpus").start();
    }
}

/** Montoya proxy corpus (#635): proxy request and response handlers (their
 *  actions, annotations and the order they run in), dropped messages as the
 *  client sees them, the intercept switch, and the history the traffic
 *  leaves. The extension sends raw requests through the proxy listener it
 *  reads from the project options, to the corpus server on 127.0.0.1:18777.
 *  Needs a live MontoyaApi with an empty project. Run inside Burp and
 *  through WebProbe's bridge; the outputs must match line for line. */
final class ProxyCorpus {
    static final String B = "http://127.0.0.1:18777";
    static List<String> out;
    static final List<String> events = Collections.synchronizedList(new ArrayList<>());

    static void t(String name, Supplier<Object> f) {
        String r;
        try { Object v = f.get(); r = v == null ? "null" : String.valueOf(v); }
        catch (Throwable e) { r = e.getClass().getName() + ": " + e.getMessage(); }
        out.add("px." + name + " = " + r.replace("\r", "\\r").replace("\n", "\\n"));
    }

    static void run(String name, Runnable f) { t(name, () -> { f.run(); return "ok"; }); }

    static String hdrs(List<HttpHeader> hs) {
        List<String> l = new ArrayList<>();
        for (HttpHeader h : hs) if (!h.name().equalsIgnoreCase("Date") && !h.name().equalsIgnoreCase("Server")) l.add(h.name() + ": " + h.value());
        return l.toString();
    }

    static int proxyPort(MontoyaApi api) {
        String json = api.burpSuite().exportProjectOptionsAsJson("proxy.request_listeners");
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("\"listener_port\"\\s*:\\s*(\\d+)").matcher(json);
        return m.find() ? Integer.parseInt(m.group(1)) : -1;
    }

    /** One request through the proxy, as a browser would send it; the
     *  response as the client receives it, without Date and Server. */
    static String viaProxy(int port, String method, String path, String body) {
        try (Socket s = new Socket("127.0.0.1", port)) {
            s.setSoTimeout(10000);
            String req = method + " " + B + path + " HTTP/1.1\r\nHost: 127.0.0.1:18777\r\nConnection: close\r\n"
                + (body == null ? "" : "Content-Length: " + body.length() + "\r\n") + "\r\n" + (body == null ? "" : body);
            s.getOutputStream().write(req.getBytes(StandardCharsets.ISO_8859_1));
            s.getOutputStream().flush();
            byte[] all = s.getInputStream().readAllBytes();
            String text = new String(all, StandardCharsets.ISO_8859_1);
            int split = text.indexOf("\r\n\r\n");
            String head = split < 0 ? text : text.substring(0, split);
            String rest = split < 0 ? "" : text.substring(split + 4);
            List<String> lines = new ArrayList<>(Arrays.asList(head.split("\r\n")));
            String status = lines.isEmpty() ? "" : lines.remove(0);
            lines.removeIf(l -> l.regionMatches(true, 0, "Date:", 0, 5) || l.regionMatches(true, 0, "Server:", 0, 7));
            return status + " " + lines + " body=" + rest;
        } catch (IOException e) {
            return "io " + e.getClass().getSimpleName();
        }
    }

    static String key(String path) { return path.replaceFirst("^http://127\\.0\\.0\\.1:18777", ""); }

    static void pause(int ms) { try { Thread.sleep(ms); } catch (InterruptedException e) { Thread.currentThread().interrupt(); } }

    public static List<String> run(MontoyaApi api) {
        out = new ArrayList<>();
        // intercept switch
        t("intercept.0", () -> api.proxy().isInterceptEnabled());
        run("intercept.enable", () -> api.proxy().enableIntercept());
        t("intercept.1", () -> api.proxy().isInterceptEnabled());
        run("intercept.disable", () -> api.proxy().disableIntercept());
        t("intercept.2", () -> api.proxy().isInterceptEnabled());
        t("history.0", () -> api.proxy().history().size());
        // handlers
        Registration req = api.proxy().registerRequestHandler(new ProxyRequestHandler() {
            public ProxyRequestReceivedAction handleRequestReceived(InterceptedRequest r) {
                String p = r.path();
                events.add("reqRecv " + p + " scope=" + r.isInScope() + " ann=" + r.annotations().notes() + "/" + r.annotations().highlightColor());
                if (p.startsWith("/hello")) return ProxyRequestReceivedAction.continueWith(r.withAddedHeader("X-Corpus", "1"), Annotations.annotations("req-note", HighlightColor.BLUE));
                if (p.contains("drop=recv")) return ProxyRequestReceivedAction.drop();
                if (p.contains("donot=1")) return ProxyRequestReceivedAction.doNotIntercept(r);
                return ProxyRequestReceivedAction.continueWith(r);
            }
            public ProxyRequestToBeSentAction handleRequestToBeSent(InterceptedRequest r) {
                events.add("reqSend " + r.path() + " ann=" + r.annotations().notes() + "/" + r.annotations().highlightColor() + " xcorpus=" + r.hasHeader("X-Corpus"));
                if (r.path().contains("drop=send")) return ProxyRequestToBeSentAction.drop();
                return ProxyRequestToBeSentAction.continueWith(r);
            }
        });
        Registration resp = api.proxy().registerResponseHandler(new ProxyResponseHandler() {
            public ProxyResponseReceivedAction handleResponseReceived(InterceptedResponse r) {
                String p = r.initiatingRequest().path();
                events.add("respRecv " + p + " " + r.statusCode() + " ann=" + r.annotations().notes() + "/" + r.annotations().highlightColor());
                if (p.startsWith("/hello")) return ProxyResponseReceivedAction.continueWith(r.withAddedHeader("X-Resp", "1"), r.annotations().withHighlightColor(HighlightColor.RED));
                if (p.contains("drop=resp")) return ProxyResponseReceivedAction.drop();
                return ProxyResponseReceivedAction.continueWith(r);
            }
            public ProxyResponseToBeSentAction handleResponseToBeSent(InterceptedResponse r) {
                events.add("respSend " + r.initiatingRequest().path() + " " + r.statusCode() + " ann=" + r.annotations().notes() + "/" + r.annotations().highlightColor() + " xresp=" + r.hasHeader("X-Resp"));
                return ProxyResponseToBeSentAction.continueWith(r);
            }
        });
        Registration gone = api.proxy().registerRequestHandler(new ProxyRequestHandler() {
            public ProxyRequestReceivedAction handleRequestReceived(InterceptedRequest r) { events.add("GONE " + r.path()); return ProxyRequestReceivedAction.continueWith(r); }
            public ProxyRequestToBeSentAction handleRequestToBeSent(InterceptedRequest r) { return ProxyRequestToBeSentAction.continueWith(r); }
        });
        run("gone.deregister", gone::deregister);
        // Burp applies a deregistration on its own executor
        // (ExtensionsManager refreshProxyHandlers): give it time.
        pause(1500);
        t("gone.registered", () -> gone.isRegistered());
        int port = proxyPort(api);
        t("port.found", () -> port > 0);
        String[][] sends = {
            {"GET", "/hello", null}, {"POST", "/echo?a=1", "x=2"}, {"GET", "/missing", null},
            {"GET", "/echo?drop=recv", null}, {"GET", "/echo?drop=send", null}, {"GET", "/echo?drop=resp", null},
            {"GET", "/echo?donot=1", null}, {"GET", "/redir", null} };
        for (String[] s : sends) {
            events.clear();
            t("client." + s[0] + " " + s[1], () -> viaProxy(port, s[0], s[1], s[2]));
            pause(300);
            t("events." + s[1], () -> new ArrayList<>(events));
        }
        run("req.deregister", req::deregister);
        run("resp.deregister", resp::deregister);
        pause(1500);
        events.clear();
        t("client.after", () -> viaProxy(port, "GET", "/echo?after=1", null));
        t("events.after", () -> new ArrayList<>(events));
        pause(1500);
        t("history.n", () -> api.proxy().history().size());
        for (ProxyHttpRequestResponse h : api.proxy().history()) {
            String k = h.finalRequest().method() + " " + key(h.finalRequest().url());
            t("history." + k, () -> {
                StringBuilder b = new StringBuilder();
                b.append(h.response() == null ? "no response" : String.valueOf(h.response().statusCode()));
                b.append(" edited=").append(h.edited());
                b.append(" notes=").append(h.annotations().notes()).append(" hl=").append(h.annotations().highlightColor());
                b.append(" req.x=").append(h.finalRequest().hasHeader("X-Corpus"));
                b.append(" resp.x=").append(h.response() != null && h.response().hasHeader("X-Resp"));
                b.append(" orig.x=").append(h.originalResponse() != null && h.originalResponse().hasHeader("X-Resp"));
                b.append(" resp.h=").append(h.response() == null ? "-" : hdrs(h.response().headers()));
                return b.toString();
            });
        }
        out.add("px.done = ok");
        return out;
    }
}
