// Montoya HTTP handlers against Burp 2026.7.1 (#635): runs the golden
// corpus (qa/burp-captures-2026-12-09/montoya-http-handlers/HttpCorpus.java,
// kept identical below but for the class name) and logs it as one "hhcorpus" message. Compiled by
// the ext_host tests; the test serves 127.0.0.1:18777 as srv.py does and
// starts the proxy listener the corpus sends through.

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Annotations;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.core.Registration;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.handler.*;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.params.HttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import java.io.*;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.function.Supplier;

public class HttpHandlerCorpusExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("HTTP corpus");
        new Thread(() -> {
            // One message, lines joined by U+001E: the host keeps only an
            // extension's last 200 output lines.
            api.logging().logToError("hhcorpus " + String.join("\u001e", HttpHandlerCorpus.run(api)));
            api.logging().logToError("hhcorpus end");
        }, "http-corpus").start();
    }
}

/** Montoya HTTP handler corpus (#635): one HttpHandler sees the extension's
 *  own sendRequest and the proxy's traffic; what it is told (tool, message
 *  id, scope, annotations), how its request and response edits and its
 *  annotations reach the caller, the server and Proxy history, and what
 *  happens after it is deregistered. Sends to the corpus server on
 *  127.0.0.1:18777, through the proxy listener read from the project
 *  options. Needs a live MontoyaApi with an empty project. Run inside Burp
 *  and through WebProbe's bridge; the outputs must match line for line. */
final class HttpHandlerCorpus {
    static final String B = "http://127.0.0.1:18777";
    static List<String> out;
    static final List<String> events = Collections.synchronizedList(new ArrayList<>());
    // One exchange at a time: the id the request handler was given last.
    static volatile int lastReqId = -1;

    static void t(String name, Supplier<Object> f) {
        String r;
        try { Object v = f.get(); r = v == null ? "null" : String.valueOf(v); }
        catch (Throwable e) { r = e.getClass().getName() + ": " + e.getMessage(); }
        out.add("hh." + name + " = " + r.replace("\r", "\\r").replace("\n", "\\n"));
    }

    static void run(String name, Runnable f) { t(name, () -> { f.run(); return "ok"; }); }

    static String hdrs(List<HttpHeader> hs) {
        List<String> l = new ArrayList<>();
        for (HttpHeader h : hs) if (!h.name().equalsIgnoreCase("Date") && !h.name().equalsIgnoreCase("Server")) l.add(h.name() + ": " + h.value());
        return l.toString();
    }

    static String rrs(HttpRequestResponse x) {
        if (x == null) return "null";
        String r = x.request() == null ? "no request" : x.request().method() + " " + x.request().url() + " hh=" + x.request().hasHeader("X-HH");
        return r + " -> " + (x.response() == null ? "no response" : x.response().statusCode() + " " + hdrs(x.response().headers()) + " body=" + x.response().bodyToString())
            + " ann=" + x.annotations().notes() + "/" + x.annotations().highlightColor();
    }

    static int proxyPort(MontoyaApi api) {
        String json = api.burpSuite().exportProjectOptionsAsJson("proxy.request_listeners");
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("\"listener_port\"\\s*:\\s*(\\d+)").matcher(json);
        return m.find() ? Integer.parseInt(m.group(1)) : -1;
    }

    static String viaProxy(int port, String path) {
        try (Socket s = new Socket("127.0.0.1", port)) {
            s.setSoTimeout(10000);
            String req = "GET " + B + path + " HTTP/1.1\r\nHost: 127.0.0.1:18777\r\nConnection: close\r\n\r\n";
            s.getOutputStream().write(req.getBytes(StandardCharsets.ISO_8859_1));
            s.getOutputStream().flush();
            String text = new String(s.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1);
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

    static void pause(int ms) { try { Thread.sleep(ms); } catch (InterruptedException e) { Thread.currentThread().interrupt(); } }

    /** Waits for a request's and a response's event and then for 300 ms
     *  without another one (at most 20 s). */
    static void settle() {
        int seen = -1;
        for (int i = 0; i < 66 && (events.size() < 2 || events.size() != seen); i++) {
            seen = events.size();
            pause(300);
        }
    }

    static String key(String url) { return url.replaceFirst("^http://127\\.0\\.0\\.1:18777", ""); }

    public static List<String> run(MontoyaApi api) {
        out = new ArrayList<>();
        Registration reg = api.http().registerHttpHandler(new HttpHandler() {
            public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent r) {
                String p = r.path();
                lastReqId = r.messageId();
                events.add("req " + r.toolSource().toolType() + " " + p + " fromProxy=" + r.toolSource().isFromTool(ToolType.PROXY)
                    + " fromExt=" + r.toolSource().isFromTool(ToolType.EXTENSIONS) + " scope=" + r.isInScope()
                    + " ann=" + r.annotations().notes() + "/" + r.annotations().highlightColor() + " id>0=" + (r.messageId() > 0));
                if (p.startsWith("/echo?edit=1")) {
                    return RequestToBeSentAction.continueWith(r.withAddedParameters(HttpParameter.urlParameter("hh", "1")).withAddedHeader("X-HH", "1"),
                        Annotations.annotations("hh-note", HighlightColor.GREEN));
                }
                return RequestToBeSentAction.continueWith(r);
            }
            public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived r) {
                String p = r.initiatingRequest().path();
                events.add("resp " + r.toolSource().toolType() + " " + p + " " + r.statusCode() + " ann=" + r.annotations().notes() + "/" + r.annotations().highlightColor()
                    + " sameId=" + (lastReqId == r.messageId()) + " initHH=" + r.initiatingRequest().hasHeader("X-HH"));
                if (p.startsWith("/echo?edit=1")) {
                    return ResponseReceivedAction.continueWith(r.withAddedHeader("X-HR", "1"), r.annotations().withHighlightColor(HighlightColor.PINK));
                }
                return ResponseReceivedAction.continueWith(r);
            }
        });
        t("registered", () -> reg.isRegistered());
        int port = proxyPort(api);
        String[] paths = { "/hello", "/echo?edit=1", "/missing", "/redir" };
        for (String p : paths) {
            events.clear(); lastReqId = -1;
            t("ext " + p, () -> rrs(api.http().sendRequest(HttpRequest.httpRequestFromUrl(B + p))));
            settle();
            t("ext.events " + p, () -> new ArrayList<>(events));
        }
        for (String p : paths) {
            events.clear(); lastReqId = -1;
            t("proxy " + p, () -> viaProxy(port, p));
            settle();
            t("proxy.events " + p, () -> new ArrayList<>(events));
        }
        run("deregister", reg::deregister);
        t("registered.after", () -> reg.isRegistered());
        pause(1500);
        events.clear();
        t("ext.after", () -> rrs(api.http().sendRequest(HttpRequest.httpRequestFromUrl(B + "/echo?after=1"))));
        t("proxy.after", () -> viaProxy(port, "/echo?after=2"));
        pause(300);
        t("events.after", () -> new ArrayList<>(events));
        pause(1500);
        t("history.n", () -> api.proxy().history().size());
        for (ProxyHttpRequestResponse h : api.proxy().history()) {
            t("history." + h.finalRequest().method() + " " + key(h.finalRequest().url()), () ->
                (h.response() == null ? "no response" : String.valueOf(h.response().statusCode()))
                + " edited=" + h.edited() + " notes=" + h.annotations().notes() + " hl=" + h.annotations().highlightColor()
                + " req.hh=" + h.finalRequest().hasHeader("X-HH") + " resp.hr=" + (h.response() != null && h.response().hasHeader("X-HR"))
                + " orig.hr=" + (h.originalResponse() != null && h.originalResponse().hasHeader("X-HR")));
        }
        out.add("hh.done = ok");
        return out;
    }
}
