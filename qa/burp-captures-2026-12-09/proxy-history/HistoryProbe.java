import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import burp.api.montoya.http.message.HttpHeader;
import java.nio.file.*;
import java.util.*;

/** Dumps proxy().history() as text when the trigger file appears. Used to
 *  compare WebProbe's ProxyHttpRequestResponse with Burp's on the same
 *  loopback traffic. Times are shown only as present/absent and zone-less. */
public class HistoryProbe implements BurpExtension {
    static final Path DIR = Path.of(System.getProperty("histprobe.dir", "/var/tmp/hist-probe"));
    static String esc(String s) {
        if (s == null) return "null";
        StringBuilder b = new StringBuilder("\"");
        for (char c : s.toCharArray()) b.append(c < 0x20 || c > 0x7e ? String.format("\\u%04x", (int) c) : String.valueOf(c));
        return b.append('"').toString();
    }
    static String t(java.util.concurrent.Callable<Object> c) {
        try { Object o = c.call(); return o == null ? "null" : String.valueOf(o); } catch (Throwable e) { return "throws " + e.getClass().getSimpleName(); }
    }
    static String hdrs(List<HttpHeader> hs) {
        StringBuilder b = new StringBuilder();
        for (HttpHeader h : hs) b.append(h.name()).append('=').append(h.value().replaceAll("[0-9a-f]{8,}", "H").replaceAll("\\d{1,2} [A-Z][a-z]{2} \\d{4} [0-9:]{8}", "DATE")).append(';');
        return b.toString();
    }
    @Override public void initialize(MontoyaApi api) {
        api.extension().setName("HistoryProbe");
        // Edits, to see which version each accessor returns: the request to
        // /search gains X-Edited-Req, the response to /json gains X-Edited-Resp,
        // and /notes gets a note.
        api.proxy().registerRequestHandler(new burp.api.montoya.proxy.http.ProxyRequestHandler() {
            public burp.api.montoya.proxy.http.ProxyRequestReceivedAction handleRequestReceived(burp.api.montoya.proxy.http.InterceptedRequest r) {
                if (r.path().startsWith("/search")) return burp.api.montoya.proxy.http.ProxyRequestReceivedAction.continueWith(r.withAddedHeader("X-Edited-Req", "1"));
                if (r.path().startsWith("/notes")) return burp.api.montoya.proxy.http.ProxyRequestReceivedAction.continueWith(r, r.annotations().withNotes("needle in notes"));
                return burp.api.montoya.proxy.http.ProxyRequestReceivedAction.continueWith(r);
            }
            public burp.api.montoya.proxy.http.ProxyRequestToBeSentAction handleRequestToBeSent(burp.api.montoya.proxy.http.InterceptedRequest r) {
                return burp.api.montoya.proxy.http.ProxyRequestToBeSentAction.continueWith(r);
            }
        });
        api.proxy().registerResponseHandler(new burp.api.montoya.proxy.http.ProxyResponseHandler() {
            public burp.api.montoya.proxy.http.ProxyResponseReceivedAction handleResponseReceived(burp.api.montoya.proxy.http.InterceptedResponse r) {
                if (r.initiatingRequest().path().startsWith("/json")) return burp.api.montoya.proxy.http.ProxyResponseReceivedAction.continueWith(r.withAddedHeader("X-Edited-Resp", "1"));
                return burp.api.montoya.proxy.http.ProxyResponseReceivedAction.continueWith(r);
            }
            public burp.api.montoya.proxy.http.ProxyResponseToBeSentAction handleResponseToBeSent(burp.api.montoya.proxy.http.InterceptedResponse r) {
                return burp.api.montoya.proxy.http.ProxyResponseToBeSentAction.continueWith(r);
            }
        });
        Thread th = new Thread(() -> {
            Path trig = DIR.resolve("trigger");
            while (true) {
                try {
                    Thread.sleep(300);
                    if (!Files.exists(trig)) continue;
                    String tag = Files.readString(trig).trim();
                    Files.delete(trig);
                    StringBuilder o = new StringBuilder();
                    List<ProxyHttpRequestResponse> hist = api.proxy().history();
                    o.append("count ").append(hist.size()).append('\n');
                    int i = 0;
                    for (ProxyHttpRequestResponse x : hist) {
                        String p = "h[" + (i++) + "] ";
                        o.append(p).append("url ").append(esc(t(x::url))).append('\n');
                        o.append(p).append("method ").append(t(x::method)).append(" path ").append(esc(t(x::path))).append(" host ").append(t(x::host)).append(" port ").append(t(() -> x.port() > 0)).append(" secure ").append(t(x::secure)).append('\n');
                        o.append(p).append("svcString ").append(esc(t(x::httpServiceString)).replaceAll(":\\d+", ":P")).append(" svc ").append(esc(t(x::httpService)).replaceAll(":\\d+", ":P")).append('\n');
                        o.append(p).append("version ").append(t(x::requestHttpVersion)).append(" body ").append(esc(t(x::requestBody))).append(" edited ").append(t(x::edited)).append(" hasResponse ").append(t(x::hasResponse)).append('\n');
                        o.append(p).append("mime ").append(t(x::mimeType)).append(" idPositive ").append(t(() -> x.id() >= 0)).append(" listenerPort>0 ").append(t(() -> x.listenerPort() > 0)).append(" time ").append(t(() -> x.time() != null)).append(" timingDetail ").append(t(() -> x.timingData().timeBetweenRequestSentAndStartOfResponse() != null && x.timingData().timeRequestSent() != null)).append('\n');
                        o.append(p).append("ann ").append(t(() -> esc(x.annotations().notes()) + "/" + x.annotations().highlightColor())).append('\n');
                        o.append(p).append("reqHdrs ").append(t(() -> hdrs(x.request().headers()))).append('\n');
                        o.append(p).append("finalEqReq ").append(t(() -> x.finalRequest().toString().equals(x.request().toString()))).append(" finalSvc ").append(t(() -> x.finalRequest().httpService() != null)).append(" reqSvc ").append(t(() -> x.request().httpService() != null)).append('\n');
                        o.append(p).append("resp ").append(t(() -> x.response() == null ? "null" : x.response().statusCode() + " " + hdrs(x.response().headers()) + " body=" + esc(x.response().bodyToString()))).append('\n');
                        o.append(p).append("origEqResp ").append(t(() -> x.originalResponse() == null ? "null" : String.valueOf(x.originalResponse().toString().equals(x.response().toString())))).append('\n');
                        o.append(p).append("contains ").append(t(() -> x.contains("Host", true) + "," + x.contains("host", false) + "," + x.contains("ok", true) + "," + x.contains(java.util.regex.Pattern.compile("HTTP/1\\.[01] 2")))).append('\n');
                        o.append(p).append("editMarks reqHasEdit=").append(t(() -> x.request().hasHeader("X-Edited-Req"))).append(" finalHasEdit=").append(t(() -> x.finalRequest().hasHeader("X-Edited-Req"))).append(" respHasEdit=").append(t(() -> x.response() != null && x.response().hasHeader("X-Edited-Resp"))).append(" origHasEdit=").append(t(() -> x.originalResponse() != null && x.originalResponse().hasHeader("X-Edited-Resp"))).append(" notesHit=").append(t(() -> x.contains("NEEDLE", false) + "," + x.contains("needle", true) + "," + x.contains(java.util.regex.Pattern.compile("needle")))).append(" zone=").append(t(() -> x.time().getZone().toString())).append(" millis=").append(t(() -> x.time().toInstant().toEpochMilli() % 1000 != 0)).append('\n');
                        o.append(p).append("timing ").append(t(() -> x.timingData() == null ? "null" : "present")).append('\n');
                    }
                    o.append("filter ").append(t(() -> api.proxy().history(r -> r.method().equals("POST")).size())).append('\n');
                    Files.writeString(DIR.resolve("dump-" + tag + ".txt"), o.toString());
                } catch (Throwable e) {
                    try { Files.writeString(DIR.resolve("error.txt"), e.toString()); } catch (Exception ignored) { }
                }
            }
        }, "history-probe");
        th.setDaemon(true);
        th.start();
    }
}
