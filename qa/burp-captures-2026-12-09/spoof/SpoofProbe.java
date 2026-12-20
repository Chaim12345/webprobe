import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Annotations;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.http.handler.*;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import java.nio.file.*;
import java.util.*;

public class SpoofProbe implements BurpExtension {
    static final Path OUT = Path.of("/var/tmp/spoof-probe/out.txt");
    static synchronized void log(String s) {
        try { Files.writeString(OUT, s + "\n", StandardOpenOption.CREATE, StandardOpenOption.APPEND); } catch (Exception e) { }
    }
    @Override public void initialize(MontoyaApi api) {
        api.extension().setName("SpoofProbe");
        HttpResponse fake = HttpResponse.httpResponse("HTTP/1.1 299 Spoofed\r\nX-Spoof: 1\r\nContent-Length: 4\r\n\r\nfake");
        api.http().registerHttpHandler(new HttpHandler() {
            public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent r) {
                log("h1.req " + r.toolSource().toolType() + " " + r.path());
                if (r.path().startsWith("/spoofAnn")) return RequestToBeSentAction.spoof(fake, Annotations.annotations("spoofnote", HighlightColor.GREEN));
                if (r.path().startsWith("/spoof")) return RequestToBeSentAction.spoof(fake);
                return RequestToBeSentAction.continueWith(r);
            }
            public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived r) {
                log("h1.resp " + r.statusCode() + " init=" + r.initiatingRequest().path() + " notes=" + r.annotations().notes());
                return ResponseReceivedAction.continueWith(r.withAddedHeader("X-H1", "seen"));
            }
        });
        api.http().registerHttpHandler(new HttpHandler() {
            public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent r) {
                log("h2.req " + r.path());
                return RequestToBeSentAction.continueWith(r);
            }
            public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived r) {
                log("h2.resp " + r.statusCode() + " hasX-H1=" + r.hasHeader("X-H1"));
                return ResponseReceivedAction.continueWith(r);
            }
        });
        new Thread(() -> {
            try {
                Thread.sleep(3000);
                for (String p : new String[] { "/spoof", "/spoofAnn" }) {
                    HttpRequestResponse rr = api.http().sendRequest(HttpRequest.httpRequestFromUrl("http://127.0.0.1:9" + p));
                    HttpResponse resp = rr.response();
                    log("send " + p + " -> " + (resp == null ? "null" : resp.statusCode() + " " + resp.headers() + " body=" + resp.bodyToString()) + " ann=" + rr.annotations().notes() + "/" + rr.annotations().highlightColor()
                        + " hasResponse=" + rr.hasResponse() + " timing=" + rr.timingData().isPresent());
                }
                log("DONE");
            } catch (Throwable t) { log("ERR " + t); }
        }).start();
    }
}
