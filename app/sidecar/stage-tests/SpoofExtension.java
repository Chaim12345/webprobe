// Montoya RequestToBeSentAction.spoof (#635): the first HTTP handler
// answers /spoof itself; the second records every request it sees, so the
// test can check that a spoof ends the chain. Compiled by the ext_host tests.

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Annotations;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.responses.HttpResponse;

public class SpoofExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Spoof");
        HttpResponse fake = HttpResponse.httpResponse("HTTP/1.1 299 Spoofed\r\nX-Spoof: 1\r\nContent-Length: 4\r\n\r\nfake");
        api.http().registerHttpHandler(new HttpHandler() {
            @Override
            public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent r) {
                if (r.path().startsWith("/spoof")) {
                    return RequestToBeSentAction.spoof(fake, Annotations.annotations("spoofed for " + r.toolSource().toolType().toolName(), HighlightColor.GREEN));
                }
                return RequestToBeSentAction.continueWith(r);
            }

            @Override
            public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived r) {
                return ResponseReceivedAction.continueWith(r.withAddedHeader("X-First", "saw"));
            }
        });
        api.http().registerHttpHandler(new HttpHandler() {
            @Override
            public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent r) {
                return RequestToBeSentAction.continueWith(r.withAddedHeader("X-Second", "saw"));
            }

            @Override
            public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived r) {
                return ResponseReceivedAction.continueWith(r);
            }
        });
    }
}
