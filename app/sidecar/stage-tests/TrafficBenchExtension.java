// MX-5: the measurement extension for a proxied exchange. It has a handler at
// every stage (proxy and HTTP, request and response), and each passes its
// message on unchanged. With X-Sleep the HTTP request handler first sleeps that
// many milliseconds, as one that looks something up would. A purpose-built
// test extension, not BApp evidence.
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.handler.*;
import burp.api.montoya.proxy.http.*;

public class TrafficBenchExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("traffic bench");
        api.http().registerHttpHandler(new HttpHandler() {
            @Override
            public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent req) {
                String ms = req.headerValue("X-Sleep");
                if (ms != null) {
                    try { Thread.sleep(Long.parseLong(ms)); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
                }
                return RequestToBeSentAction.continueWith(req);
            }

            @Override
            public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived res) {
                return ResponseReceivedAction.continueWith(res);
            }
        });
        api.proxy().registerRequestHandler(new ProxyRequestHandler() {
            @Override
            public ProxyRequestReceivedAction handleRequestReceived(InterceptedRequest req) {
                return ProxyRequestReceivedAction.continueWith(req);
            }

            @Override
            public ProxyRequestToBeSentAction handleRequestToBeSent(InterceptedRequest req) {
                return ProxyRequestToBeSentAction.continueWith(req);
            }
        });
        api.proxy().registerResponseHandler(new ProxyResponseHandler() {
            @Override
            public ProxyResponseReceivedAction handleResponseReceived(InterceptedResponse res) {
                return ProxyResponseReceivedAction.continueWith(res);
            }

            @Override
            public ProxyResponseToBeSentAction handleResponseToBeSent(InterceptedResponse res) {
                return ProxyResponseToBeSentAction.continueWith(res);
            }
        });
    }
}
