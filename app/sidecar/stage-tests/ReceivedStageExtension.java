import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.proxy.http.InterceptedRequest;
import burp.api.montoya.proxy.http.InterceptedResponse;
import burp.api.montoya.proxy.http.ProxyRequestHandler;
import burp.api.montoya.proxy.http.ProxyRequestReceivedAction;
import burp.api.montoya.proxy.http.ProxyRequestToBeSentAction;
import burp.api.montoya.proxy.http.ProxyResponseHandler;
import burp.api.montoya.proxy.http.ProxyResponseReceivedAction;
import burp.api.montoya.proxy.http.ProxyResponseToBeSentAction;

/** #1863: the received stage decides on interception and on the server; the
 *  path says how. Each stage leaves its mark on the message. */
public class ReceivedStageExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.proxy().registerRequestHandler(new ProxyRequestHandler() {
            @Override
            public ProxyRequestReceivedAction handleRequestReceived(InterceptedRequest r) {
                var marked = r.withAddedHeader("X-Stage", "received");
                return switch (r.path()) {
                    case "/hold" -> ProxyRequestReceivedAction.intercept(marked);
                    case "/pass" -> ProxyRequestReceivedAction.doNotIntercept(marked);
                    case "/move" -> ProxyRequestReceivedAction.continueWith(marked.withService(HttpService.httpService("other.test", 8443, true)));
                    default -> ProxyRequestReceivedAction.continueWith(marked);
                };
            }

            @Override
            public ProxyRequestToBeSentAction handleRequestToBeSent(InterceptedRequest r) {
                return ProxyRequestToBeSentAction.continueWith(r.withAddedHeader("X-Sent-To", r.httpService().host()));
            }
        });
        api.proxy().registerResponseHandler(new ProxyResponseHandler() {
            @Override
            public ProxyResponseReceivedAction handleResponseReceived(InterceptedResponse r) {
                return ProxyResponseReceivedAction.intercept(r);
            }

            @Override
            public ProxyResponseToBeSentAction handleResponseToBeSent(InterceptedResponse r) {
                return ProxyResponseToBeSentAction.continueWith(r);
            }
        });
        api.logging().logToOutput("received stage ready");
    }
}
