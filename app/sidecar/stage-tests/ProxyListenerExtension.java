import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.proxy.http.InterceptedRequest;
import burp.api.montoya.proxy.http.InterceptedResponse;
import burp.api.montoya.proxy.http.ProxyRequestHandler;
import burp.api.montoya.proxy.http.ProxyRequestReceivedAction;
import burp.api.montoya.proxy.http.ProxyRequestToBeSentAction;
import burp.api.montoya.proxy.http.ProxyResponseHandler;
import burp.api.montoya.proxy.http.ProxyResponseReceivedAction;
import burp.api.montoya.proxy.http.ProxyResponseToBeSentAction;

/** #880, #885: echoes InterceptedHttpMessage.listenerInterface(),
 *  sourceIpAddress() and destinationIpAddress() into headers so the stage
 *  test can read them off the edited message. */
public class ProxyListenerExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.proxy().registerRequestHandler(new ProxyRequestHandler() {
            @Override
            public ProxyRequestReceivedAction handleRequestReceived(InterceptedRequest r) {
                return ProxyRequestReceivedAction.continueWith(
                        r.withAddedHeader("X-Listener-Interface", r.listenerInterface())
                                .withAddedHeader("X-Source-Ip", ip(r.sourceIpAddress()))
                                .withAddedHeader("X-Destination-Ip", ip(r.destinationIpAddress())));
            }

            @Override
            public ProxyRequestToBeSentAction handleRequestToBeSent(InterceptedRequest r) {
                return ProxyRequestToBeSentAction.continueWith(r);
            }
        });
        api.proxy().registerResponseHandler(new ProxyResponseHandler() {
            @Override
            public ProxyResponseReceivedAction handleResponseReceived(InterceptedResponse r) {
                return ProxyResponseReceivedAction.continueWith(
                        r.withAddedHeader("X-Listener-Interface", r.listenerInterface())
                                .withAddedHeader("X-Source-Ip", ip(r.sourceIpAddress())));
            }

            @Override
            public ProxyResponseToBeSentAction handleResponseToBeSent(InterceptedResponse r) {
                return ProxyResponseToBeSentAction.continueWith(r);
            }
        });
        api.logging().logToOutput("proxy listener regression ready");
    }

    private static String ip(java.net.InetAddress a) {
        return a == null ? "none" : a.getHostAddress();
    }
}