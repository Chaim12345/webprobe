import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.proxy.http.InterceptedRequest;
import burp.api.montoya.proxy.http.ProxyRequestHandler;
import burp.api.montoya.proxy.http.ProxyRequestReceivedAction;
import burp.api.montoya.proxy.http.ProxyRequestToBeSentAction;

/** The thread context class loader sees the extension's own classes, in
 *  initialize() and in a handler, as Burp arranges: libraries such as
 *  Jackson resolve type names through it (Reshaper's saved rules, #881). */
public class ContextLoaderExtension implements BurpExtension {
    /** A class only the extension's loader can define. */
    public static class Marker { }

    private static String check(String where) {
        ClassLoader tccl = Thread.currentThread().getContextClassLoader();
        try {
            Class.forName(Marker.class.getName(), false, tccl);
            return "tccl " + where + " ok";
        } catch (ClassNotFoundException e) {
            return "tccl " + where + " BAD (" + tccl + ")";
        }
    }

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Context Loader");
        api.logging().logToOutput(check("initialize"));
        api.proxy().registerRequestHandler(new ProxyRequestHandler() {
            @Override
            public ProxyRequestReceivedAction handleRequestReceived(InterceptedRequest r) {
                api.logging().logToOutput(check("handler"));
                return ProxyRequestReceivedAction.continueWith(r);
            }

            @Override
            public ProxyRequestToBeSentAction handleRequestToBeSent(InterceptedRequest r) {
                return ProxyRequestToBeSentAction.continueWith(r);
            }
        });
    }
}
