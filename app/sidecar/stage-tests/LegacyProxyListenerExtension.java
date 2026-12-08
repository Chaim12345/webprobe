// Legacy IBurpExtenderCallbacks.registerProxyListener (#658): a legacy proxy
// listener runs for proxied messages, can edit them and can drop them. Dual
// entry, compiled against the user-supplied Burp jar; no legacy interface
// source is committed.

import burp.IBurpExtender;
import burp.IBurpExtenderCallbacks;
import burp.IExtensionHelpers;
import burp.IHttpRequestResponse;
import burp.IInterceptedProxyMessage;
import burp.IProxyListener;
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

import java.nio.charset.StandardCharsets;

public class LegacyProxyListenerExtension implements BurpExtension, IBurpExtender {
    @Override
    public void registerExtenderCallbacks(IBurpExtenderCallbacks cb) {
        cb.setExtensionName("Legacy proxy listener");
        IExtensionHelpers h = cb.getHelpers();
        cb.registerProxyListener(new IProxyListener() {
            public void processProxyMessage(boolean isRequest, IInterceptedProxyMessage message) {
                if (!isRequest) return;
                IHttpRequestResponse info = message.getMessageInfo();
                String raw = new String(info.getRequest(), StandardCharsets.ISO_8859_1);
                if (raw.startsWith("GET /drop")) {
                    message.setInterceptAction(IInterceptedProxyMessage.ACTION_DROP);
                    return;
                }
                int end = raw.indexOf("\r\n");
                String edited = raw.substring(0, end) + "\r\nX-Legacy-Proxy: " + message.getMessageReference()
                        + raw.substring(end);
                info.setRequest(edited.getBytes(StandardCharsets.ISO_8859_1));
            }
        });
        cb.printOutput("proxy listener registered");
    }

    @Override
    public void initialize(MontoyaApi api) {}
}
