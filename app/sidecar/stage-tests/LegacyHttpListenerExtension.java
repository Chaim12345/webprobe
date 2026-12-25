// Legacy IBurpExtenderCallbacks.registerHttpListener (#2156): the listener
// runs for an exchange without notes, and the header it changes reaches the
// message. Dual entry, compiled against the user-supplied Burp jar; no legacy
// interface source is committed.

import burp.IBurpExtender;
import burp.IBurpExtenderCallbacks;
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

import java.nio.charset.StandardCharsets;

public class LegacyHttpListenerExtension implements BurpExtension, IBurpExtender {
    @Override
    public void registerExtenderCallbacks(IBurpExtenderCallbacks cb) {
        cb.setExtensionName("Legacy HTTP listener");
        cb.registerHttpListener((toolFlag, isRequest, info) -> {
            byte[] raw = isRequest ? info.getRequest() : info.getResponse();
            byte[] edited = new String(raw, StandardCharsets.ISO_8859_1)
                    .replace("X-Tag: old", "X-Tag: listener")
                    .getBytes(StandardCharsets.ISO_8859_1);
            if (isRequest) {
                info.setRequest(edited);
            } else {
                info.setResponse(edited);
                info.setComment("seen, was '" + info.getComment() + "'");
            }
        });
        cb.printOutput("http listener registered");
    }

    @Override
    public void initialize(MontoyaApi api) {}
}
