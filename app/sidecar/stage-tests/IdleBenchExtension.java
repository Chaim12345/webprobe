// MX-5: an extension that registers no message handler, as one with only a tab
// or a menu does. What an exchange costs with it is what every such extension
// adds to the proxy.
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

public class IdleBenchExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("idle bench");
    }
}
