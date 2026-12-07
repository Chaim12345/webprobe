// A dual-entry class whose legacy entry throws: the Montoya entry must still
// run (the shim isolates the two entries). Compiled against the user-supplied
// Burp jar by the ext_host tests.

import burp.IBurpExtender;
import burp.IBurpExtenderCallbacks;
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

public class DualEntryLegacyThrowsExtension implements BurpExtension, IBurpExtender {
    @Override
    public void registerExtenderCallbacks(IBurpExtenderCallbacks cb) {
        throw new IllegalStateException("legacy entry failed on purpose");
    }

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Legacy Throws");
        api.logging().logToOutput("montoya entry ran after a failed legacy entry");
    }
}
