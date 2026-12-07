// Stand-in where the legacy entry throws: initialize must still run. See
// StandInDualEntryExtension for how the stand-in interface is found.

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

public class StandInLegacyFailsExtension implements BurpExtension, StandInLegacyEntry {
    @Override
    public void registerExtenderCallbacks(Object token) {
        throw new IllegalStateException("stand-in legacy entry failed on purpose");
    }

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Stand In Fails");
        api.logging().logToOutput("stand-in initialize ran after a failed legacy entry");
    }
}

interface StandInLegacyEntry {
    void registerExtenderCallbacks(Object token);
}
