// Jar-free stand-in for the dual-entry order and isolation contract. It
// implements its own package-private StandInLegacyEntry interface, declared in this file with a
// neutral one-method shape (nothing from Burp's API); the shim is pointed at
// that name by its test-only system property. Proves: one instance, the
// legacy entry first, then initialize. The real names and the real callbacks
// are proven by the jar-dependent tests (docs/specs/legacy-shim-lane-gate.md).

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

public class StandInDualEntryExtension implements BurpExtension, StandInLegacyEntry {
    private static int instances;
    private boolean legacyRan;

    public StandInDualEntryExtension() {
        instances++;
    }

    @Override
    public void registerExtenderCallbacks(Object token) {
        legacyRan = true;
        System.err.println("stand-in legacy entry ran, token=" + token);
    }

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Stand In");
        api.logging().logToOutput("stand-in initialize after legacy=" + legacyRan + " instances=" + instances);
    }
}

interface StandInLegacyEntry {
    void registerExtenderCallbacks(Object token);
}
