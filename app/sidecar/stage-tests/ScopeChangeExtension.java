// Row 20: a registered scope change handler hears a change WebProbe's own UI
// made, not only the extension's own includeInScope/excludeFromScope calls.
// A purpose-built test extension, not evidence of unmodified BApp parity.
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

public class ScopeChangeExtension implements BurpExtension {
    private int heard;

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Scope change regression");
        api.scope().registerScopeChangeHandler(change -> {
            heard++;
            api.logging().logToError("scope change heard: " + heard);
        });
        api.logging().logToError("scope change handler registered");
    }
}
