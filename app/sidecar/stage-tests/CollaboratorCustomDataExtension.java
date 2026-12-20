// R-20: CollaboratorClient.generatePayload(customData) through the public
// Montoya API: custom data comes back on the payload, with and without
// WITHOUT_SERVER_LOCATION, and is absent when none was given.
// A purpose-built test extension, not evidence of unmodified BApp parity.
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.collaborator.PayloadOption;

public class CollaboratorCustomDataExtension implements BurpExtension {
    private static void check(boolean ok, String message) {
        if (!ok) throw new AssertionError(message);
    }

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Collaborator custom data regression");
        var client = api.collaborator().createClient();
        var withCustom = client.generatePayload("my-marker-123");
        check(withCustom.customData().isPresent()
                && withCustom.customData().get().equals("my-marker-123"),
                "payload custom data: " + withCustom.customData());
        check(withCustom.id().toString().equals("custom1"), "custom payload id");
        var plain = client.generatePayload();
        check(plain.customData().isEmpty(), "no custom data when none given");
        // The default generator has no custom-data overload (PayloadOption
        // only); its WITHOUT_SERVER_LOCATION path is covered by
        // PayloadOptionsExtension.
        var bare = client.generatePayload("bare-marker", PayloadOption.WITHOUT_SERVER_LOCATION);
        check(bare.server().isEmpty(), "bare payload must not report server metadata");
        check(bare.customData().isPresent() && bare.customData().get().equals("bare-marker"),
                "bare custom data");
        check(bare.toString().equals("custom3"), "bare payload text is the id only: " + bare);
        api.logging().logToOutput("collaborator custom data regression passed");
    }
}
