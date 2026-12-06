// R-20: burpSuite().exportUserOptionsAsJson / importUserOptionsFromJson and
// shutdown() through the public Montoya API.
// A purpose-built test extension, not evidence of unmodified BApp parity.
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

public class UserOptionsExtension implements BurpExtension {
    private static void check(boolean ok, String message) {
        if (!ok) throw new AssertionError(message);
    }

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("User options regression");
        String all = api.burpSuite().exportUserOptionsAsJson();
        check(all.contains("\"user_options\"") && all.contains("\"api\""), "everything: " + all);
        String part = api.burpSuite().exportUserOptionsAsJson("user_options.misc.api");
        check(part.contains("\"port\"") && part.contains("\"enabled\""), "one path: " + part);
        // Import: the modelled API settings are stored and show in the
        // next export.
        api.burpSuite().importUserOptionsFromJson("{\"user_options\":{\"misc\":{\"api\":{\"port\":9999,\"enabled\":true}}}}");
        String after = api.burpSuite().exportUserOptionsAsJson("user_options.misc.api");
        check(after.matches("(?s).*\"port\"\\s*:\\s*9999.*"), "port stored after import: " + after);
        check(after.matches("(?s).*\"enabled\"\\s*:\\s*true.*"), "enabled stored after import: " + after);
        // Text that is not JSON is refused.
        boolean refused = false;
        try {
            api.burpSuite().importUserOptionsFromJson("not json");
        } catch (RuntimeException e) {
            refused = true;
        }
        check(refused, "invalid JSON is refused");
        // shutdown() is not modelled: WebProbe does not let an extension
        // terminate the host application.
        boolean shutdownRefused = false;
        try {
            api.burpSuite().shutdown();
        } catch (UnsupportedOperationException e) {
            shutdownRefused = e.getMessage() != null && e.getMessage().contains("not supported by WebProbe");
        }
        check(shutdownRefused, "shutdown is unsupported");
        api.logging().logToError("user options regression passed");
    }
}
