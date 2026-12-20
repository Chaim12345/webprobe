// M4 row 4 (#612): bambda().importBambda(text) reaches WebProbe's library
// and reports its answer: LOADED_WITHOUT_ERRORS with no errors when the
// script was added, LOADED_WITH_ERRORS with the reason when it was not.
// A purpose-built test extension, not evidence of unmodified BApp parity.
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.bambda.BambdaImportResult;

public class BambdaImportExtension implements BurpExtension {
    private static void check(boolean ok, String message) {
        if (!ok) throw new AssertionError(message);
    }

    @Override
    public void initialize(MontoyaApi api) {
        String fields = "function: VIEW_FILTER\nlocation: PROXY_HTTP_HISTORY\nsource: return true;\n";
        BambdaImportResult good = api.bambda().importBambda("id: 1\nname: Server header\n" + fields);
        check(good.status() == BambdaImportResult.Status.LOADED_WITHOUT_ERRORS, "good status: " + good.status());
        check(good.importErrors().isEmpty(), "good errors: " + good.importErrors());
        // A file with every field reaches the library, which may refuse it.
        BambdaImportResult bad = api.bambda().importBambda("name: Server header\nid: 1\n" + fields);
        check(bad.status() == BambdaImportResult.Status.LOADED_WITH_ERRORS, "bad status: " + bad.status());
        check(bad.importErrors().equals(java.util.List.of("not a bambda: name: Server header")),
                "bad errors: " + bad.importErrors());
        // Text that is not a Bambda file is refused with Burp's field check.
        BambdaImportResult junk = api.bambda().importBambda("junk line\nsecond");
        check(junk.importErrors().equals(java.util.List.of("id is required", "name is required", "function is required", "location is required")),
                "junk errors: " + junk.importErrors());
        api.logging().logToError("bambda import regression passed");
    }
}
