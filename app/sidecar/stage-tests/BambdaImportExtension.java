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
        BambdaImportResult good = api.bambda().importBambda("id: 1\nname: Server header\n");
        check(good.status() == BambdaImportResult.Status.LOADED_WITHOUT_ERRORS, "good status: " + good.status());
        check(good.importErrors().isEmpty(), "good errors: " + good.importErrors());
        BambdaImportResult bad = api.bambda().importBambda("junk line\nsecond");
        check(bad.status() == BambdaImportResult.Status.LOADED_WITH_ERRORS, "bad status: " + bad.status());
        check(bad.importErrors().size() == 1 && bad.importErrors().get(0).equals("not a bambda: junk line"),
                "bad errors: " + bad.importErrors());
        api.logging().logToError("bambda import regression passed");
    }
}
