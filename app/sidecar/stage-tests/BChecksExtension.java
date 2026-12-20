// R-20: scanner().bChecks().importBCheck through the public Montoya API:
// a valid script loads without errors, an invalid one is refused with
// errors reported, and neither disturbs the other.
// A purpose-built test extension, not evidence of unmodified BApp parity.
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.scanner.bchecks.BCheckImportResult;

public class BChecksExtension implements BurpExtension {
    private static void check(boolean ok, String message) {
        if (!ok) throw new AssertionError(message);
    }

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("BChecks regression");
        var bchecks = api.scanner().bChecks();
        String script = """
metadata:
 language: v2-beta
 name: "Imported passive check"
 description: "Checks responses for leaked AWS Access Key IDs"
 tags: "passive"
given response then
 if {latest.response} matches "AKIA[0-9A-Z]{16}" then
 report issue:
 severity: high
 confidence: firm
 detail: "Leaked AWS Access Key ID."
 remediation: "Replace your keys and ensure keys are no longer revealed."
 end if
""";
        var ok = bchecks.importBCheck(script);
        check(ok.status() == BCheckImportResult.Status.LOADED_WITHOUT_ERRORS,
                "valid import status: " + ok.status() + " " + ok.importErrors());
        check(ok.importErrors().isEmpty(), "valid import has no errors");
        var bad = bchecks.importBCheck("this is not a bcheck");
        check(bad.status() == BCheckImportResult.Status.LOADED_WITH_ERRORS,
                "invalid import status: " + bad.status());
        check(!bad.importErrors().isEmpty(), "invalid import reports errors");
        api.logging().logToOutput("bchecks regression passed");
    }
}
