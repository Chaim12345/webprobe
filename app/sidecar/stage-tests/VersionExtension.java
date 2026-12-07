// #627: burpSuite().version() reports an honest name and a Burp-shaped
// version (year.month.patch, nonzero build number, edition), so BApps that
// gate on the version, such as Sharpener, do not refuse to load.
// A purpose-built test extension, not evidence of unmodified BApp parity.
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.BurpSuiteEdition;
import burp.api.montoya.core.Version;

public class VersionExtension implements BurpExtension {
    private static void check(boolean ok, String message) {
        if (!ok) throw new AssertionError(message);
    }

    @Override
    public void initialize(MontoyaApi api) {
        Version v = api.burpSuite().version();
        check("WebProbe".equals(v.name()), "name is honest: " + v.name());
        check(v.major().matches("\\d{4}"), "major is a year: " + v.major());
        check(v.minor().matches("\\d{1,2}"), "minor is a month number: " + v.minor());
        check(v.build().matches("\\d+"), "build is numeric: " + v.build());
        // Sharpener decodes year/month/patch from a 17-digit buildNumber and
        // reads anything outside 10^16..10^17-1 as version 0.
        long n = v.buildNumber();
        check(n >= 10_000_000_000_000_000L && n <= 99_999_999_999_999_999L, "buildNumber is 17 digits: " + n);
        check(n / 10_000_000_000_000L == Long.parseLong(v.major()), "buildNumber year matches major: " + n);
        check(v.edition() == BurpSuiteEdition.COMMUNITY_EDITION, "edition: " + v.edition());
        check(Integer.parseInt(v.major()) >= 2023, "a version gate on year >= 2023 passes");
        check(v.toString().contains("WebProbe"), "toString names the product: " + v);
        api.logging().logToError("version regression passed: " + v);
    }
}
