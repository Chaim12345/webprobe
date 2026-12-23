// R-20: burpSuite().exportProjectOptionsAsJson and importProjectOptionsFromJson
// through the public Montoya API.
// A purpose-built test extension, not evidence of unmodified BApp parity.
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

public class ProjectOptionsExtension implements BurpExtension {
    private static void check(boolean ok, String message) {
        if (!ok) throw new AssertionError(message);
    }

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Project options regression");
        String all = api.burpSuite().exportProjectOptionsAsJson();
        check(all.contains("\"request_listeners\"") && all.contains("\"enable_http2\""), "everything: " + all);
        String part = api.burpSuite().exportProjectOptionsAsJson("project_options.http.http2");
        check(part.contains("\"enable_http2\"") && !part.contains("request_listeners"), "one path: " + part);
        String two = api.burpSuite().exportProjectOptionsAsJson("proxy.request_listeners", "no.such.path");
        check(two.contains("\"listener_port\"") && !two.contains("enable_keep_alive"), "two paths: " + two);
        // Import: the HTTP/2 switch is applied and shows in the next export.
        check(all.matches("(?s).*\"enable_http2\"\\s*:\\s*true.*"), "http2 starts on: " + all);
        api.burpSuite().importProjectOptionsFromJson("{\"http\":{\"http2\":{\"enable_http2\":false}}}");
        String off = api.burpSuite().exportProjectOptionsAsJson("project_options.http.http2");
        check(off.matches("(?s).*\"enable_http2\"\\s*:\\s*false.*"), "http2 is off after import: " + off);
        // A listener change and settings WebProbe does not model are left alone.
        api.burpSuite().importProjectOptionsFromJson("{\"proxy\":{\"request_listeners\":[{\"listener_port\":9}]},\"made_up\":{}}");
        check(!api.burpSuite().exportProjectOptionsAsJson("proxy.request_listeners").contains("\"listener_port\":9,"), "the listener was not changed");
        // Text that is not JSON is refused.
        boolean refused = false;
        try {
            api.burpSuite().importProjectOptionsFromJson("not json");
        } catch (RuntimeException e) {
            refused = true;
        }
        check(refused, "invalid JSON is refused");
        api.logging().logToError("project options regression passed");
    }
}
