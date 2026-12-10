// proxy().history() items against Burp 2026.7.3 (#635). Burp's item
// (burp.Ziv6) returns the final, edited request from request() and
// finalRequest(), the response as the server sent it from response() and
// originalResponse(), searches the notes before the messages in contains(),
// takes mimeType() from the history row and shows time() in the system zone
// (qa/burp-captures-2026-12-09/proxy-history/). Compiled by the ext_host tests.

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import java.util.regex.Pattern;

public class HistoryItemExtension implements BurpExtension {
    static String t(java.util.concurrent.Callable<Object> c) {
        try { Object o = c.call(); return String.valueOf(o); } catch (Throwable e) { return "throws " + e.getClass().getSimpleName(); }
    }

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("History items");
        for (ProxyHttpRequestResponse x : api.proxy().history()) {
            String p = "hist " + x.path() + " ";
            api.logging().logToError(p + "edited=" + t(x::edited) + " hasResponse=" + t(x::hasResponse) + " mime=" + t(x::mimeType)
                    + " reqEdit=" + t(() -> x.request().hasHeader("X-Edited-Req")) + " finalEdit=" + t(() -> x.finalRequest().hasHeader("X-Edited-Req"))
                    + " respEdit=" + t(() -> x.response() != null && x.response().hasHeader("X-Edited-Resp"))
                    + " origEdit=" + t(() -> x.originalResponse() != null && x.originalResponse().hasHeader("X-Edited-Resp"))
                    + " notes=" + t(() -> x.contains("NEEDLE", false) + "," + x.contains("NEEDLE", true) + "," + x.contains(Pattern.compile("needle")))
                    + " body=" + t(() -> x.contains("ok", true))
                    + " zone=" + t(() -> x.time().getZone().equals(java.time.ZoneId.systemDefault()))
                    + " svc=" + t(x::httpServiceString));
        }
        api.logging().logToError("hist done");
    }
}
