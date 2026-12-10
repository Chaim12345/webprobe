// Proxy history items' timingData() (#635): Burp builds it from the item's
// whole-millisecond timings (burp.Ziv6.timingData), and null when nothing
// was recorded (burp.Zgcw.Zh). Compiled by the ext_host tests.

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.handler.TimingData;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;

public class HistoryTimingExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("History timing");
        for (ProxyHttpRequestResponse item : api.proxy().history()) {
            TimingData t = item.timingData();
            if (t == null) {
                api.logging().logToError("htiming " + item.finalRequest().path() + " null");
                continue;
            }
            api.logging().logToError("htiming " + item.finalRequest().path()
                    + " start=" + (t.timeBetweenRequestSentAndStartOfResponse() == null ? null : t.timeBetweenRequestSentAndStartOfResponse().toNanos())
                    + " end=" + (t.timeBetweenRequestSentAndEndOfResponse() == null ? null : t.timeBetweenRequestSentAndEndOfResponse().toNanos())
                    + " sent=" + t.timeRequestSent().toInstant().toEpochMilli()
                    + " str=" + t);
        }
        api.logging().logToError("htiming done");
    }
}
