// Notes and colours set on the items an extension lists are kept on their rows,
// as Burp keeps them (#1864). Compiled by the ext_host tests.

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import burp.api.montoya.proxy.ProxyWebSocketMessage;

public class AnnotateExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Annotate");
        for (ProxyHttpRequestResponse item : api.proxy().history()) {
            item.annotations().setNotes("seen \"" + item.path() + "\"");
            item.annotations().setHighlightColor(HighlightColor.CYAN);
            api.logging().logToError("annotate contains=" + item.contains("seen", true));
        }
        for (ProxyHttpRequestResponse item : api.proxy().history()) {
            api.logging().logToError("annotate again=" + item.annotations().notes() + "," + item.annotations().highlightColor());
            // A copy is the extension's own.
            item.annotations().withNotes("copy").setNotes("copy of a copy");
        }
        for (ProxyWebSocketMessage message : api.proxy().webSocketHistory()) {
            message.annotations().setNotes("frame");
        }
        api.logging().logToError("annotate theme=" + api.userInterface().currentTheme());
        api.logging().logToError("annotate done");
    }
}
