// Notes and colours set on the items an extension lists are kept on their rows,
// as Burp keeps them (#1864). Compiled by the ext_host tests.

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import burp.api.montoya.proxy.ProxyWebSocketMessage;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import burp.api.montoya.ui.contextmenu.InvocationType;
import burp.api.montoya.ui.contextmenu.WebSocketContextMenuEvent;
import java.awt.Component;
import java.util.List;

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
        api.userInterface().registerContextMenuItemsProvider(new ContextMenuItemsProvider() {
            @Override
            public List<Component> provideMenuItems(ContextMenuEvent event) {
                for (HttpRequestResponse message : event.selectedRequestResponses()) {
                    api.logging().logToError("annotate menu=" + message.annotations().notes() + "," + message.annotations().highlightColor());
                    message.annotations().setNotes("from the menu");
                }
                for (AuditIssue issue : event.selectedIssues()) {
                    api.logging().logToError("annotate issue=" + issue.name() + "," + issue.severity() + "," + issue.baseUrl() + "," + event.isFrom(InvocationType.SCANNER_RESULTS));
                }
                return List.of();
            }

            @Override
            public List<Component> provideMenuItems(WebSocketContextMenuEvent event) {
                event.selectedWebSocketMessages().get(0).annotations().setHighlightColor(HighlightColor.RED);
                return List.of();
            }
        });
        api.logging().logToError("annotate theme=" + api.userInterface().currentTheme());
        api.logging().logToError("annotate done");
    }
}
