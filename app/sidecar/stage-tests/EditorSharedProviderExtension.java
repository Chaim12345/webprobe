// #994 review: an editor provider that is registered more than once, or as
// both an HTTP and a WebSocket editor, keeps its editor (and tab) of each kind
// until its last registration of that kind is withdrawn. Three context-menu
// items withdraw the WebSocket registration, one of the two request
// registrations, and the last request registration. Compiled by the ext_host
// tests.

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Registration;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.ui.Selection;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import burp.api.montoya.ui.contextmenu.WebSocketMessage;
import burp.api.montoya.ui.editor.extension.EditorCreationContext;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedHttpRequestEditor;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedWebSocketMessageEditor;
import burp.api.montoya.ui.editor.extension.HttpRequestEditorProvider;
import burp.api.montoya.ui.editor.extension.WebSocketMessageEditorProvider;

import java.awt.Component;
import java.util.List;
import javax.swing.JMenuItem;
import javax.swing.JTextArea;

public class EditorSharedProviderExtension implements BurpExtension {
    /** One object that is both kinds of editor provider. */
    static final class Both implements HttpRequestEditorProvider, WebSocketMessageEditorProvider {
        public ExtensionProvidedHttpRequestEditor provideHttpRequestEditor(EditorCreationContext ctx) {
            JTextArea area = new JTextArea();
            return new ExtensionProvidedHttpRequestEditor() {
                public HttpRequest getRequest() { return null; }
                public void setRequestResponse(HttpRequestResponse rr) {}
                public boolean isEnabledFor(HttpRequestResponse rr) { return true; }
                public String caption() { return "Shared http"; }
                public Component uiComponent() { return area; }
                public Selection selectedData() { return null; }
                public boolean isModified() { return false; }
            };
        }

        public ExtensionProvidedWebSocketMessageEditor provideMessageEditor(EditorCreationContext ctx) {
            JTextArea area = new JTextArea();
            return new ExtensionProvidedWebSocketMessageEditor() {
                public burp.api.montoya.core.ByteArray getMessage() { return null; }
                public void setMessage(WebSocketMessage m) {}
                public boolean isEnabledFor(WebSocketMessage m) { return true; }
                public String caption() { return "Shared ws"; }
                public Component uiComponent() { return area; }
                public Selection selectedData() { return null; }
                public boolean isModified() { return false; }
            };
        }
    }

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Editor shared provider");
        Both both = new Both();
        Registration firstRequest = api.userInterface().registerHttpRequestEditorProvider(both);
        Registration lastRequest = api.userInterface().registerHttpRequestEditorProvider(both);
        Registration ws = api.userInterface().registerWebSocketMessageEditorProvider(both);
        api.userInterface().registerContextMenuItemsProvider(new ContextMenuItemsProvider() {
            public List<Component> provideMenuItems(ContextMenuEvent event) {
                JMenuItem dropWs = new JMenuItem("Drop ws");
                dropWs.addActionListener(e -> ws.deregister());
                JMenuItem dropOne = new JMenuItem("Drop one request");
                dropOne.addActionListener(e -> firstRequest.deregister());
                JMenuItem dropLast = new JMenuItem("Drop last request");
                dropLast.addActionListener(e -> lastRequest.deregister());
                return List.of(dropWs, dropOne, dropLast);
            }
        });
    }
}
