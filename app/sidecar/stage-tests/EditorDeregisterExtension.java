// #994: an extension deregisters its editor providers; the editors the sidecar
// created for them are dropped too (no stale instance stays referenced). One
// request, one response and one WebSocket editor provider, and a context-menu
// item that deregisters all three. Compiled by the ext_host tests.

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Registration;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.ui.Selection;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import burp.api.montoya.ui.contextmenu.WebSocketMessage;
import burp.api.montoya.ui.editor.extension.EditorCreationContext;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedHttpRequestEditor;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedHttpResponseEditor;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedWebSocketMessageEditor;
import burp.api.montoya.ui.editor.extension.HttpRequestEditorProvider;
import burp.api.montoya.ui.editor.extension.HttpResponseEditorProvider;
import burp.api.montoya.ui.editor.extension.WebSocketMessageEditorProvider;

import java.awt.Component;
import java.util.List;
import javax.swing.JMenuItem;
import javax.swing.JTextArea;

public class EditorDeregisterExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Editor deregister");
        Registration req = api.userInterface().registerHttpRequestEditorProvider(new HttpRequestEditorProvider() {
            public ExtensionProvidedHttpRequestEditor provideHttpRequestEditor(EditorCreationContext ctx) {
                JTextArea area = new JTextArea();
                return new ExtensionProvidedHttpRequestEditor() {
                    public HttpRequest getRequest() { return null; }
                    public void setRequestResponse(HttpRequestResponse rr) {}
                    public boolean isEnabledFor(HttpRequestResponse rr) { return true; }
                    public String caption() { return "Gone req"; }
                    public Component uiComponent() { return area; }
                    public Selection selectedData() { return null; }
                    public boolean isModified() { return false; }
                };
            }
        });
        Registration resp = api.userInterface().registerHttpResponseEditorProvider(new HttpResponseEditorProvider() {
            public ExtensionProvidedHttpResponseEditor provideHttpResponseEditor(EditorCreationContext ctx) {
                JTextArea area = new JTextArea();
                return new ExtensionProvidedHttpResponseEditor() {
                    public HttpResponse getResponse() { return null; }
                    public void setRequestResponse(HttpRequestResponse rr) {}
                    public boolean isEnabledFor(HttpRequestResponse rr) { return true; }
                    public String caption() { return "Gone resp"; }
                    public Component uiComponent() { return area; }
                    public Selection selectedData() { return null; }
                    public boolean isModified() { return false; }
                };
            }
        });
        Registration ws = api.userInterface().registerWebSocketMessageEditorProvider(new WebSocketMessageEditorProvider() {
            public ExtensionProvidedWebSocketMessageEditor provideMessageEditor(EditorCreationContext ctx) {
                JTextArea area = new JTextArea();
                return new ExtensionProvidedWebSocketMessageEditor() {
                    public burp.api.montoya.core.ByteArray getMessage() { return null; }
                    public void setMessage(WebSocketMessage m) {}
                    public boolean isEnabledFor(WebSocketMessage m) { return true; }
                    public String caption() { return "Gone ws"; }
                    public Component uiComponent() { return area; }
                    public Selection selectedData() { return null; }
                    public boolean isModified() { return false; }
                };
            }
        });
        api.userInterface().registerContextMenuItemsProvider(new ContextMenuItemsProvider() {
            public List<Component> provideMenuItems(ContextMenuEvent event) {
                JMenuItem drop = new JMenuItem("Drop editors");
                drop.addActionListener(e -> {
                    req.deregister();
                    resp.deregister();
                    ws.deregister();
                });
                return List.of(drop);
            }
        });
    }
}
