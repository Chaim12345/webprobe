// #1769, #2028: editors that follow the message shown. "Same" handles paths
// under /a. As some real ones do, it says it changed a message before it was
// touched, and each time it is asked for the request it gives another one
// (/a/done1, /a/done2). "Other" handles everything and logs what it gets; a
// response editor is named "Same" too. A message at /a/edit is clicked in
// "Same" a little later.
// Compiled by the ext_host tests.

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.ui.Selection;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedHttpRequestEditor;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedHttpResponseEditor;

import java.awt.Component;
import java.awt.event.MouseEvent;
import java.util.function.Consumer;
import java.util.function.Predicate;
import javax.swing.JLabel;
import javax.swing.JTextArea;
import javax.swing.Timer;

public class EditorFollowExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Editor follow");
        api.userInterface().registerHttpRequestEditorProvider(ctx ->
                editor("Same", r -> r.path().startsWith("/a"), r -> {}));
        api.userInterface().registerHttpRequestEditorProvider(ctx ->
                editor("Other", r -> true, r -> api.logging().logToOutput("other " + r.path())));
        api.userInterface().registerHttpResponseEditorProvider(ctx -> {
            JTextArea area = new JTextArea();
            return new ExtensionProvidedHttpResponseEditor() {
                public HttpResponse getResponse() { return null; }
                public void setRequestResponse(HttpRequestResponse rr) {}
                public boolean isEnabledFor(HttpRequestResponse rr) { return true; }
                public String caption() { return "Same"; }
                public Component uiComponent() { return area; }
                public Selection selectedData() { return null; }
                public boolean isModified() { return false; }
            };
        });
    }

    private static ExtensionProvidedHttpRequestEditor editor(String caption, Predicate<HttpRequest> handles, Consumer<HttpRequest> got) {
        JLabel area = new JLabel();
        HttpRequest[] now = new HttpRequest[1];
        int[] asked = new int[1];
        Timer click = new Timer(300, e -> {
            if (now[0].path().equals("/a/edit")) area.dispatchEvent(new MouseEvent(area, MouseEvent.MOUSE_PRESSED, 0, 0, 1, 1, 1, false));
        });
        click.setRepeats(false);
        return new ExtensionProvidedHttpRequestEditor() {
            public HttpRequest getRequest() { return now[0].withPath("/a/done" + ++asked[0]); }
            public void setRequestResponse(HttpRequestResponse rr) { now[0] = rr.request(); click.restart(); got.accept(now[0]); }
            public boolean isEnabledFor(HttpRequestResponse rr) { return handles.test(rr.request()); }
            public String caption() { return caption; }
            public Component uiComponent() { return area; }
            public Selection selectedData() { return null; }
            public boolean isModified() { return caption.equals("Same"); }
        };
    }
}
