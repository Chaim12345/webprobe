// #1769, #2028: editors that follow the message shown. "Same" handles paths
// under /a. As some real ones do, it says it changed a message before it was
// touched, and each time it is asked for the request it gives another one
// (/a/done1, /a/done2). A message at /a/edit is clicked in it a little later.
// The response editor of the same object is named "Same" too. "Other" handles
// everything and logs what it gets. Compiled by the ext_host tests.

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.ui.Selection;
import burp.api.montoya.ui.editor.extension.EditorCreationContext;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedHttpRequestEditor;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedHttpResponseEditor;
import burp.api.montoya.ui.editor.extension.HttpRequestEditorProvider;
import burp.api.montoya.ui.editor.extension.HttpResponseEditorProvider;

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
        Both same = new Both();
        api.userInterface().registerHttpRequestEditorProvider(same);
        api.userInterface().registerHttpRequestEditorProvider(ctx ->
                editor("Other", r -> true, r -> api.logging().logToOutput("other " + r.path())));
        api.userInterface().registerHttpResponseEditorProvider(same);
    }

    /** One object for the request and the response (#2033). */
    private static final class Both implements HttpRequestEditorProvider, HttpResponseEditorProvider {
        public ExtensionProvidedHttpRequestEditor provideHttpRequestEditor(EditorCreationContext ctx) {
            return editor("Same", r -> r.path().startsWith("/a"), r -> {});
        }

        public ExtensionProvidedHttpResponseEditor provideHttpResponseEditor(EditorCreationContext ctx) {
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
        }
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
