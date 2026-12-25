// #1769: editors that follow the message shown. "Same" handles paths under /a
// and has changed the request of a path that ends in /edit; "Other" handles
// everything and logs what it gets; a response editor is named "Same" too.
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
import java.util.function.Consumer;
import java.util.function.Predicate;
import javax.swing.JTextArea;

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
        JTextArea area = new JTextArea();
        HttpRequest[] now = new HttpRequest[1];
        return new ExtensionProvidedHttpRequestEditor() {
            public HttpRequest getRequest() { return now[0].withPath("/a/done"); }
            public void setRequestResponse(HttpRequestResponse rr) { now[0] = rr.request(); got.accept(now[0]); }
            public boolean isEnabledFor(HttpRequestResponse rr) { return handles.test(rr.request()); }
            public String caption() { return caption; }
            public Component uiComponent() { return area; }
            public Selection selectedData() { return null; }
            public boolean isModified() { return caption.equals("Same") && now[0].path().endsWith("/edit"); }
        };
    }
}
