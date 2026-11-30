// R-20: a registered hotkey's handler runs when WebProbe says the keys were
// pressed, with the message and selection it was pressed on, and a request
// it sets comes back. A purpose-built test extension, not evidence of
// unmodified BApp parity.
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.ui.contextmenu.InvocationType;
import burp.api.montoya.ui.hotkey.HotKey;
import burp.api.montoya.ui.hotkey.HotKeyContext;

public class HotKeyFireExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Hotkey fire regression");
        // In the message editor: tag the request with what the event said.
        api.userInterface().registerHotKeyHandler(HotKeyContext.HTTP_MESSAGE_EDITOR, HotKey.hotKey("Tag request", "Ctrl+Shift+U"), event -> {
            var editor = event.messageEditorRequestResponse().orElseThrow();
            var range = editor.selectionOffsets().orElseThrow();
            String value = event.toolType() + " " + editor.selectionContext() + " " + range.startIndexInclusive() + "-" + range.endIndexExclusive()
                    + " " + event.isFromTool(ToolType.REPEATER) + " " + event.isFrom(InvocationType.MESSAGE_EDITOR_REQUEST)
                    + " " + event.selectedRequestResponses().size();
            editor.setRequest(editor.requestResponse().request().withAddedHeader("X-Hotkey", value));
        });
        // On a table row: nothing to edit, the selected messages are given.
        api.userInterface().registerHotKeyHandler(HotKeyContext.PROXY_HTTP_HISTORY, "Ctrl+Alt+H", event -> {
            api.logging().logToError("history hotkey: " + event.selectedRequestResponses().size() + " "
                    + event.selectedRequestResponses().get(0).request().path() + " editor=" + event.messageEditorRequestResponse().isPresent());
        });
        // No context named.
        var any = api.userInterface().registerHotKeyHandler(HotKey.hotKey("Anywhere", "F9"), event -> { });
        // A handler that fails does not take the bridge down.
        api.userInterface().registerHotKeyHandler(HotKeyContext.HTTP_MESSAGE_EDITOR, "Ctrl+Shift+B", event -> { throw new IllegalStateException("handler failed on purpose"); });
        // A deregistered hotkey is no longer listed.
        var gone = api.userInterface().registerHotKeyHandler(HotKeyContext.ORGANIZER_ENTRIES, "Ctrl+Shift+G", event -> { });
        gone.deregister();
        if (gone.isRegistered() || !any.isRegistered()) throw new AssertionError("registration state");
        api.logging().logToError("hotkey fire extension ready");
    }
}
