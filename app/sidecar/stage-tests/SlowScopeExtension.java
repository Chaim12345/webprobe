// #777: a scope change handler that is slow must not hold up the extension's
// hotkeys and menus (they run on another lane), and a burst of scope changes
// that arrives while it runs is delivered as one more call, not one each.
// A purpose-built test extension, not evidence of unmodified BApp parity.
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.ui.hotkey.HotKeyContext;

public class SlowScopeExtension implements BurpExtension {
    private int heard;

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Slow scope regression");
        api.userInterface().registerHotKeyHandler(HotKeyContext.PROXY_HTTP_HISTORY, "Ctrl+Alt+H", event -> api.logging().logToError("hotkey ran"));
        api.scope().registerScopeChangeHandler(change -> {
            int n = ++heard;
            api.logging().logToError("scope start " + n);
            if (n == 1) {
                try {
                    Thread.sleep(2000);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            api.logging().logToError("scope end " + n);
        });
        api.logging().logToError("slow scope ready");
    }
}
