// #777: a scope change handler that is slow must not hold up the extension's
// hotkeys and menus (they run on another lane; the first call blocks until
// the hotkey has run, so a handler on the hotkey's lane would time out), and a burst of scope changes
// that arrives while it runs is delivered as one more call, not one each.
// A purpose-built test extension, not evidence of unmodified BApp parity.
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.ui.hotkey.HotKeyContext;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

public class SlowScopeExtension implements BurpExtension {
    private int heard;
    // The first scope call waits here until the hotkey has run, so "the
    // hotkey ran while the handler was still in its call" is an order of log
    // lines, not a race against a sleep.
    private final CountDownLatch hotkeyRan = new CountDownLatch(1);

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Slow scope regression");
        api.userInterface().registerHotKeyHandler(HotKeyContext.PROXY_HTTP_HISTORY, "Ctrl+Alt+H", event -> {
            api.logging().logToError("hotkey ran");
            hotkeyRan.countDown();
        });
        api.scope().registerScopeChangeHandler(change -> {
            int n = ++heard;
            api.logging().logToError("scope start " + n);
            if (n == 1) {
                try {
                    if (!hotkeyRan.await(20, TimeUnit.SECONDS)) {
                        api.logging().logToError("scope gate timed out");
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            api.logging().logToError("scope end " + n);
        });
        api.logging().logToError("slow scope ready");
    }
}
