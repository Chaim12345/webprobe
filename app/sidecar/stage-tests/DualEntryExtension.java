// Dual-entry stage test: one class that implements both the Montoya
// BurpExtension and the legacy IBurpExtender, as Turbo Intruder, Param Miner
// and Smuggler do. Real Burp 2026.3.3 (docs/specs/legacy-shim-probe.md) runs
// registerExtenderCallbacks first, then initialize, on one instance. This is
// compiled against the user-supplied Burp jar; no legacy interface source is
// committed.

import burp.IBurpExtender;
import burp.IBurpExtenderCallbacks;
import burp.IContextMenuFactory;
import burp.IContextMenuInvocation;
import burp.IExtensionHelpers;
import burp.IExtensionStateListener;
import burp.IHttpListener;
import burp.IHttpRequestResponse;
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

import javax.swing.JMenuItem;
import java.util.List;

public class DualEntryExtension
        implements BurpExtension, IBurpExtender, IHttpListener, IContextMenuFactory, IExtensionStateListener {
    private boolean legacyRan;
    private IBurpExtenderCallbacks callbacks;

    @Override
    public void registerExtenderCallbacks(IBurpExtenderCallbacks cb) {
        callbacks = cb;
        legacyRan = true;
        cb.setExtensionName("Dual Entry");
        IExtensionHelpers h = cb.getHelpers();
        cb.printOutput("legacy entry first: helpers=" + (h != null));
        String enc = h.urlEncode("a b&c");
        String b64 = h.base64Encode("hi");
        cb.printOutput("legacy helpers: " + enc + " " + b64 + " " + h.bytesToString(h.base64Decode(b64)));
        cb.registerHttpListener(this);
        cb.registerContextMenuFactory(this);
        cb.registerExtensionStateListener(this);
        cb.printError("legacy stderr line");
    }

    @Override
    public void initialize(MontoyaApi api) {
        api.logging().logToOutput("montoya entry after legacy=" + legacyRan);
    }

    @Override
    public void processHttpMessage(int toolFlag, boolean messageIsRequest, IHttpRequestResponse m) {}

    @Override
    public List<JMenuItem> createMenuItems(IContextMenuInvocation invocation) {
        return List.of(new JMenuItem("Dual Entry item"));
    }

    @Override
    public void extensionUnloaded() {
        callbacks.printOutput("legacy unloaded");
    }
}
