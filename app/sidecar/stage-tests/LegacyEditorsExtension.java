// The old API's message editor tabs (#633), and what goes with them: the
// issues of a context menu, the editors made for an extension, and helpers
// on real traffic. A request at /old/edit is changed in the tab, with a click,
// a little after it is shown. Dual entry, compiled against the user-supplied
// Burp jar; no legacy interface source is committed.

import burp.IBurpExtender;
import burp.IBurpExtenderCallbacks;
import burp.IContextMenuInvocation;
import burp.IExtensionHelpers;
import burp.IMessageEditorController;
import burp.IMessageEditorTab;
import burp.IMessageEditorTabFactory;
import burp.IResponseInfo;
import burp.IScanIssue;
import burp.ITextEditor;
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

import java.awt.Component;
import java.awt.event.MouseEvent;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import javax.swing.JLabel;
import javax.swing.JMenuItem;
import javax.swing.SwingUtilities;
import javax.swing.Timer;

public class LegacyEditorsExtension implements BurpExtension, IBurpExtender {
    private static final Charset L1 = StandardCharsets.ISO_8859_1;

    private static String line(byte[] message) { return message == null ? "none" : new String(message, L1).split("\r\n")[0]; }

    @Override
    public void registerExtenderCallbacks(IBurpExtenderCallbacks cb) {
        cb.setExtensionName("Legacy editors");
        IExtensionHelpers helpers = cb.getHelpers();
        IMessageEditorTabFactory factory = new IMessageEditorTabFactory() {
            public IMessageEditorTab createNewInstance(IMessageEditorController controller, boolean editable) {
                JLabel area = new JLabel();
                byte[][] now = { null };
                boolean[] changed = { false };
                Timer click = new Timer(300, e -> {
                    if (now[0] == null || !line(now[0]).contains("/old/edit")) return;
                    now[0] = new String(now[0], L1).replace("/old/edit", "/old/done").getBytes(L1);
                    changed[0] = true;
                    area.dispatchEvent(new MouseEvent(area, MouseEvent.MOUSE_PRESSED, 0, 0, 1, 1, 1, false));
                });
                click.setRepeats(false);
                return new IMessageEditorTab() {
                    public String getTabCaption() { return "Old tab"; }
                    public Component getUiComponent() { return area; }
                    public boolean isEnabled(byte[] content, boolean isRequest) {
                        return isRequest ? line(content).contains("/old") : line(controller.getRequest()).contains("/old");
                    }
                    public void setMessage(byte[] content, boolean isRequest) {
                        now[0] = content;
                        changed[0] = false;
                        cb.printOutput("tab: " + isRequest + " " + editable + " " + line(content) + " | " + line(controller.getRequest()) + " | "
                                + line(controller.getResponse()) + " | " + controller.getHttpService().getHost());
                        click.restart();
                    }
                    public byte[] getMessage() { return now[0]; }
                    public boolean isModified() { return changed[0]; }
                    public byte[] getSelectedData() { return null; }
                };
            }
        };
        cb.registerMessageEditorTabFactory(factory);
        cb.registerContextMenuFactory((IContextMenuInvocation inv) -> {
            IScanIssue[] issues = inv.getSelectedIssues();
            JMenuItem drop = new JMenuItem(issues == null ? "No issue" : issues.length + " " + issues[0].getIssueName());
            drop.addActionListener(e -> cb.removeMessageEditorTabFactory(factory));
            return List.of(drop);
        });
        cb.printOutput("removed beside the Swing thread: " + removedBesideTheSwingThread(cb));
        ITextEditor text = cb.createTextEditor();
        text.setText("a\u00e9".getBytes(L1));
        cb.printOutput("editor: " + text.isTextModified() + " " + text.getText().length + " " + text.getSelectionBounds().length + " " + (text.getSelectedText() == null));
        text.setText(null);
        cb.printOutput("emptied: " + text.getText().length);
        cb.printOutput("decoded: " + helpers.urlDecode("100%+%41%zz%4") + " " + helpers.bytesToString(helpers.urlDecode("%ff%".getBytes(L1))).length());
        IResponseInfo info = helpers.analyzeResponse("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n<html><body><p>x</p></body></html>".getBytes(L1));
        cb.printOutput("types: " + info.getStatedMimeType() + " " + info.getInferredMimeType());
        cb.printOutput("editors done");
    }

    /** Removes a tab factory, which waits for the Swing thread, while code
     *  there registers something else: neither may hold up the other. */
    private static boolean removedBesideTheSwingThread(IBurpExtenderCallbacks cb) {
        IMessageEditorTabFactory other = (controller, editable) -> null;
        cb.registerMessageEditorTabFactory(other);
        Thread remover = new Thread(() -> cb.removeMessageEditorTabFactory(other));
        remover.setDaemon(true);
        CountDownLatch registered = new CountDownLatch(1);
        SwingUtilities.invokeLater(() -> {
            try {
                for (int i = 0; i < 1000 && remover.getState() != Thread.State.WAITING; i++) Thread.sleep(5);
            } catch (InterruptedException e) { return; }
            cb.registerExtensionStateListener(() -> {});
            registered.countDown();
        });
        remover.start();
        try {
            remover.join(10_000);
            return !remover.isAlive() && registered.await(10, TimeUnit.SECONDS);
        } catch (InterruptedException e) { return false; }
    }

    @Override
    public void initialize(MontoyaApi api) {}
}
