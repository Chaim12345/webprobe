// One legacy object registered for two hook types (#965, #966): it is an
// IHttpListener and an IIntruderPayloadProcessor. Registering it for the
// second hook must not be dropped as a duplicate, and removing it as an HTTP
// listener must leave the processor registered. Dual entry, compiled against
// the user-supplied Burp jar; no legacy interface source is committed.

import burp.IBurpExtender;
import burp.IBurpExtenderCallbacks;
import burp.IHttpListener;
import burp.IHttpRequestResponse;
import burp.IIntruderPayloadProcessor;
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

public class LegacyTwoHooksExtension implements BurpExtension, IBurpExtender {
    static final class Both implements IHttpListener, IIntruderPayloadProcessor {
        public void processHttpMessage(int tool, boolean isRequest, IHttpRequestResponse m) {}
        public String getProcessorName() { return "Both hooks"; }
        public byte[] processPayload(byte[] current, byte[] original, byte[] base) {
            return (new String(current) + "!").getBytes();
        }
    }

    @Override
    public void registerExtenderCallbacks(IBurpExtenderCallbacks cb) {
        cb.setExtensionName("Legacy two hooks");
        Both both = new Both();
        cb.registerHttpListener(both);
        cb.registerIntruderPayloadProcessor(both);
        int listed = cb.getHttpListeners().size();
        cb.removeHttpListener(both);
        cb.printOutput("both registered, http removed");
        cb.printOutput("http listed " + listed + " then " + cb.getHttpListeners().size());
        // Overlapping register and remove of the same object must leave the
        // list and the registrations in step (#965).
        Thread[] ts = new Thread[8];
        for (int t = 0; t < ts.length; t++) {
            ts[t] = new Thread(() -> {
                for (int i = 0; i < 200; i++) {
                    cb.registerHttpListener(both);
                    cb.registerIntruderPayloadProcessor(both);
                    cb.removeHttpListener(both);
                }
            });
            ts[t].start();
        }
        for (Thread t : ts) {
            try { t.join(); } catch (InterruptedException e) { throw new IllegalStateException(e); }
        }
        cb.removeHttpListener(both);
        cb.printOutput("stress http left " + cb.getHttpListeners().size());
    }

    @Override
    public void initialize(MontoyaApi api) {}
}