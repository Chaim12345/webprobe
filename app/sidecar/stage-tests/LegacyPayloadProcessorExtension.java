// Legacy IBurpExtenderCallbacks.registerIntruderPayloadProcessor (#656): an
// extension of the old API registers a processor, and WebProbe runs it as an
// Intruder payload processor. Dual entry, compiled against the user-supplied
// Burp jar; no legacy interface source is committed.

import burp.IBurpExtender;
import burp.IBurpExtenderCallbacks;
import burp.IIntruderPayloadProcessor;
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

import java.nio.charset.StandardCharsets;

public class LegacyPayloadProcessorExtension implements BurpExtension, IBurpExtender {
    @Override
    public void registerExtenderCallbacks(IBurpExtenderCallbacks cb) {
        cb.setExtensionName("Legacy payload processor");
        cb.registerIntruderPayloadProcessor(new IIntruderPayloadProcessor() {
            public String getProcessorName() { return "Legacy args"; }
            public byte[] processPayload(byte[] current, byte[] original, byte[] base) {
                String s = new String(current, StandardCharsets.ISO_8859_1) + "|"
                        + new String(original, StandardCharsets.ISO_8859_1) + "|"
                        + new String(base, StandardCharsets.ISO_8859_1);
                return s.getBytes(StandardCharsets.ISO_8859_1);
            }
        });
        cb.printOutput("processor registered");
    }

    @Override
    public void initialize(MontoyaApi api) {}
}
