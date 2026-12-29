// The old API's other hooks (#633): scanner and scope listeners, an insertion
// point provider, a payload generator, a session handling action and the
// Collaborator client. Dual entry, compiled against the user-supplied Burp
// jar; no legacy interface source is committed.

import burp.IBurpCollaboratorClientContext;
import burp.IBurpCollaboratorInteraction;
import burp.IBurpExtender;
import burp.IBurpExtenderCallbacks;
import burp.IExtensionHelpers;
import burp.IHttpRequestResponse;
import burp.IIntruderAttack;
import burp.IIntruderPayloadGenerator;
import burp.IIntruderPayloadGeneratorFactory;
import burp.IScanIssue;
import burp.IScannerCheck;
import burp.IScannerInsertionPoint;
import burp.IScannerListener;
import burp.IScopeChangeListener;
import burp.ISessionHandlingAction;
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.List;

public class LegacyHooksExtension implements BurpExtension, IBurpExtender {
    private static final Charset L1 = StandardCharsets.ISO_8859_1;

    private static String line(byte[] message) { return new String(message, L1).split("\r\n")[0]; }

    /** The extension's own kind of point, which its check looks for. */
    static final class OwnPoint implements IScannerInsertionPoint {
        public String getInsertionPointName() { return "own"; }
        public String getBaseValue() { return "base"; }
        public byte[] buildRequest(byte[] payload) { return ("GET /own/" + new String(payload, L1) + " HTTP/1.1\r\n\r\n").getBytes(L1); }
        public int[] getPayloadOffsets(byte[] payload) { return new int[] { 9, 9 + payload.length }; }
        public byte getInsertionPointType() { return IScannerInsertionPoint.INS_EXTENSION_PROVIDED; }
    }

    @Override
    public void registerExtenderCallbacks(IBurpExtenderCallbacks cb) {
        cb.setExtensionName("Legacy hooks");
        IExtensionHelpers helpers = cb.getHelpers();
        IScannerListener listener = new IScannerListener() {
            public void newScanIssue(IScanIssue i) { cb.printOutput("issue: " + i.getIssueName() + " @ " + i.getUrl() + " " + i.getHttpMessages().length); }
        };
        cb.registerScannerListener(listener);
        cb.registerScopeChangeListener(new IScopeChangeListener() {
            public void scopeChanged() { cb.printOutput("scope changed"); }
        });
        cb.registerIntruderPayloadGeneratorFactory(new IIntruderPayloadGeneratorFactory() {
            public String getGeneratorName() { return "Old numbers"; }
            public IIntruderPayloadGenerator createNewInstance(IIntruderAttack attack) {
                cb.printOutput("attack: " + line(attack.getRequestTemplate()) + " " + attack.getHttpService());
                int[] n = { 0 };
                return new IIntruderPayloadGenerator() {
                    public boolean hasMorePayloads() { return n[0] < 3; }
                    public byte[] getNextPayload(byte[] base) { return (new String(base, L1) + ++n[0]).getBytes(L1); }
                    public void reset() { n[0] = 0; }
                };
            }
        });
        cb.registerSessionHandlingAction(new ISessionHandlingAction() {
            public String getActionName() { return "Old action"; }
            public void performAction(IHttpRequestResponse current, IHttpRequestResponse[] macro) {
                String first = line(current.getRequest());
                current.setRequest((first + "\r\nX-Macro: " + (macro == null ? "none" : line(macro[0].getResponse())) + "\r\n\r\n").getBytes(L1));
            }
        });
        cb.registerScannerInsertionPointProvider(base -> List.of(new OwnPoint()));
        cb.registerScannerCheck(new IScannerCheck() {
            public List<IScanIssue> doPassiveScan(IHttpRequestResponse base) { return null; }
            public List<IScanIssue> doActiveScan(IHttpRequestResponse base, IScannerInsertionPoint point) {
                byte[] payload = "ZZ".getBytes(L1);
                int[] at = point.getPayloadOffsets(payload);
                byte[] built = point.buildRequest(payload);
                cb.printOutput("point: " + (point instanceof OwnPoint) + " " + line(built) + " " + new String(built, L1).substring(at[0], at[1]));
                return null;
            }
            public int consolidateDuplicateIssues(IScanIssue a, IScanIssue b) { return 0; }
        });
        cb.printOutput("listed: " + cb.getScannerListeners().contains(listener) + " " + cb.getScopeChangeListeners().size() + " "
                + cb.getIntruderPayloadGeneratorFactories().size() + " " + cb.getSessionHandlingActions().size() + " "
                + cb.getScannerInsertionPointProviders().size());
        IBurpCollaboratorClientContext collab = cb.createBurpCollaboratorClientContext();
        String full = collab.generatePayload(true), bare = collab.generatePayload(false);
        cb.printOutput("payloads: " + full + " " + bare + " @ " + collab.getCollaboratorServerLocation());
        for (IBurpCollaboratorInteraction i : collab.fetchCollaboratorInteractionsFor(full))
            cb.printOutput("one: " + i.getProperties());
        for (IBurpCollaboratorInteraction i : collab.fetchAllCollaboratorInteractions())
            cb.printOutput("rest: " + i.getProperty("interaction_id") + " " + i.getProperty("type") + " "
                    + line(helpers.base64Decode(i.getProperty("request"))) + " " + i.getProperty("nothing"));
        cb.printOutput("again: " + collab.fetchAllCollaboratorInteractions().size() + " " + collab.fetchAllInfiltratorInteractions().size());
        cb.printOutput("hooks done");
        // Removed on the scope change below: hears nothing after it.
        cb.registerScopeChangeListener(new IScopeChangeListener() {
            public void scopeChanged() { cb.removeScannerListener(listener); cb.printOutput("listeners left: " + cb.getScannerListeners().size()); }
        });
    }

    @Override
    public void initialize(MontoyaApi api) {}
}
