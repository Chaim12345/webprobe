// MX-5: messages for one lane are handled in the order WebProbe wrote them,
// also when some of what is between them goes through the bridge's main loop,
// and a message that comes after the shutdown does not cut an unloading
// handler off from WebProbe. Requests carry X-N, counting from 0; the one with
// X-End is answered with what was seen, in its notes. One with X-Echo comes back
// with a header more, so its body goes both ways.
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.handler.*;

public class LaneOrderExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("lane order");
        int[] seen = new int[1];
        StringBuilder wrong = new StringBuilder();
        api.http().registerHttpHandler(new HttpHandler() {
            @Override
            public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent req) {
                String n = req.headerValue("X-N");
                if (n != null) {
                    if (Integer.parseInt(n) != seen[0]) wrong.append(" ").append(n).append(" at ").append(seen[0]);
                    seen[0]++;
                }
                if (req.hasHeader("X-Echo")) return RequestToBeSentAction.continueWith(req.withAddedHeader("X-Back", "1"));
                if (!req.hasHeader("X-End")) return RequestToBeSentAction.continueWith(req);
                return RequestToBeSentAction.continueWith(req, req.annotations().withNotes(seen[0] + " seen, wrong:" + wrong));
            }

            @Override
            public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived res) {
                return ResponseReceivedAction.continueWith(res);
            }
        });
        api.extension().registerUnloadingHandler(() -> {
            try {
                Thread.sleep(300);
                api.scope().isInScope("http://qa.test/");
                api.logging().logToError("unloading handler: answered");
            } catch (Exception e) {
                api.logging().logToError("unloading handler: " + e);
            }
        });
    }
}
