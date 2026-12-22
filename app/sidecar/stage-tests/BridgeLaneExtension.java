// MX-5: what the bridge's faster dispatch must not change. Its HTTP handler
// does what the request's headers ask: X-Reenter makes a host call from inside
// the handler, X-Wait-Scope holds the http lane until the scope lane's handler
// runs, X-Sleep holds it for that many milliseconds. The notes carry the order
// in which the handler saw the requests, and how the wait ended.
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

public class BridgeLaneExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("bridge lanes");
        CountDownLatch scopeChanged = new CountDownLatch(1);
        AtomicInteger seen = new AtomicInteger();
        api.scope().registerScopeChangeHandler(change -> scopeChanged.countDown());
        api.http().registerHttpHandler(new HttpHandler() {
            @Override
            public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent req) {
                String notes = "seen " + seen.getAndIncrement();
                try {
                    if (req.hasHeader("X-Sleep")) Thread.sleep(Long.parseLong(req.headerValue("X-Sleep")));
                    if (req.hasHeader("X-Wait-Scope")) {
                        api.logging().logToError("bridge lanes: waiting");
                        notes = scopeChanged.await(10, TimeUnit.SECONDS) ? "released" : "not released";
                    }
                } catch (InterruptedException e) {
                    notes = "interrupted";
                }
                if (req.hasHeader("X-Reenter")) notes = "answered " + api.scope().isInScope(req.url());
                return RequestToBeSentAction.continueWith(req, req.annotations().withNotes(notes));
            }

            @Override
            public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived res) {
                return ResponseReceivedAction.continueWith(res);
            }
        });
    }
}
