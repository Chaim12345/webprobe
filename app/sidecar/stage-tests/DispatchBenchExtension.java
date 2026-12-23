// #629 M0 follow-up: the measurement extension. Its HTTP handler passes
// each request on unchanged, so the host times the real ext_host round trip.
// With X-Reenter it first makes one host call (scope().isInScope) from inside
// the handler: a re-entrant call. With X-Baseline it times 200,000 calls of a
// bridged value object's accessor on the Java side only (no wire) and logs
// the ns per call. With X-Stamp it returns System.nanoTime() (CLOCK_MONOTONIC on
// Linux, the clock Rust's Instant reads) in the notes as it leaves the handler,
// so the host splits the round trip into its two legs. With X-Edit it adds a
// header, so the whole message goes back. A purpose-built test
// extension, not BApp evidence.
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;

public class DispatchBenchExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("dispatch bench");
        api.http().registerHttpHandler(new HttpHandler() {
            @Override
            public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent req) {
                if (req.hasHeader("X-Reenter")) api.scope().isInScope(req.url());
                if (req.hasHeader("X-Baseline")) {
                    int n = 200_000;
                    int sink = 0;
                    for (int i = 0; i < 20_000; i++) sink += req.method().length();
                    long t0 = System.nanoTime();
                    for (int i = 0; i < n; i++) sink += req.method().length();
                    long ns = System.nanoTime() - t0;
                    api.logging().logToError("m0 baseline: " + n + " calls, " + (ns / n) + " ns/call (sink " + sink + ")");
                }
                if (req.hasHeader("X-Edit")) return RequestToBeSentAction.continueWith(req.withAddedHeader("X-Edited", "1"));
                if (req.hasHeader("X-Stamp")) {
                    return RequestToBeSentAction.continueWith(req, req.annotations().withNotes(String.valueOf(System.nanoTime())));
                }
                return RequestToBeSentAction.continueWith(req);
            }

            @Override
            public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived res) {
                return ResponseReceivedAction.continueWith(res);
            }
        });
        api.logging().logToError("dispatch bench ready");
    }
}
