// #1847: an HTTP handler that takes as long as the request says. X-Sleep is
// how many milliseconds it sleeps, X-Send the port of a server on this machine
// it sends a request of its own to first. What it handled comes back with
// X-Done. It saves something only when it is unloaded.
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.handler.*;
import burp.api.montoya.http.message.requests.HttpRequest;

public class SlowHandlerExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("slow handler");
        api.extension().registerUnloadingHandler(() -> api.persistence().extensionData().setString("saved", "at the end"));
        api.http().registerHttpHandler(new HttpHandler() {
            @Override
            public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent req) {
                String port = req.headerValue("X-Send");
                if (port != null) {
                    HttpService own = HttpService.httpService("127.0.0.1", Integer.parseInt(port), false);
                    api.http().sendRequest(HttpRequest.httpRequest(own, "GET /own HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"));
                }
                String sleep = req.headerValue("X-Sleep");
                try {
                    if (sleep != null) Thread.sleep(Long.parseLong(sleep));
                } catch (InterruptedException e) {
                    api.logging().logToError("interrupted");
                }
                return RequestToBeSentAction.continueWith(req.withAddedHeader("X-Done", "1"));
            }

            @Override
            public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived res) {
                return ResponseReceivedAction.continueWith(res);
            }
        });
    }
}
