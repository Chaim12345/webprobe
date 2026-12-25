import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;

/** Loaded when the extension is added: names it and says what it handles. */
public class Extension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("My extension");
        api.http().registerHttpHandler(new Handler(api));
        api.extension().registerUnloadingHandler(() -> api.logging().logToOutput("Unloaded"));
        api.logging().logToOutput("Loaded");
    }

    /** Sees every request before it is sent, and every response. */
    private record Handler(MontoyaApi api) implements HttpHandler {
        @Override
        public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent request) {
            return RequestToBeSentAction.continueWith(request);
        }

        @Override
        public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived response) {
            if (response.statusCode() >= 500) {
                api.logging().logToOutput(
                        response.statusCode() + " " + response.initiatingRequest().url());
            }
            return ResponseReceivedAction.continueWith(response);
        }
    }
}
