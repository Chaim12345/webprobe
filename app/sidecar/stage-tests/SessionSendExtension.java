// #2158 test extension: a session handling action that itself sends requests,
// one from its own thread and one from a thread it waits for. With a session
// rule for the Extensions tool each of them would call the action again.
// Compiled by the ext_host tests.

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.sessions.ActionResult;
import burp.api.montoya.http.sessions.SessionHandlingAction;
import burp.api.montoya.http.sessions.SessionHandlingActionData;

public class SessionSendExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Session send");
        api.http().registerSessionHandlingAction(new SessionHandlingAction() {
            @Override
            public String name() {
                return "Send too";
            }

            @Override
            public ActionResult performAction(SessionHandlingActionData data) {
                HttpRequest request = data.request();
                api.logging().logToError("action " + request.path());
                api.http().sendRequest(request.withPath("/own-thread"));
                Thread worker = new Thread(() -> api.http().sendRequest(request.withPath("/worker")));
                worker.start();
                try {
                    worker.join();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                api.logging().logToError("action end " + request.path());
                return ActionResult.actionResult(request.withHeader("X-Action", "1"));
            }
        });
    }
}
