// HttpRequest.withDefaultHeaders (#657): Burp adds its browser-like default
// headers and then "Connection: close", after the headers the request has.
// InQL's initialize() calls it.

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;

import java.util.List;

public class DefaultHeadersExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        HttpRequest r = HttpRequest.httpRequest("GET /x HTTP/1.1\r\nHost: a.test\r\nX-Own: 1\r\n\r\n").withDefaultHeaders();
        List<HttpHeader> hs = r.headers();
        api.logging().logToOutput("count " + hs.size());
        api.logging().logToOutput("first " + hs.get(0).name() + " second " + hs.get(1).name());
        api.logging().logToOutput("ua " + r.headerValue("User-Agent"));
        api.logging().logToOutput("last " + hs.get(hs.size() - 1).name() + ": " + hs.get(hs.size() - 1).value());
        api.logging().logToOutput("done");
    }
}
