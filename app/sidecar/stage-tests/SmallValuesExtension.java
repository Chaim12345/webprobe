// #1864: values that cross the bridge's own readers unchanged. JSON edits
// keep the numbers they do not touch, a stored long keeps every digit, and
// odd cookies, boundaries and nesting do not throw. Logs one "small" line
// per result. Compiled by the ext_host tests.

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import java.util.function.Supplier;
import java.util.stream.Collectors;

public class SmallValuesExtension implements BurpExtension {
    private MontoyaApi api;

    private void log(String name, Supplier<Object> value) {
        String shown;
        try { shown = String.valueOf(value.get()); } catch (Throwable e) { shown = e.getClass().getSimpleName(); }
        api.logging().logToError("small " + name + " = " + shown);
    }

    private static String parameters(String contentType, String body) {
        return HttpRequest.httpRequest("POST / HTTP/1.1\r\nHost: h.test\r\nContent-Type: " + contentType + "\r\n\r\n" + body)
                .parameters().stream().map(p -> p.name() + "=" + p.value()).collect(Collectors.joining("|"));
    }

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName("Small values");
        var json = api.utilities().jsonUtils();
        log("numbers", () -> json.update("{\"id\":12345678901234567890,\"n\":9007199254740993,\"d\":1.50,\"x\":1}", "x", "2"));
        log("null", () -> json.update("{\"x\":1,\"y\":2}", "x", "null"));
        log("remove", () -> json.remove("{\"x\":1,\"y\":2}", "x"));
        log("valid", () -> json.isValidJson("nope") + "," + json.isValidJson("falsy") + "," + json.isValidJson("[true,false,null]"));
        log("long", () -> api.persistence().extensionData().getLong("big"));
        log("cookie", () -> HttpResponse.httpResponse("HTTP/1.1 200 OK\r\nSet-Cookie: ;\r\nSet-Cookie: a=1\r\n\r\n").cookies().size());
        String parts = "--abc\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--abc\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n2\r\n--abc--\r\n";
        log("quoted", () -> parameters("multipart/form-data; boundary=\"abc\"", parts));
        log("followed", () -> parameters("multipart/form-data; boundary=abc; charset=utf-8", parts));
        log("deep", () -> parameters("application/json", "{\"a\":1,\"b\":" + "[".repeat(200_000)));
        api.logging().logToError("small end");
    }
}
