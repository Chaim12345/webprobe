import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import java.nio.file.Files;
import java.nio.file.Path;

/** #940 capture: write Burp's default HTTP and WebSocket match-and-replace
 *  rules (a fresh project) to a file, then quit. */
public class Export940 implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("export940");
        new Thread(() -> {
            try {
                String http = api.burpSuite().exportProjectOptionsAsJson("proxy.match_replace_rules");
                String ws = api.burpSuite().exportProjectOptionsAsJson("proxy.websocket_match_replace_rules");
                Files.writeString(Path.of("/var/tmp/m940/http.json"), http);
                Files.writeString(Path.of("/var/tmp/m940/ws.json"), ws);
                Files.writeString(Path.of("/var/tmp/m940/version.txt"), api.burpSuite().version().toString());
                // #894: the Montoya URL encoder and a parameter added through HttpRequest.
                String p = " !\"#$%&'()*+,-./09:;<=>?@AZ[\\]^_`az{|}~\u00e9";
                String enc = api.utilities().urlUtils().encode(p);
                String added = api.http() == null ? "" : burp.api.montoya.http.message.requests.HttpRequest
                        .httpRequest("GET /e HTTP/1.1\r\nHost: x\r\n\r\n")
                        .withAddedParameters(burp.api.montoya.http.message.params.HttpParameter.urlParameter("n", p))
                        .toString();
                Files.writeString(Path.of("/var/tmp/m940/encode.txt"), "montoya urlUtils.encode: " + enc + "\nmontoya withAddedParameters: " + added.split("\r\n")[0] + "\n");
                // wait (up to 60 s) for the legacy probe to finish before shutting down
                for (int i = 0; i < 120 && !Files.exists(Path.of("/var/tmp/m940/upd.done")); i++) Thread.sleep(500);
            } catch (Throwable t) {
                try { Files.writeString(Path.of("/var/tmp/m940/error.txt"), t.toString()); } catch (Exception ignored) {}
            }
            api.burpSuite().shutdown();
        }).start();
    }
}
