import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.requests.HttpRequest;

public class FuExt implements BurpExtension {
    static String esc(String s) { return s.replace("\r", "\\r").replace("\n", "\\n"); }
    @Override
    public void initialize(MontoyaApi api) {
        StringBuilder b = new StringBuilder();
        String[] urls = {"http://127.0.0.1:18779/page?p=1", "http://example.test/", "https://example.test/a/b?x=1#frag", "http://example.test", "https://example.test:8443/p", "http://example.test:80/x"};
        int i = 0;
        for (String u : urls) {
            try {
                HttpRequest r = HttpRequest.httpRequestFromUrl(u);
                b.append("fu.").append(i).append(" = ").append(esc(r.toString())).append(" | svc=").append(r.httpService()).append('\n');
            } catch (Throwable e) { b.append("fu.").append(i).append(" = ").append(e).append('\n'); }
            i++;
        }
        b.append("fu.done = ok\n");
        try { java.nio.file.Files.writeString(java.nio.file.Path.of("/var/tmp/fu/burp-out.txt"), b.toString()); } catch (Exception e) { api.logging().logToError(e.toString()); }
    }
}
