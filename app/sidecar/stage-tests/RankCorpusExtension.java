// Montoya rankingUtils() against Burp 2026.7.1 (#635): runs the golden corpus
// (qa/burp-captures-2026-12-09/montoya-rank/RankCorpus.java, kept identical
// below) and logs one "rcorpus" line per result. Compiled by the ext_host
// tests.

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.http.message.responses.analysis.Attribute;
import burp.api.montoya.http.message.responses.analysis.AttributeType;
import burp.api.montoya.utilities.rank.RankedHttpRequestResponse;
import burp.api.montoya.utilities.rank.RankingAlgorithm;
import burp.api.montoya.utilities.rank.RankingUtils;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

public class RankCorpusExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Rank corpus");
        RankCorpus.run(api.utilities().rankingUtils(), l -> api.logging().logToError("rcorpus " + l));
        api.logging().logToError("rcorpus done");
    }
}

/** Montoya rankingUtils() on fixed response sets: each response's ten
 *  ranking attributes (burp.Zbrx), then the ranks of the set. Shared by the
 *  Burp probe and WebProbe's ext_host test. */
final class RankCorpus {
    static final AttributeType[] TYPES = {
        AttributeType.STATUS_CODE, AttributeType.CONTENT_LENGTH, AttributeType.BODY_CONTENT,
        AttributeType.VISIBLE_TEXT, AttributeType.WORD_COUNT, AttributeType.VISIBLE_WORD_COUNT,
        AttributeType.LINE_COUNT, AttributeType.TAG_NAMES, AttributeType.HEADER_NAMES, AttributeType.COLON_COUNT,
    };

    static String page(String title, String body) {
        return "<html><head><title>" + title + "</title><script>var x = 1;</script></head><body>" + body + "</body></html>";
    }

    static HttpResponse resp(int status, String headers, String body) {
        String reason = switch (status) { case 200 -> "OK"; case 302 -> "Found"; case 403 -> "Forbidden"; case 404 -> "Not Found"; case 500 -> "Internal Server Error"; default -> "X"; };
        return HttpResponse.httpResponse("HTTP/1.1 " + status + " " + reason + "\r\n" + headers + "Content-Length: " + body.getBytes(java.nio.charset.StandardCharsets.UTF_8).length + "\r\n\r\n" + body);
    }

    static final String HTML = "Content-Type: text/html; charset=utf-8\r\nServer: lab\r\n";
    static final String JSON = "Content-Type: application/json\r\n";

    static List<List<HttpResponse>> sets() {
        List<List<HttpResponse>> s = new ArrayList<>();
        // 1. all the same
        s.add(List.of(resp(200, HTML, page("Home", "<p>Welcome</p>")), resp(200, HTML, page("Home", "<p>Welcome</p>")), resp(200, HTML, page("Home", "<p>Welcome</p>"))));
        // 2. one status outlier among ten
        List<HttpResponse> ten = new ArrayList<>();
        for (int i = 0; i < 9; i++) ten.add(resp(404, HTML, page("Not found", "<h1>Not found</h1><p>No such page.</p>")));
        ten.add(resp(200, HTML, page("Admin", "<h1>Admin</h1><form><input name=user><input type=password name=pass></form>")));
        s.add(ten);
        // 3. lengths differ by a reflected value only
        List<HttpResponse> refl = new ArrayList<>();
        for (String v : new String[] { "a", "bb", "ccc", "dddd", "a" }) refl.add(resp(200, HTML, page("Search", "<p>Results for " + v + "</p>")));
        s.add(refl);
        // 4. a missing response among others
        s.add(new ArrayList<>(java.util.Arrays.asList(resp(200, HTML, page("A", "<p>one two three</p>")), null, resp(500, HTML, page("Error", "<pre>Stack: x: y: z</pre>")), resp(200, HTML, page("A", "<p>one two three</p>")))));
        // 5. JSON bodies with different shapes
        s.add(List.of(resp(200, JSON, "{\"ok\":true}"), resp(200, JSON, "{\"ok\":true}"), resp(200, JSON, "{\"ok\":false,\"error\":\"denied: bad token\"}"), resp(403, JSON, "{\"error\":\"forbidden\"}")));
        // 6. headers differ (a redirect with Location and Set-Cookie)
        s.add(List.of(resp(200, HTML, page("Login", "<form><input name=u></form>")), resp(302, "Location: /home\r\nSet-Cookie: s=1; Path=/\r\n", ""), resp(200, HTML, page("Login", "<form><input name=u></form>")), resp(200, HTML + "X-Debug: on\r\n", page("Login", "<form><input name=u></form>"))));
        // 7. multi-line text and colons
        s.add(List.of(resp(200, "Content-Type: text/plain\r\n", "a\nb\nc"), resp(200, "Content-Type: text/plain\r\n", "a\nb\nc\nd: e"), resp(200, "Content-Type: text/plain\r\n", "a:b:c:d"), resp(200, "Content-Type: text/plain\r\n", "a\nb\nc")));
        // 8. visible text same, markup different
        s.add(List.of(resp(200, HTML, page("T", "<p>hello world</p>")), resp(200, HTML, page("T", "<div>hello world</div>")), resp(200, HTML, page("T", "<p><b>hello</b> world</p>")), resp(200, HTML, page("T", "<p>hello world</p>"))));
        // 9. a single response
        s.add(List.of(resp(200, HTML, page("Only", "<p>x</p>"))));
        // 10. only missing responses
        s.add(new ArrayList<>(java.util.Arrays.asList(null, null)));
        // 11. Turbo-Intruder-like: twenty near-identical pages, two differing
        List<HttpResponse> twenty = new ArrayList<>();
        for (int i = 0; i < 20; i++) {
            if (i == 7) twenty.add(resp(200, HTML, page("Welcome back", "<p>Hello admin</p><a href=/logout>Log out</a>")));
            else if (i == 13) twenty.add(resp(429, HTML, page("Slow down", "<p>Too many requests</p>")));
            else twenty.add(resp(200, HTML, page("Sign in", "<p>Invalid username or password</p>")));
        }
        s.add(twenty);
        return s;
    }

    /** The item's place in the list, by identity: equal responses compare equal. */
    static int at(List<HttpRequestResponse> items, HttpRequestResponse x) {
        for (int i = 0; i < items.size(); i++) if (items.get(i) == x) return i;
        return -1;
    }

    public static void run(RankingUtils ranking, Consumer<String> out) {
        HttpRequest req = HttpRequest.httpRequest("GET / HTTP/1.1\r\nHost: rank.test\r\n\r\n");
        List<List<HttpResponse>> sets = sets();
        for (int si = 0; si < sets.size(); si++) {
            List<HttpRequestResponse> items = new ArrayList<>();
            for (int i = 0; i < sets.get(si).size(); i++) {
                HttpResponse r = sets.get(si).get(i);
                items.add(HttpRequestResponse.httpRequestResponse(req, r));
                if (r == null) continue;
                StringBuilder a = new StringBuilder();
                for (Attribute at : r.attributes(TYPES)) a.append(' ').append(at.type()).append('=').append(at.value());
                out.accept("set" + (si + 1) + ".attr" + i + " =" + a);
            }
            try {
                List<RankedHttpRequestResponse> ranked = ranking.rank(items);
                StringBuilder r = new StringBuilder();
                for (RankedHttpRequestResponse x : ranked) r.append(' ').append(at(items, x.requestResponse())).append(':').append(x.rank());
                out.accept("set" + (si + 1) + ".rank =" + r);
                List<RankedHttpRequestResponse> sorted = new ArrayList<>(ranked);
                java.util.Collections.sort(sorted);
                StringBuilder o = new StringBuilder();
                for (RankedHttpRequestResponse x : sorted) o.append(' ').append(at(items, x.requestResponse()));
                out.accept("set" + (si + 1) + ".sorted =" + o);
            } catch (RuntimeException e) {
                out.accept("set" + (si + 1) + ".rank = throws " + e.getClass().getSimpleName() + ": " + e.getMessage());
            }
        }
        out.accept("empty.rank = " + ranking.rank(List.of()).size());
        try { ranking.rank(null); out.accept("null.rank = no throw"); } catch (RuntimeException e) { out.accept("null.rank = throws " + e.getClass().getSimpleName() + ": " + e.getMessage()); }
        try { ranking.rank(List.of(), null); out.accept("nullalg.rank = no throw"); } catch (RuntimeException e) { out.accept("nullalg.rank = throws " + e.getClass().getSimpleName() + ": " + e.getMessage()); }
        out.accept("anomaly.rank = " + ranking.rank(List.of(), RankingAlgorithm.ANOMALY).size());
    }
}
