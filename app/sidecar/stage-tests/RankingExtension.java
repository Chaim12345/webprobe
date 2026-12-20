// R-20: utilities().rankingUtils() through the public Montoya API. A
// purpose-built test extension, not evidence of unmodified BApp parity.
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.utilities.rank.RankingAlgorithm;
import java.util.List;

public class RankingExtension implements BurpExtension {
    private static void check(boolean ok, String message) {
        if (!ok) throw new AssertionError(message);
    }

    private static HttpRequestResponse item(String path, String response) {
        return HttpRequestResponse.httpRequestResponse(
                HttpRequest.httpRequestFromUrl("http://h.test" + path), HttpResponse.httpResponse(response));
    }

    private static final String OK = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><title>Home</title><body>hello</body></html>";
    private static final String ODD = "HTTP/1.1 500 Error\r\nContent-Type: application/json\r\nSet-Cookie: e=1\r\n\r\n{\"error\":\"boom\"}";

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Ranking regression");
        var ranking = api.utilities().rankingUtils();
        check(ranking.rank(List.of()).isEmpty(), "an empty set ranks nothing");
        var one = ranking.rank(List.of(item("/a", OK)));
        check(one.size() == 1 && one.get(0).rank() == 0, "a single response ranks 0");
        var items = List.of(item("/a", OK), item("/b", OK), item("/odd", ODD), item("/c", OK));
        var ranked = ranking.rank(items);
        check(ranked.size() == 4, "every item is ranked");
        // Burp keeps the order it was given (burp.Zbrx): no sorting.
        for (int i = 0; i < 4; i++)
            check(ranked.get(i).requestResponse() == items.get(i), "input order kept at " + i);
        check(ranked.get(2).rank() > ranked.get(0).rank(), "the odd response ranks above the others");
        check(ranked.get(0).rank() == ranked.get(1).rank() && ranked.get(1).rank() == ranked.get(3).rank(), "identical responses rank alike");
        // Burp's compareTo puts the higher rank first.
        check(ranked.get(2).compareTo(ranked.get(0)) < 0, "higher rank compares first");
        var withAlgorithm = ranking.rank(items, RankingAlgorithm.ANOMALY);
        check(withAlgorithm.get(2).rank() == ranked.get(2).rank(), "ANOMALY is the default");
        // An item without a response ranks -1, as in Burp.
        var noResponse = HttpRequestResponse.httpRequestResponse(HttpRequest.httpRequestFromUrl("http://h.test/none"), null);
        var mixed = ranking.rank(List.of(item("/a", OK), item("/b", OK), noResponse, item("/odd", ODD)));
        check(mixed.size() == 4, "all four are listed");
        check(mixed.get(2).rank() == -1, "no response ranks -1");
        api.logging().logToError("ranks=" + mixed.stream().map(r -> String.valueOf(r.rank())).toList());
        try {
            ranking.rank(null);
            throw new AssertionError("a null collection must be rejected");
        } catch (IllegalArgumentException expected) { }
        api.logging().logToError("ranking regression passed");
    }
}
