// Ranking.java: MontoyaApi.utilities().rankingUtils().
//
// M5 (#635): Burp's ANOMALY ranking (burp.Zbrx and its helpers), ported to
// Rust (webprobe_variations::anomaly_ranks) and reached through one
// "response.rank" host call. Each item keeps its place in the list; an item
// without a response ranks -1; ranks are Burp's numbers (round(10000 x the
// sum over the varying attributes of weight / number of responses sharing
// the value), not a 0..100 scale). compareTo puts the higher rank first, as
// Burp's does (-Integer.compare(rank, other.rank)). Before, this file ranked
// with WebProbe's own formula (0..100, sorted), which Burp does not use.

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.utilities.rank.RankedHttpRequestResponse;
import burp.api.montoya.utilities.rank.RankingAlgorithm;
import burp.api.montoya.utilities.rank.RankingUtils;

import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.List;
import java.util.Objects;

final class Ranking {
    private Ranking() {}

    static RankingUtils utils() {
        return Api.obj()
                .on("rank", a -> {
                    if (a[0] == null) throw new IllegalArgumentException("HttpRequestResponses cannot be null.");
                    if (a.length > 1 && a[1] == null) throw new IllegalArgumentException("Algorithm cannot be null.");
                    if (a.length > 1 && a[1] != RankingAlgorithm.ANOMALY) throw new IllegalArgumentException("unsupported ranking algorithm: " + a[1]);
                    return rank(Messages.many(new Object[] { a[0] }));
                })
                .as(RankingUtils.class);
    }

    @SuppressWarnings("unchecked")
    static List<RankedHttpRequestResponse> rank(Collection<?> items) {
        List<HttpRequestResponse> list = new ArrayList<>();
        for (Object o : items) {
            if (o == null) throw new IllegalArgumentException("HttpRequestResponse cannot be null.");
            list.add((HttpRequestResponse) o);
        }
        if (list.isEmpty()) return List.of();
        StringBuilder args = new StringBuilder("{\"responses\":[");
        for (int i = 0; i < list.size(); i++) {
            if (i > 0) args.append(',');
            HttpRequestResponse rr = list.get(i);
            if (rr.hasResponse()) {
                byte[] raw = rr.response().toByteArray().getBytes();
                args.append('"').append(Base64.getEncoder().encodeToString(raw)).append('"');
            } else {
                args.append("null");
            }
        }
        args.append("]}");
        List<Object> ranks = (List<Object>) Wire.call("response.rank", args.toString());
        List<RankedHttpRequestResponse> out = new ArrayList<>();
        for (int i = 0; i < list.size(); i++) out.add(ranked(list.get(i), ((Number) ranks.get(i)).intValue()));
        return out;
    }

    private static RankedHttpRequestResponse ranked(HttpRequestResponse rr, int rank) {
        return Api.obj()
                .on("requestResponse", a -> rr)
                .on("rank", a -> rank)
                .on("compareTo", a -> -Integer.compare(rank, ((RankedHttpRequestResponse) Objects.requireNonNull(a[0])).rank()))
                .text("RankedHttpRequestResponse[requestResponse=" + rr + ", rank=" + rank + "]")
                .as(RankedHttpRequestResponse.class);
    }
}
