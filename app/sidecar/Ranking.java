// Ranking.java: MontoyaApi.utilities().rankingUtils().
//
// The Montoya API ranks HttpRequestResponse items with RankingAlgorithm.ANOMALY
// and says nothing more. WebProbe's definition: take each response's
// attributes (the ones createResponseVariationsAnalyzer compares), and for
// every attribute score a response by how rare its value is in the set, 1
// minus the share of responses with the same value. A response's rank is the
// mean score over the attributes, scaled to 0..100. A response every other
// one matches has rank 0; one that differs from all others in every attribute
// has rank 100 (less, for a set of two or three, where a value cannot be
// rarer than "one of few"). A set of fewer than two responses, and an item
// without a response, rank 0. The list comes back with the most anomalous
// first, and equal ranks keep their order. This is not Burp's algorithm, and
// its numbers are not comparable with Burp's.

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.responses.analysis.AttributeType;
import burp.api.montoya.utilities.rank.RankedHttpRequestResponse;
import burp.api.montoya.utilities.rank.RankingAlgorithm;
import burp.api.montoya.utilities.rank.RankingUtils;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

final class Ranking {
    private Ranking() {}

    static RankingUtils utils() {
        return Api.obj()
                .on("rank", a -> {
                    Objects.requireNonNull(a[0], "requestResponses");
                    if (a.length > 1 && a[1] != RankingAlgorithm.ANOMALY) throw new IllegalArgumentException("unsupported ranking algorithm: " + a[1]);
                    return rank(Messages.many(new Object[] { a[0] }));
                })
                .as(RankingUtils.class);
    }

    @SuppressWarnings("unchecked")
    static List<RankedHttpRequestResponse> rank(Collection<?> items) {
        List<HttpRequestResponse> list = new ArrayList<>();
        for (Object o : items) list.add((HttpRequestResponse) Objects.requireNonNull(o, "requestResponse"));
        // One host call for every response (M5, #635).
        List<burp.api.montoya.http.message.responses.HttpResponse> responses = new ArrayList<>();
        for (HttpRequestResponse rr : list) if (rr.hasResponse()) responses.add(rr.response());
        List<Map<AttributeType, Object>> got = responses.isEmpty() ? List.of() : VariationAnalysis.attributesOf(responses);
        List<Map<AttributeType, Object>> attributes = new ArrayList<>();
        int next = 0;
        for (HttpRequestResponse rr : list) attributes.add(rr.hasResponse() ? got.get(next++) : null);
        int[] ranks = ranks(attributes);
        List<RankedHttpRequestResponse> out = new ArrayList<>();
        for (int i = 0; i < list.size(); i++) out.add(ranked(list.get(i), ranks[i]));
        out.sort((x, y) -> Integer.compare(y.rank(), x.rank()));
        return out;
    }

    /** The rank of each entry (null: no response). */
    static int[] ranks(List<Map<AttributeType, Object>> attributes) {
        int n = attributes.size();
        int[] out = new int[n];
        int withResponse = 0;
        for (Map<AttributeType, Object> m : attributes) if (m != null) withResponse++;
        if (withResponse < 2) return out;
        double[] sum = new double[n];
        for (AttributeType type : AttributeType.values()) {
            Map<Object, Integer> counts = new HashMap<>();
            for (Map<AttributeType, Object> m : attributes)
                if (m != null) counts.merge(m.get(type), 1, Integer::sum);
            for (int i = 0; i < n; i++) {
                if (attributes.get(i) == null) continue;
                sum[i] += 1.0 - (double) counts.get(attributes.get(i).get(type)) / withResponse;
            }
        }
        for (int i = 0; i < n; i++)
            if (attributes.get(i) != null) out[i] = (int) Math.round(100.0 * sum[i] / AttributeType.values().length);
        return out;
    }

    private static RankedHttpRequestResponse ranked(HttpRequestResponse rr, int rank) {
        return Api.obj()
                .on("requestResponse", a -> rr)
                .on("rank", a -> rank)
                .on("compareTo", a -> Integer.compare(rank, ((RankedHttpRequestResponse) a[0]).rank()))
                .on("toString", a -> "RankedHttpRequestResponse{rank=" + rank + "}")
                .as(RankedHttpRequestResponse.class);
    }
}
