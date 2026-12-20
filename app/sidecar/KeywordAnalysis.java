// Montoya keyword counts and ResponseKeywordsAnalyzer.
//
// M5 (#635): the counting is WebProbe's port of Burp's (burp.Ziwz over
// burp.Zpbf, webprobe_variations::keyword_counts) over the
// "response.keywords" host call: ASCII case ignored, matches do not overlap,
// an empty keyword counts length + 1 (measured on real Burp 2026.11.2,
// docs/parity/2026-11-22-real-burp). This side keeps the analyzer's
// bookkeeping as Burp's (burp.Zb5q) does: both sets empty before the first
// response; afterwards a keyword is variant once its count has differed
// between responses, and every other keyword is invariant. Each analyzer
// keeps one count per keyword, never the responses.
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.http.message.responses.analysis.KeywordCount;
import burp.api.montoya.http.message.responses.analysis.ResponseKeywordsAnalyzer;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

final class KeywordAnalysis implements ResponseKeywordsAnalyzer {
    private final List<String> keywords = new ArrayList<>();
    private int[] first;
    private final Set<String> variants = new LinkedHashSet<>();

    KeywordAnalysis(List<String> keywords) {
        if (keywords == null) throw new IllegalArgumentException("Keywords cannot be null");
        for (String k : keywords) {
            if (k == null) throw new IllegalArgumentException("Keyword cannot be null");
            if (!this.keywords.contains(k)) this.keywords.add(k);
        }
    }

    @Override
    public synchronized Set<String> variantKeywords() {
        return Set.copyOf(variants);
    }

    @Override
    public synchronized Set<String> invariantKeywords() {
        if (first == null) return Set.of();
        Set<String> out = new LinkedHashSet<>(keywords);
        out.removeAll(variants);
        return Set.copyOf(out);
    }

    @Override
    public void updateWith(HttpResponse response) {
        if (response == null) throw new IllegalArgumentException("Response cannot be null");
        int[] counts = counts(List.of(response), keywords).get(0);
        synchronized (this) {
            if (first == null) {
                first = counts;
                return;
            }
            for (int i = 0; i < counts.length; i++)
                if (counts[i] != first[i]) variants.add(keywords.get(i));
        }
    }

    /** Each response's count of each keyword, in one host call. */
    @SuppressWarnings("unchecked")
    static List<int[]> counts(List<HttpResponse> responses, List<String> keywords) {
        StringBuilder args = new StringBuilder("{\"keywords\":[");
        for (int i = 0; i < keywords.size(); i++) {
            if (i > 0) args.append(',');
            args.append(Wire.Json.esc(keywords.get(i)));
        }
        args.append("],\"responses\":[");
        for (int i = 0; i < responses.size(); i++) {
            if (i > 0) args.append(',');
            byte[] raw = Objects.requireNonNull(responses.get(i), "response").toByteArray().getBytes();
            args.append('"').append(Base64.getEncoder().encodeToString(raw)).append('"');
        }
        args.append("]}");
        List<Object> got = (List<Object>) Wire.call("response.keywords", args.toString());
        List<int[]> out = new ArrayList<>();
        for (Object o : got) {
            List<Object> l = (List<Object>) o;
            int[] c = new int[l.size()];
            for (int i = 0; i < c.length; i++) c[i] = ((Number) l.get(i)).intValue();
            out.add(c);
        }
        return out;
    }

    /** HttpResponse.keywordCounts(keywords...): one KeywordCount per keyword
     *  given, in that order. */
    static List<KeywordCount> keywordCounts(HttpResponse response, Object[] a) {
        List<String> words = new ArrayList<>();
        for (Object x : a) {
            if (x instanceof String[] many) for (String s : many) words.add(Objects.requireNonNull(s, "keyword"));
            else if (x != null) words.add(String.valueOf(x));
        }
        List<KeywordCount> out = new ArrayList<>();
        if (words.isEmpty()) return out;
        int[] c = counts(List.of(response), words).get(0);
        for (int i = 0; i < c.length; i++) {
            String word = words.get(i);
            int count = c[i];
            out.add(Api.obj()
                    .on("keyword", z -> word)
                    .on("count", z -> count)
                    .text(word + ": " + count)
                    .as(KeywordCount.class));
        }
        return out;
    }
}
