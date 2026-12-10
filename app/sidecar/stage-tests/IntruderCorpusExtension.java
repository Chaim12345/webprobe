// Montoya Intruder value types against Burp 2026.7.1 (#635): runs the
// golden corpus (qa/burp-captures-2026-12-09/montoya-intruder/
// IntruderCorpus.java, kept identical below) and logs one "ncorpus" line per
// result. Compiled by the ext_host tests.

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.Range;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.intruder.*;
import java.util.*;
import java.util.function.Supplier;
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

public class IntruderCorpusExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Intruder corpus");
        for (String l : IntruderCorpus.run()) api.logging().logToError("ncorpus " + l);
        api.logging().logToError("ncorpus end");
    }
}

/** Montoya Intruder value types corpus: request templates (given offsets and
 *  Burp's automatic insertion points), generated payloads and payload
 *  processing results. Each line is a call and what it gave, or the
 *  exception it threw. Run against Burp's own classes and through WebProbe's
 *  bridge; the outputs must match line for line. */
final class IntruderCorpus {
    static List<String> out;

    static String esc(String s) {
        return s.replace("\\", "\\\\").replace("\r", "\\r").replace("\n", "\\n");
    }

    static String show(Object v) {
        if (v == null) return "null";
        if (v instanceof HttpRequestTemplate t) {
            String c = t.content() == null ? "null" : t.content().toString();
            StringBuilder b = new StringBuilder("tpl[");
            if (t.insertionPointOffsets() == null) b.append("null");
            else for (Range r : t.insertionPointOffsets()) {
                b.append(r.startIndexInclusive()).append('-').append(r.endIndexExclusive());
                if (r.startIndexInclusive() >= 0 && r.endIndexExclusive() <= c.length() && r.startIndexInclusive() <= r.endIndexExclusive())
                    b.append('{').append(esc(c.substring(r.startIndexInclusive(), r.endIndexExclusive()))).append('}');
                b.append(' ');
            }
            return b.append("] ").append(esc(c)).toString();
        }
        if (v instanceof GeneratedPayload g) return "gen(" + (g.value() == null ? "null" : "\"" + g.value() + "\"") + ")";
        if (v instanceof PayloadProcessingResult p) return "ppr(" + p.action() + "," + (p.processedPayload() == null ? "null" : "\"" + p.processedPayload() + "\"") + ")";
        return String.valueOf(v);
    }

    static void t(String name, Supplier<Object> f) {
        String r;
        try {
            r = show(f.get());
        } catch (Throwable e) {
            r = e.getClass().getName() + ": " + e.getMessage();
        }
        out.add("in." + name + " = " + r);
    }

    static final HttpService SVC = HttpService.httpService("e.test", 80, false);

    static HttpRequest req(String raw) {
        return HttpRequest.httpRequest(SVC, raw);
    }

    static final HttpRequestTemplateGenerationOptions REPLACE = HttpRequestTemplateGenerationOptions.REPLACE_BASE_PARAMETER_VALUE_WITH_OFFSETS;
    static final HttpRequestTemplateGenerationOptions APPEND = HttpRequestTemplateGenerationOptions.APPEND_OFFSETS_TO_BASE_PARAMETER_VALUE;

    static void auto(String name, String raw) {
        t("auto." + name + ".replace", () -> HttpRequestTemplate.httpRequestTemplate(req(raw), REPLACE));
        t("auto." + name + ".append", () -> HttpRequestTemplate.httpRequestTemplate(req(raw), APPEND));
    }

    public static List<String> run() {
        out = new ArrayList<>();
        String get = "GET /p?a=1&b=two HTTP/1.1\r\nHost: e.test\r\n\r\n";
        t("given", () -> HttpRequestTemplate.httpRequestTemplate(req(get), List.of(Range.range(9, 10), Range.range(13, 16))));
        t("given.bytes", () -> HttpRequestTemplate.httpRequestTemplate(ByteArray.byteArray("abcdef"), List.of(Range.range(1, 3))));
        t("given.empty", () -> HttpRequestTemplate.httpRequestTemplate(ByteArray.byteArray("abc"), List.of()));
        t("given.nullList", () -> HttpRequestTemplate.httpRequestTemplate(ByteArray.byteArray("abc"), (List<Range>) null));
        t("given.nullReq", () -> HttpRequestTemplate.httpRequestTemplate((HttpRequest) null, List.of()));
        t("given.nullBytes", () -> HttpRequestTemplate.httpRequestTemplate((ByteArray) null, List.of()));
        t("given.outside", () -> HttpRequestTemplate.httpRequestTemplate(ByteArray.byteArray("abc"), List.of(Range.range(2, 9))));
        t("given.overlap", () -> HttpRequestTemplate.httpRequestTemplate(ByteArray.byteArray("abcdef"), List.of(Range.range(3, 5), Range.range(1, 4))));
        t("given.copy", () -> { List<Range> l = new ArrayList<>(List.of(Range.range(0, 1))); HttpRequestTemplate x = HttpRequestTemplate.httpRequestTemplate(ByteArray.byteArray("abc"), l); l.add(Range.range(1, 2)); return x.insertionPointOffsets().size(); });
        t("given.mutable", () -> { HttpRequestTemplate x = HttpRequestTemplate.httpRequestTemplate(ByteArray.byteArray("abc"), List.of(Range.range(0, 1))); x.insertionPointOffsets().add(Range.range(1, 2)); return x.insertionPointOffsets().size(); });
        t("opt.nullReq", () -> HttpRequestTemplate.httpRequestTemplate((HttpRequest) null, REPLACE));
        t("opt.nullOpt", () -> HttpRequestTemplate.httpRequestTemplate(req(get), (HttpRequestTemplateGenerationOptions) null));
        t("opt.bytes", () -> HttpRequestTemplate.httpRequestTemplate(ByteArray.byteArray(get), REPLACE));
        auto("query", get);
        auto("noparams", "GET / HTTP/1.1\r\nHost: e.test\r\n\r\n");
        auto("emptyvalue", "GET /?a=&b HTTP/1.1\r\nHost: e.test\r\n\r\n");
        auto("path", "GET /a/b/c.php HTTP/1.1\r\nHost: e.test\r\n\r\n");
        auto("restpath", "GET /api/v1/users/123 HTTP/1.1\r\nHost: e.test\r\n\r\n");
        auto("cookie", "GET / HTTP/1.1\r\nHost: e.test\r\nCookie: sid=abc; theme=dark\r\n\r\n");
        auto("form", "POST /login HTTP/1.1\r\nHost: e.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 19\r\n\r\nuser=bob&pass=s3cr3t");
        auto("json", "POST /api HTTP/1.1\r\nHost: e.test\r\nContent-Type: application/json\r\nContent-Length: 38\r\n\r\n{\"a\":\"x\",\"n\":5,\"o\":{\"b\":true},\"l\":[1]}");
        auto("xml", "POST /x HTTP/1.1\r\nHost: e.test\r\nContent-Type: text/xml\r\nContent-Length: 30\r\n\r\n<r><a>1</a><b c=\"2\">t</b></r>");
        auto("multipart", "POST /up HTTP/1.1\r\nHost: e.test\r\nContent-Type: multipart/form-data; boundary=XX\r\nContent-Length: 72\r\n\r\n--XX\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nval\r\n--XX--\r\n");
        auto("headers", "GET / HTTP/1.1\r\nHost: e.test\r\nUser-Agent: UA\r\nReferer: http://e.test/\r\nX-Custom: 1\r\n\r\n");
        auto("encoded", "GET /?q=a%20b+c&r=%3D HTTP/1.1\r\nHost: e.test\r\n\r\n");
        auto("dupnames", "GET /?a=1&a=2 HTTP/1.1\r\nHost: e.test\r\n\r\n");
        auto("mixed", "POST /m?q=1 HTTP/1.1\r\nHost: e.test\r\nCookie: c=2\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 3\r\n\r\nb=3");
        // payloads
        t("gen.str", () -> GeneratedPayload.payload("abc"));
        t("gen.ba", () -> GeneratedPayload.payload(ByteArray.byteArray("xyz")));
        t("gen.nullStr", () -> GeneratedPayload.payload((String) null));
        t("gen.nullBa", () -> GeneratedPayload.payload((ByteArray) null));
        t("gen.wide", () -> GeneratedPayload.payload("\u00e9\u4e2d"));
        t("gen.end", () -> GeneratedPayload.end());
        t("gen.end.value", () -> GeneratedPayload.end().value());
        t("ppr.use", () -> PayloadProcessingResult.usePayload(ByteArray.byteArray("p")));
        t("ppr.useNull", () -> PayloadProcessingResult.usePayload(null));
        t("ppr.skip", () -> PayloadProcessingResult.skipPayload());
        t("ppr.full", () -> PayloadProcessingResult.payloadProcessingResult(ByteArray.byteArray("q"), PayloadProcessingAction.SKIP_PAYLOAD));
        t("ppr.nullAction", () -> PayloadProcessingResult.payloadProcessingResult(ByteArray.byteArray("q"), null));
        t("opts", () -> Arrays.toString(HttpRequestTemplateGenerationOptions.values()));
        out.add("in.done");
        return out;
    }
}
