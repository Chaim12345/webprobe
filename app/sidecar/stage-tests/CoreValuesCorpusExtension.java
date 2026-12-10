// Montoya core value types against Burp 2026.7.1 (#635): runs the golden
// corpus (qa/burp-captures-2026-12-09/montoya-core/CoreValuesCorpus.java,
// kept identical below) and logs one "ccorpus" line per result. Compiled by
// the ext_host tests.

import burp.api.montoya.core.*;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.params.HttpParameter;
import burp.api.montoya.http.message.params.HttpParameterType;
import java.util.*;
import java.util.function.Supplier;
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

public class CoreValuesCorpusExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Core values corpus");
        for (String l : CoreValuesCorpus.run()) api.logging().logToError("ccorpus " + l);
        api.logging().logToError("ccorpus end");
    }
}

/** Montoya core value types corpus (HttpService, Range, Marker, Annotations,
 *  HttpHeader, HttpParameter): each line is a call and what it gave, or the
 *  exception it threw. Run against Burp's own classes and through WebProbe's
 *  bridge; the outputs must match line for line. */
final class CoreValuesCorpus {
    static List<String> out;

    static String show(Object v) {
        if (v == null) return "null";
        if (v instanceof HttpService s) return "svc(" + s.host() + "," + s.port() + "," + s.secure() + ")|" + s;
        if (v instanceof Range r) return "range(" + r.startIndexInclusive() + "," + r.endIndexExclusive() + ")";
        if (v instanceof Marker m) return "marker" + show(m.range());
        if (v instanceof Annotations a) return "ann(" + a.notes() + "|" + a.highlightColor() + "|" + a.hasNotes() + "|" + a.hasHighlightColor() + ")";
        if (v instanceof HttpHeader h) return "hdr(" + h.name() + "|" + h.value() + "|" + h + ")";
        if (v instanceof HttpParameter p) return "param(" + p.type() + "|" + p.name() + "|" + p.value() + ")";
        return String.valueOf(v);
    }

    static void t(String name, Supplier<Object> f) {
        String r;
        try {
            r = show(f.get());
        } catch (Throwable e) {
            r = e.getClass().getName() + ": " + e.getMessage();
        }
        out.add("cv." + name + " = " + r);
    }

    public static List<String> run() {
        out = new ArrayList<>();
        // HttpService
        t("svc.basic", () -> HttpService.httpService("example.test", 443, true));
        t("svc.upper", () -> HttpService.httpService("EXAMPLE.test", 80, false));
        t("svc.port0", () -> HttpService.httpService("e.test", 0, false));
        t("svc.portNeg", () -> HttpService.httpService("e.test", -1, false));
        t("svc.portBig", () -> HttpService.httpService("e.test", 70000, false));
        t("svc.hostNull", () -> HttpService.httpService(null, 80, false));
        t("svc.hostEmpty", () -> HttpService.httpService("", 80, false));
        t("svc.ipv4", () -> HttpService.httpService("127.0.0.1", 8080, false));
        t("svc.ipv6", () -> HttpService.httpService("::1", 8080, false));
        t("svc.ipv6b", () -> HttpService.httpService("[::1]", 8080, false));
        t("svc.url.http", () -> HttpService.httpService("http://e.test/x"));
        t("svc.url.https", () -> HttpService.httpService("https://e.test"));
        t("svc.url.port", () -> HttpService.httpService("https://e.test:8443/a?b"));
        t("svc.url.noscheme", () -> HttpService.httpService("e.test"));
        t("svc.url.ftp", () -> HttpService.httpService("ftp://e.test/"));
        t("svc.url.null", () -> HttpService.httpService((String) null));
        t("svc.url.bad", () -> HttpService.httpService("http://"));
        t("svc.hostsecure", () -> HttpService.httpService("e.test", true));
        t("svc.hostplain", () -> HttpService.httpService("e.test", false));
        t("svc.eq", () -> HttpService.httpService("e.test", 80, false).equals(HttpService.httpService("e.test", 80, false)));
        t("svc.eq.case", () -> HttpService.httpService("E.test", 80, false).equals(HttpService.httpService("e.test", 80, false)));
        t("svc.eq.secure", () -> HttpService.httpService("e.test", 80, false).equals(HttpService.httpService("e.test", 80, true)));
        t("svc.hash", () -> HttpService.httpService("e.test", 80, false).hashCode() == HttpService.httpService("e.test", 80, false).hashCode());
        // Range
        t("range", () -> Range.range(1, 4));
        t("range.rev", () -> Range.range(4, 1));
        t("range.neg", () -> Range.range(-1, 2));
        t("range.contains", () -> Range.range(1, 4).contains(1) + "," + Range.range(1, 4).contains(4) + "," + Range.range(1, 4).contains(0));
        t("range.eq", () -> Range.range(1, 4).equals(Range.range(1, 4)));
        t("range.str", () -> Range.range(1, 4).toString().replaceAll("@[0-9a-f]+", "@"));
        // Marker
        t("marker", () -> Marker.marker(2, 5));
        t("marker.range", () -> Marker.marker(Range.range(2, 5)));
        t("marker.null", () -> Marker.marker(null));
        t("marker.rev", () -> Marker.marker(5, 2));
        t("marker.eq", () -> Marker.marker(2, 5).equals(Marker.marker(2, 5)));
        // Annotations
        t("ann.empty", () -> Annotations.annotations());
        t("ann.notes", () -> Annotations.annotations("hello"));
        t("ann.color", () -> Annotations.annotations(HighlightColor.RED));
        t("ann.both", () -> Annotations.annotations("n", HighlightColor.BLUE));
        t("ann.nullNotes", () -> Annotations.annotations((String) null));
        t("ann.emptyNotes", () -> Annotations.annotations(""));
        t("ann.nullColor", () -> Annotations.annotations((HighlightColor) null));
        t("ann.noneColor", () -> Annotations.annotations(HighlightColor.NONE));
        t("ann.withNotes", () -> Annotations.annotations("a").withNotes("b"));
        t("ann.withColor", () -> Annotations.annotations("a").withHighlightColor(HighlightColor.GREEN));
        t("ann.set", () -> { Annotations a = Annotations.annotations(); a.setNotes("x"); a.setHighlightColor(HighlightColor.CYAN); return a; });
        t("ann.eq", () -> Annotations.annotations("a").equals(Annotations.annotations("a")));
        t("ann.colors", () -> Arrays.toString(HighlightColor.values()));
        t("ann.colorNames", () -> { List<String> l = new ArrayList<>(); for (HighlightColor c : HighlightColor.values()) l.add(c.displayName()); return l; });
        t("ann.colorFrom", () -> HighlightColor.highlightColor("Red"));
        t("ann.colorFromBad", () -> HighlightColor.highlightColor("Puce"));
        // HttpHeader
        t("hdr", () -> HttpHeader.httpHeader("A", "b"));
        t("hdr.line", () -> HttpHeader.httpHeader("A: b"));
        t("hdr.line.nospace", () -> HttpHeader.httpHeader("A:b"));
        t("hdr.line.twospace", () -> HttpHeader.httpHeader("A:  b"));
        t("hdr.line.nocolon", () -> HttpHeader.httpHeader("A"));
        t("hdr.line.empty", () -> HttpHeader.httpHeader(""));
        t("hdr.line.null", () -> HttpHeader.httpHeader((String) null));
        t("hdr.nullName", () -> HttpHeader.httpHeader(null, "b"));
        t("hdr.nullValue", () -> HttpHeader.httpHeader("A", null));
        t("hdr.eq", () -> HttpHeader.httpHeader("A", "b").equals(HttpHeader.httpHeader("A: b")));
        t("hdr.eq.case", () -> HttpHeader.httpHeader("a", "b").equals(HttpHeader.httpHeader("A", "b")));
        // HttpParameter
        t("p.url", () -> HttpParameter.urlParameter("a", "b"));
        t("p.body", () -> HttpParameter.bodyParameter("a", "b"));
        t("p.cookie", () -> HttpParameter.cookieParameter("a", "b"));
        t("p.json", () -> HttpParameter.parameter("a", "b", HttpParameterType.JSON));
        t("p.nullName", () -> HttpParameter.urlParameter(null, "b"));
        t("p.nullValue", () -> HttpParameter.urlParameter("a", null));
        t("p.nullType", () -> HttpParameter.parameter("a", "b", null));
        t("p.eq", () -> HttpParameter.urlParameter("a", "b").equals(HttpParameter.urlParameter("a", "b")));
        t("p.eq.type", () -> HttpParameter.urlParameter("a", "b").equals(HttpParameter.bodyParameter("a", "b")));
        t("p.types", () -> Arrays.toString(HttpParameterType.values()));
        out.add("cv.done");
        return out;
    }
}
