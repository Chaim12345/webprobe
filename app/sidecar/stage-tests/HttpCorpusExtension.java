import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Annotations;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.core.Marker;
import burp.api.montoya.core.Range;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.Cookie;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.StatusCodeClass;
import burp.api.montoya.http.message.params.HttpParameter;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.requests.HttpTransformation;
import burp.api.montoya.http.message.responses.HttpResponse;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;

/** HTTP message corpus (M5, #635): the same calls run against Burp's own
 *  message classes (golden file qa/burp-captures-2026-12-09/montoya-http)
 *  and through WebProbe's bridge; the Rust test compares line by line. */
public class HttpCorpusExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("HTTP corpus");
        List<String> out = new ArrayList<>();
        HttpCorpus.run(out::add);
        // The host keeps the last 200 log lines: twenty corpus lines a message.
        for (int i = 0; i < out.size(); i += 20) {
            api.logging().logToOutput("corpus " + String.join("\u0001", out.subList(i, Math.min(out.size(), i + 20))));
        }
        // Whether the bridge's Rust library answered these calls.
        try {
            java.lang.reflect.Field loaded = Class.forName("Native").getDeclaredField("LOADED");
            loaded.setAccessible(true);
            api.logging().logToOutput("native loaded=" + loaded.getBoolean(null));
        } catch (ReflectiveOperationException e) {
            api.logging().logToOutput("native loaded=unknown " + e);
        }
        api.logging().logToOutput("corpus done " + out.size());
    }
}

final class HttpCorpus {
    interface Call { Object get() throws Throwable; }

    static String esc(String s) {
        if (s == null) return "null";
        StringBuilder sb = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            if (c >= 0x20 && c < 0x7f && c != '\\' && c != '"') sb.append(c);
            else sb.append(String.format("\\u%04x", (int) c));
        }
        return sb.append('"').toString();
    }

    static String range(Range r) {
        return r == null ? "null" : r.startIndexInclusive() + ".." + r.endIndexExclusive();
    }

    static String param(ParsedHttpParameter p) {
        return p == null ? "null" : p.type() + " " + esc(p.name()) + "=" + esc(p.value()) + " @" + range(p.nameOffsets()) + "/" + range(p.valueOffsets());
    }

    static String svc(HttpService s) {
        return s == null ? "null" : s.host() + ":" + s.port() + (s.secure() ? " tls" : "") + " " + esc(s.toString());
    }

    static String req(HttpRequest r) {
        StringBuilder b = new StringBuilder();
        b.append("method=").append(esc(r.method()))
         .append(" path=").append(esc(r.path()))
         .append(" query=").append(esc(r.query()))
         .append(" noQuery=").append(esc(r.pathWithoutQuery()))
         .append(" ext=").append(esc(r.fileExtension()))
         .append(" ct=").append(r.contentType())
         .append(" ver=").append(esc(r.httpVersion()))
         .append(" bodyOffset=").append(r.bodyOffset())
         .append(" service=").append(svc(r.httpService()));
        if (r.httpService() != null) b.append(" url=").append(esc(r.url()));
        for (ParsedHttpParameter p : r.parameters()) b.append(" | ").append(param(p));
        b.append(" || raw=").append(esc(r.toString()));
        return b.toString();
    }

    static String cookie(Cookie c) {
        return c == null ? "null" : esc(c.name()) + "=" + esc(c.value()) + " domain=" + esc(c.domain()) + " path=" + esc(c.path()) + " exp=" + c.expiration().map(z -> z.toInstant().toString()).orElse("none");
    }

    static String resp(HttpResponse r) {
        StringBuilder b = new StringBuilder();
        b.append("status=").append(r.statusCode())
         .append(" reason=").append(esc(r.reasonPhrase()))
         .append(" ver=").append(esc(r.httpVersion()))
         .append(" bodyOffset=").append(r.bodyOffset())
         .append(" mime=").append(r.mimeType())
         .append(" stated=").append(r.statedMimeType())
         .append(" inferred=").append(r.inferredMimeType());
        for (Cookie c : r.cookies()) b.append(" | ").append(cookie(c));
        b.append(" || raw=").append(esc(r.toString()));
        return b.toString();
    }

    static String marks(List<Marker> ms) {
        if (ms == null) return "null";
        StringBuilder b = new StringBuilder("[");
        for (Marker m : ms) b.append(b.length() > 1 ? "," : "").append(m == null ? "null" : range(m.range()));
        return b.append("]").toString();
    }

    static String ann(Annotations a) {
        return a == null ? "null" : esc(a.notes()) + "/" + a.hasNotes() + " " + a.highlightColor() + "/" + a.hasHighlightColor() + " " + esc(a.toString());
    }

    static String rr(HttpRequestResponse x) {
        return "hasResp=" + x.hasResponse() + " status=" + x.statusCode() + " url=" + esc(x.url()) + " svc=" + svc(x.httpService())
                + " ct=" + x.contentType() + " reqM=" + marks(x.requestMarkers()) + " respM=" + marks(x.responseMarkers())
                + " ann=" + ann(x.annotations()) + " timing=" + x.timingData().isPresent() + " str=" + esc(x.toString());
    }


    // Montoya JSON nodes (JsonNode.jsonNode, JsonObjectNode, JsonArrayNode, ...).
    static String jd(burp.api.montoya.utilities.json.JsonNode n) {
        if (n == null) return "null";
        String flags = (n.isArray() ? "A" : "") + (n.isObject() ? "O" : "") + (n.isString() ? "S" : "") + (n.isNumber() ? "N" : "") + (n.isBoolean() ? "B" : "") + (n.isNull() ? "Z" : "");
        Object v = n.getValue();
        String vc = v == null ? "null" : v.getClass().getSimpleName().replaceAll("^Unmodifiable.*|^ImmutableCollections.*", "Unmodifiable");
        String js;
        try { js = esc(n.toJsonString()); } catch (Throwable t) { js = "throws " + t.getClass().getSimpleName(); }
        return flags + " " + vc + " " + js;
    }

    static String tryAs(burp.api.montoya.utilities.json.JsonNode n) {
        StringBuilder b = new StringBuilder();
        Call[] cs = { n::asBoolean, n::asString, n::asNumber, n::asLong, n::asDouble, () -> jd(n.asArray()), () -> jd(n.asObject()) };
        for (Call c : cs) {
            String r;
            try { Object v = c.get(); r = v == null ? "null" : v.getClass().getSimpleName() + ":" + v; } catch (Throwable t) { r = "!" + t.getClass().getSimpleName() + "(" + t.getMessage() + ")"; }
            b.append(b.length() == 0 ? "" : " | ").append(r);
        }
        return b.toString();
    }

    static void json(Consumer<String> out) {
        String[] docs = { "{\"a\":1,\"b\":[true,null,\"x\",1.5,-2,1e3,12345678901234567890,0.1,-0.0],\"c\":{\"d\":\"\\u00e9\\n\\\"/\"}}",
            "[]", "{}", "\"s\"", "1", "1.0", "-7", "2147483648", "9223372036854775808", "1E400", "true", "null", " { \"dup\" : 1 , \"dup\" : 2 } ",
            "{\"a\":1,}", "'single'", "{a:1}", "", "NaN", "[1,2", "01", "{\"a\":1} x", "\"\\ud83d\\ude00<>&'\"", "[1,[2,[3]]]", "\"tab\\there\"" };
        for (int i = 0; i < docs.length; i++) {
            String d = docs[i];
            one(out, "jn.parse[" + i + "]", () -> jd(burp.api.montoya.utilities.json.JsonNode.jsonNode(d)));
            one(out, "jn.as[" + i + "]", () -> tryAs(burp.api.montoya.utilities.json.JsonNode.jsonNode(d)));
        }
        one(out, "jn.parse.null", () -> jd(burp.api.montoya.utilities.json.JsonNode.jsonNode(null)));
        one(out, "jn.num.long", () -> jd(burp.api.montoya.utilities.json.JsonNumberNode.jsonNumberNode(5L)));
        one(out, "jn.num.double", () -> jd(burp.api.montoya.utilities.json.JsonNumberNode.jsonNumberNode(1.5d)));
        one(out, "jn.num.big", () -> jd(burp.api.montoya.utilities.json.JsonNumberNode.jsonNumberNode(new java.math.BigDecimal("1.10"))));
        one(out, "jn.num.int", () -> jd(burp.api.montoya.utilities.json.JsonNumberNode.jsonNumberNode(Integer.valueOf(3))));
        one(out, "jn.num.nan", () -> jd(burp.api.montoya.utilities.json.JsonNumberNode.jsonNumberNode(Double.NaN)));
        one(out, "jn.num.e20", () -> jd(burp.api.montoya.utilities.json.JsonNumberNode.jsonNumberNode(1e20d)));
        one(out, "jn.num.null", () -> jd(burp.api.montoya.utilities.json.JsonNumberNode.jsonNumberNode((Number) null)));
        one(out, "jn.num.as", () -> tryAs(burp.api.montoya.utilities.json.JsonNumberNode.jsonNumberNode(1.5d)));
        one(out, "jn.num.asBig", () -> tryAs(burp.api.montoya.utilities.json.JsonNumberNode.jsonNumberNode(new java.math.BigInteger("12345678901234567890"))));
        one(out, "jn.str", () -> jd(burp.api.montoya.utilities.json.JsonStringNode.jsonStringNode("q\"\u0001\u00e9")));
        one(out, "jn.str.null", () -> jd(burp.api.montoya.utilities.json.JsonStringNode.jsonStringNode(null)));
        one(out, "jn.bool", () -> jd(burp.api.montoya.utilities.json.JsonBooleanNode.jsonBooleanNode(false)));
        one(out, "jn.null", () -> jd(burp.api.montoya.utilities.json.JsonNullNode.jsonNullNode()));
        one(out, "jn.null.as", () -> tryAs(burp.api.montoya.utilities.json.JsonNullNode.jsonNullNode()));
        one(out, "jn.eq", () -> {
            var a = burp.api.montoya.utilities.json.JsonNode.jsonNode("{\"x\":[1,\"y\"]}");
            var o = burp.api.montoya.utilities.json.JsonObjectNode.jsonObjectNode();
            var arr = burp.api.montoya.utilities.json.JsonArrayNode.jsonArrayNode();
            arr.addNumber(1L); arr.addString("y"); o.put("x", arr);
            var s1 = burp.api.montoya.utilities.json.JsonStringNode.jsonStringNode("a");
            var s2 = burp.api.montoya.utilities.json.JsonNode.jsonNode("\"a\"");
            var n1 = burp.api.montoya.utilities.json.JsonNumberNode.jsonNumberNode(1L);
            var n2 = burp.api.montoya.utilities.json.JsonNumberNode.jsonNumberNode(1.0d);
            var n3 = burp.api.montoya.utilities.json.JsonNode.jsonNode("1");
            return a.equals(o) + "|" + (a.hashCode() == o.hashCode()) + "|" + s1.equals(s2) + "|" + (s1.hashCode() == s2.hashCode()) + "|" + n1.equals(n2) + "|" + n1.equals(n3)
                    + "|" + burp.api.montoya.utilities.json.JsonNullNode.jsonNullNode().equals(burp.api.montoya.utilities.json.JsonNode.jsonNode("null"))
                    + "|" + burp.api.montoya.utilities.json.JsonBooleanNode.jsonBooleanNode(true).equals(burp.api.montoya.utilities.json.JsonNode.jsonNode("true"))
                    + "|" + s1.equals("a");
        });
        one(out, "jn.str.toString", () -> { String t = burp.api.montoya.utilities.json.JsonStringNode.jsonStringNode("a").toString(); return t.contains("@") ? "<identity>" : t; });
        one(out, "jn.obj.toString", () -> { String t = burp.api.montoya.utilities.json.JsonNode.jsonNode("{\"a\":1}").toString(); return t.contains("@") ? "<identity>" : t; });
        one(out, "jn.obj.ops", () -> {
            var o = burp.api.montoya.utilities.json.JsonObjectNode.jsonObjectNode();
            StringBuilder b = new StringBuilder();
            o.putString("s", "v"); o.putBoolean("b", true); o.putNumber("l", 3L); o.putNumber("d", 2.5d); o.putNumber("n", new java.math.BigDecimal("7.00"));
            o.put("z", burp.api.montoya.utilities.json.JsonNullNode.jsonNullNode());
            o.put("a", burp.api.montoya.utilities.json.JsonArrayNode.jsonArrayNode());
            o.put("o", burp.api.montoya.utilities.json.JsonObjectNode.jsonObjectNode());
            o.putString("s", "w");
            b.append(esc(o.toJsonString()));
            for (String k : new String[] { "s", "b", "l", "d", "n", "z", "a", "o", "missing" }) {
                b.append(" ;").append(k).append(':').append(o.has(k) ? "h" : "-").append(o.hasString(k) ? "S" : "").append(o.hasBoolean(k) ? "B" : "")
                        .append(o.hasNumber(k) ? "N" : "").append(o.hasArray(k) ? "A" : "").append(o.hasObject(k) ? "O" : "");
                Call[] cs = { () -> jd(o.get(k)), () -> o.getString(k), () -> o.getBoolean(k), () -> o.getLong(k), () -> o.getDouble(k), () -> o.getNumber(k) };
                for (Call c : cs) {
                    String r;
                    try { Object v = c.get(); r = v == null ? "null" : v.getClass().getSimpleName() + ":" + v; } catch (Throwable t) { r = "!" + t.getClass().getSimpleName(); }
                    b.append(',').append(r);
                }
            }
            return b.toString();
        });
        one(out, "jn.obj.remove", () -> {
            var o = (burp.api.montoya.utilities.json.JsonObjectNode) burp.api.montoya.utilities.json.JsonNode.jsonNode("{\"a\":1,\"b\":2,\"c\":3}");
            o.remove("b"); o.remove("missing"); o.putNumber("b", 4L);
            return esc(o.toJsonString());
        });
        one(out, "jn.obj.view", () -> {
            var o = burp.api.montoya.utilities.json.JsonObjectNode.jsonObjectNode();
            String r;
            try { o.getValue().put("x", burp.api.montoya.utilities.json.JsonBooleanNode.jsonBooleanNode(true)); r = "mutable"; } catch (Throwable t) { r = "!" + t.getClass().getSimpleName(); }
            String r2;
            try { o.asMap().put("y", burp.api.montoya.utilities.json.JsonBooleanNode.jsonBooleanNode(true)); r2 = "mutable"; } catch (Throwable t) { r2 = "!" + t.getClass().getSimpleName(); }
            return r + "|" + r2 + "|" + esc(o.toJsonString()) + "|" + (o.getValue() == o.asMap());
        });
        one(out, "jn.obj.fromMap", () -> {
            java.util.Map<String, burp.api.montoya.utilities.json.JsonNode> m = new java.util.LinkedHashMap<>();
            m.put("b", burp.api.montoya.utilities.json.JsonStringNode.jsonStringNode("1"));
            m.put("a", burp.api.montoya.utilities.json.JsonNumberNode.jsonNumberNode(2L));
            var o = burp.api.montoya.utilities.json.JsonObjectNode.jsonObjectNode(m);
            m.put("c", burp.api.montoya.utilities.json.JsonNullNode.jsonNullNode());
            o.putBoolean("d", false);
            return esc(o.toJsonString()) + "|" + m.size();
        });
        one(out, "jn.obj.fromNull", () -> jd(burp.api.montoya.utilities.json.JsonObjectNode.jsonObjectNode(null)));
        one(out, "jn.obj.putNull", () -> {
            var o = burp.api.montoya.utilities.json.JsonObjectNode.jsonObjectNode();
            String r1, r2;
            try { o.put("k", null); r1 = esc(o.toJsonString()); } catch (Throwable t) { r1 = "!" + t.getClass().getSimpleName(); }
            try { o.putString("k2", null); r2 = esc(o.toJsonString()); } catch (Throwable t) { r2 = "!" + t.getClass().getSimpleName(); }
            return r1 + "|" + r2;
        });
        one(out, "jn.arr.ops", () -> {
            var a = burp.api.montoya.utilities.json.JsonArrayNode.jsonArrayNode();
            a.addString("s"); a.addBoolean(true); a.addNumber(3L); a.addNumber(2.5d); a.addNumber(new java.math.BigInteger("9"));
            a.add(burp.api.montoya.utilities.json.JsonNullNode.jsonNullNode());
            StringBuilder b = new StringBuilder(esc(a.toJsonString()));
            for (int i = 0; i < 8; i++) {
                int k = i == 7 ? -1 : i;
                Call[] cs = { () -> jd(a.get(k)), () -> a.getString(k), () -> a.getBoolean(k), () -> a.getLong(k), () -> a.getDouble(k), () -> a.getNumber(k) };
                b.append(" ;").append(k);
                for (Call c : cs) {
                    String r;
                    try { Object v = c.get(); r = v == null ? "null" : v.getClass().getSimpleName() + ":" + v; } catch (Throwable t) { r = "!" + t.getClass().getSimpleName(); }
                    b.append(',').append(r);
                }
            }
            a.remove(0);
            String rm;
            try { a.remove(99); rm = "ok"; } catch (Throwable t) { rm = "!" + t.getClass().getSimpleName(); }
            return b + " ;rm " + rm + " " + esc(a.toJsonString()) + "|" + (a.getValue() == a.asList());
        });
        one(out, "jn.arr.fromList", () -> {
            List<burp.api.montoya.utilities.json.JsonNode> l = new ArrayList<>();
            l.add(burp.api.montoya.utilities.json.JsonStringNode.jsonStringNode("x"));
            var a = burp.api.montoya.utilities.json.JsonArrayNode.jsonArrayNode(l);
            l.add(burp.api.montoya.utilities.json.JsonNullNode.jsonNullNode());
            a.addBoolean(false);
            return esc(a.toJsonString()) + "|" + l.size();
        });
        one(out, "jn.arr.varargs", () -> jd(burp.api.montoya.utilities.json.JsonArrayNode.jsonArrayNode(burp.api.montoya.utilities.json.JsonBooleanNode.jsonBooleanNode(true), burp.api.montoya.utilities.json.JsonNullNode.jsonNullNode())));
        one(out, "jn.arr.fromNull", () -> jd(burp.api.montoya.utilities.json.JsonArrayNode.jsonArrayNode((List<burp.api.montoya.utilities.json.JsonNode>) null)));
        one(out, "jn.arr.view", () -> {
            var a = burp.api.montoya.utilities.json.JsonArrayNode.jsonArrayNode();
            String r;
            try { a.getValue().add(burp.api.montoya.utilities.json.JsonBooleanNode.jsonBooleanNode(true)); r = "mutable"; } catch (Throwable t) { r = "!" + t.getClass().getSimpleName(); }
            return r + "|" + esc(a.toJsonString());
        });
        one(out, "jn.parsed.mutate", () -> {
            var o = burp.api.montoya.utilities.json.JsonNode.jsonNode("{\"a\":[1]}").asObject();
            o.get("a").asArray().addNumber(2L);
            return esc(o.toJsonString());
        });

        // Burp's number typing, lax syntax, escapes and number printing.
        String[] probes = {
            "S a</b",
            "S a/b",
            "P {\"x\":\"</y\"}",
            "P {\"a\\u0001b\\\\c\\/d\\u007fe\\u0080f\\tg\\u2028h<i\":1}",
            "P 0",
            "P 127",
            "P 128",
            "P -128",
            "P -129",
            "P 32767",
            "P 32768",
            "P -32769",
            "P 2147483647",
            "P 2147483648",
            "P -2147483649",
            "P 9223372036854775807",
            "P -9223372036854775808",
            "P 9223372036854775808",
            "P 1.5",
            "P 0.1",
            "P 1e3",
            "P 1E3",
            "P 1e-3",
            "P 1.0E3",
            "P 3.4028235E38",
            "P 3.5E38",
            "P 1.0000001",
            "P 0.30000001192092896",
            "P 1.23456789",
            "P -0.0",
            "P 1.0",
            "P 100.0",
            "P 100.5",
            "P 1e400",
            "P -1e400",
            "P Infinity",
            "P -Infinity",
            "P NaN",
            "P -NaN",
            "P +1",
            "P .5",
            "P 5.",
            "P 0x10",
            "P 1_000",
            "P 00",
            "P -01",
            "P 007",
            "P 1e",
            "P 1e+5",
            "P 2e-400",
            "P 4.9E-324",
            "P 1.7976931348623157E308",
            "P 16777217",
            "P 16777216.0",
            "P 0.5",
            "P 1.1",
            "P 123456.789",
            "P 1234567.0",
            "P 12345678.9",
            "P 3.14159",
            "P 2.718281828459045",
            "P {a:1}",
            "P {'a':'b'}",
            "P [1,]",
            "P [,1]",
            "P [1,,2]",
            "P {\"a\":1,}",
            "P {\"a\" 1}",
            "P {\"a\"=1}",
            "P {\"a\"=>1}",
            "P [1;2]",
            "P {\"a\":1;\"b\":2}",
            "P // c%u000a1",
            "P /* c */1",
            "P # c%u000a1",
            "P abc",
            "P tRue",
            "P True",
            "P nul",
            "P   ",
            "P \"\\x\"",
            "P \"\\u00\"",
            "P \"a%u000ab\"",
            "P \"\\'\"",
            "P )]}'%u000a[1]",
            "P [1] [2]",
            "P 1 2",
            "P \"a\"b",
            "P {\"a\":{\"b\":{\"c\":[]}}}",
            "P [{\"a\":[1,{}]},[],{}]",
            "P {\"\":1}",
            "P {\"a\":null}",
            "P [null]",
            "P {\"a\":1,\"a\":2,\"b\":3}",
            "P {,}",
            "P [}",
            "P {]",
            "P \"\\/\"",
            "P \"\\b\\f\\n\\r\\t\"",
            "P 'it''s'",
            "P {a b:1}",
            "P {a-b:1}",
            "P {1:2}",
            "P {true:1}",
            "P [abc def]",
            "P [abc]",
            "P {\"a\":abc}",
            "P [\"a\" \"b\"]",
            "P [1 2]",
            "P {\"a\":1 \"b\":2}",
            "P %ufeff1",
            "P 1 ",
            "P 1%u0000",
            "P \t1",
            "S a%u0000b",
            "S a%u0001b",
            "S a%u0002b",
            "S a%u0003b",
            "S a%u0004b",
            "S a%u0005b",
            "S a%u0006b",
            "S a%u0007b",
            "S a%u0008b",
            "S a%u0009b",
            "S a%u000ab",
            "S a%u000bb",
            "S a%u000cb",
            "S a%u000db",
            "S a%u000eb",
            "S a%u000fb",
            "S a%u0010b",
            "S a%u0011b",
            "S a%u0012b",
            "S a%u0013b",
            "S a%u0014b",
            "S a%u0015b",
            "S a%u0016b",
            "S a%u0017b",
            "S a%u0018b",
            "S a%u0019b",
            "S a%u001ab",
            "S a%u001bb",
            "S a%u001cb",
            "S a%u001db",
            "S a%u001eb",
            "S a%u001fb",
            "S a%u0020b",
            "S a%u0021b",
            "S \\",
            "S /",
            "S <",
            "S >",
            "S &",
            "S '",
            "S =",
            "S %u007f",
            "S %u0080",
            "S %u00a0",
            "S %u00e9",
            "S %u2028",
            "S %u2029",
            "S %ud800",
            "S %udc00",
            "S %ud83d%ude00",
            "S %ufeff",
            "S %uffff",
            "S \"",
            "D 1.0",
            "F 1.0",
            "D 1.5",
            "F 1.5",
            "D 0.1",
            "F 0.1",
            "D 100.0",
            "F 100.0",
            "D 1e20",
            "F 1e20",
            "D 1e21",
            "F 1e21",
            "D 1e-7",
            "F 1e-7",
            "D 0.001",
            "F 0.001",
            "D 123456789.0",
            "F 123456789.0",
            "D -0.0",
            "F -0.0",
            "D 1e300",
            "F 1e300",
            "D 2.5",
            "F 2.5",
            "P {_a:1}",
            "P {$a:1}",
            "P {a1:1}",
            "P {a.b:1}",
            "P {%u00e9:1}",
            "P {-a:1}",
            "P {a:b}",
            "P {A:1}",
            "P {a_b$c-d:1}",
            "P {a+b:1}",
            "P {a/b:1}",
            "P {a:1,b:2}",
            "P {'a\"b':1}",
            "P ['a\\'b']",
            "P ['a\"b']",
            "P [\"\\u00E9\\u00e9\"]",
            "P [\"\\ud83d\\ude00\"]",
            "P [\"\\ud800\"]",
            "P [\"\\U0041\"]",
            "P {\"a\":1}%u0000x",
            "P 1%u0000x",
            "P [1]%u0000",
            "P %u00001",
            "P [1,2,]",
            "P [,]",
            "P [,,]",
            "P []]",
            "P {\"a\":[1,]}",
            "P {\"a\":1,,\"b\":2}",
            "P {null:1}",
            "P {\"a\":1}  ",
            "P [-]",
            "P [--1]",
            "P [1.]",
            "P [.e1]",
            "P [1e1.5]",
            "P [1.5e]",
            "P [01.5]",
            "P [-0]",
            "P [0e0]",
            "P [-.5]",
            "P [1E-0]",
            "P [ 1 , 2 ]",
            "P [\"a\",\"\"]",
            "P {\"a\":{}}",
            "P {\"x\":true,\"y\":false,\"z\":null}",
            "P \"\"",
            "P ''",
            "P \"a\\u0000b\"",
            "P [1,{\"a\":[]},\"\"]",
            "P [9e18]",
            "P [1e19]",
            "P [9.2e18]",
            "P [-9.3e18]",
            "D 9e18",
            "D 1e19",
            "D 9.2233720368547758E18",
            "D -9.2233720368547758E18",
            "D 9.3e18",
            "D 1e18",
            "D 123456789012345.0",
            "D 4503599627370496.5",
            "D 0.5",
            "D 1e15",
            "D 1e16",
            "D 1e17",
            "D 9007199254740992",
            "D 9007199254740994",
            "D 9.5e15",
            "D 9999999999999998",
            "D -9007199254740992",
            "D -9007199254740994",
            "D 9007199254740990",
            "F 1e15",
            "F 9.0071993e15",
            "F 16777216",
            "F 1.6777218E7",
            "F 1e16",
            "P [9007199254740992.0]",
            "P [9007199254740994.0]",
            "P [1e15]",
            "P [123456789012.0]",
            "F 9.007200328482816E15",
            "F -9.007199254740992E15",
            "F 9.9e15",
            "F 1.2e16",
            "D 9007199254740991",
            "D -9007199254740991",
            "F 9.007198717870080E15"
        };
        for (String pc : probes) {
            String mode = pc.substring(0, 1), raw = HttpCorpus.unpct(pc.substring(2));
            one(out, "jn.probe " + pc, () -> {
                burp.api.montoya.utilities.json.JsonNode n = mode.equals("P") ? burp.api.montoya.utilities.json.JsonNode.jsonNode(raw)
                        : mode.equals("S") ? burp.api.montoya.utilities.json.JsonStringNode.jsonStringNode(raw)
                        : mode.equals("D") ? burp.api.montoya.utilities.json.JsonNumberNode.jsonNumberNode(Double.parseDouble(raw))
                        : burp.api.montoya.utilities.json.JsonNumberNode.jsonNumberNode(Float.valueOf(raw));
                return jd(n);
            });
        }
    }

    static burp.api.montoya.sitemap.SiteMapNode smNode(String u) {
        return (burp.api.montoya.sitemap.SiteMapNode) java.lang.reflect.Proxy.newProxyInstance(HttpCorpus.class.getClassLoader(),
                new Class<?>[] { burp.api.montoya.sitemap.SiteMapNode.class }, (p, m, a) -> m.getName().equals("url") ? u : null);
    }

    static String unpct(String s) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '%' && i + 5 < s.length() + 0 + 1 && s.charAt(i + 1) == 'u') { b.append((char) Integer.parseInt(s.substring(i + 2, i + 6), 16)); i += 5; }
            else b.append(c);
        }
        return b.toString();
    }

    static void one(Consumer<String> out, String name, Call c) {
        String r;
        try {
            Object v = c.get();
            r = v instanceof HttpRequest q ? req(q) : v instanceof HttpResponse s ? resp(s) : v instanceof String s ? esc(s)
                    : v instanceof ParsedHttpParameter p ? param(p) : v instanceof HttpHeader h ? esc(h.name()) + ": " + esc(h.value())
                    : v instanceof Cookie k ? cookie(k) : v instanceof ByteArray a ? esc(a.toString())
                    : v instanceof HttpRequestResponse x ? rr(x) : v instanceof Annotations n ? ann(n) : String.valueOf(v);
        } catch (Throwable t) {
            while (t instanceof java.lang.reflect.InvocationTargetException && t.getCause() != null) t = t.getCause();
            r = "throws " + t.getClass().getSimpleName();
        }
        out.accept(name + " => " + r);
    }

    static final String[] REQUESTS = {
        "GET /a/b.php?x=1&y=%41&x=2&flag&=v&a%5B%5D=3&e=%E9+%20 HTTP/1.1\r\nHost: h.test\r\n\r\n",
        "POST /form HTTP/1.1\r\nHost: h.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 19\r\n\r\nb=3&c=%20&d=&e&f=+x",
        "POST /api?q=1 HTTP/1.1\r\nHost: h.test\r\nContent-Type: application/json\r\nContent-Length: 62\r\n\r\n{\"a\":1,\"b\":\"x\",\"c\":{\"d\":[1,2,{\"e\":\"f\"}]},\"g\":true,\"h\":null}",
        "POST /xml HTTP/1.1\r\nHost: h.test\r\nContent-Type: text/xml\r\nContent-Length: 64\r\n\r\n<root a=\"1\"><b>2</b><c><d x=\"y\">3</d></c><e/><f>&lt;g&gt;</f></root>",
        "POST /up HTTP/1.1\r\nHost: h.test\r\nContent-Type: multipart/form-data; boundary=XyZ\r\nContent-Length: 155\r\n\r\n--XyZ\r\nContent-Disposition: form-data; name=\"t\"\r\n\r\nhello\r\n--XyZ\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nfile\r\n--XyZ--\r\n",
        "GET /c HTTP/1.1\r\nHost: h.test\r\nCookie: a=1; b=; c; d=x=y\r\nCookie: e=2\r\n\r\n",
        "GET / HTTP/1.1\r\n\r\n",
        "GET /lf?a=1 HTTP/1.1\nHost: h.test\nX: y\n\nbody",
        "GET http://other.test:8080/abs/p.js?y=1#frag HTTP/1.1\r\nHost: h.test\r\n\r\n",
        "OPTIONS * HTTP/1.1\r\nHost: h.test\r\n\r\n",
        "GET /a.tar.gz HTTP/1.1\r\nHost: h.test\r\n\r\n",
        "GET /dir.d/file HTTP/1.1\r\nHost: h.test\r\n\r\n",
        "GET /x. HTTP/1.1\r\nHost: h.test\r\n\r\n",
        "PUT /j HTTP/1.1\r\nHost: h.test\r\nContent-Type: application/json; charset=utf-8\r\n\r\n[{\"k\":\"v\"},3]",
        "POST /plain HTTP/1.1\r\nHost: h.test\r\nContent-Type: text/plain\r\n\r\na=1&b=2",
        "POST /nocl HTTP/1.1\r\nHost: h.test\r\n\r\nx=1&y=2",
        "GET /sp ace?q=a b HTTP/1.1\r\nHost: h.test\r\nX-Dup: 1\r\nx-dup: 2\r\n\r\n",
    };

    static final String[] RESPONSES = {
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nSet-Cookie: s=1; Path=/app; Domain=h.test; HttpOnly\r\nSet-Cookie: t=a b; Expires=Wed, 21 Oct 2037 07:28:00 GMT\r\nSet-Cookie: u=; Max-Age=0\r\nSet-Cookie: bad\r\nContent-Length: 27\r\n\r\n<html><b>hi</b></html>\r\nxx",
        "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\n\r\n{\"e\":1}",
        "HTTP/1.1 302 \r\nLocation: /x\r\n\r\n",
        "HTTP/1.0 500 Internal Server Error\r\n\r\n<?xml version=\"1.0\"?><a/>",
        "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\n\u0089PNG\r\n\u001a\n",
        "HTTP/1.1 200 OK\r\n\r\n<!DOCTYPE html><html><head><title>t</title></head></html>",
        "HTTP/1.1 200 OK\r\n\r\nfunction f(){return 1;}",
        "HTTP/1.1 200 OK\r\nContent-Type: text/css\r\n\r\nbody{color:red}",
        "HTTP/1.1 200 OK\r\nContent-Type: image/svg+xml\r\n\r\n<svg xmlns=\"http://www.w3.org/2000/svg\"/>",
        "HTTP/1.1 200 OK\r\n\r\n{\"json\":true}",
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nplain words",
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\nGIF89a....",
        "HTTP/1.1 204 No Content\r\n\r\n",
        "HTTP/2 200\r\ncontent-type: text/html\r\n\r\n<p>x</p>",
        "HTTP/1.1 999 Odd\nX: lf\n\nlf body",
    };

    /** Bodies for Burp's content sniffer (base64): hand-written cases and a
     *  sample of the fuzz corpus in qa/burp-captures-2026-12-09/montoya-http/sniff. */
    static final String[] SNIFF = {
        "PGh0bWw+",
        "PEhUTUw+PGJvZHk+eDwvYm9keT48L0hUTUw+",
        "PCFET0NUWVBFIGh0bWw+",
        "PCFkb2N0eXBlIEhUTUwgUFVCTElDICItLy9XM0MvL0RURCBIVE1MIDQuMDEvL0VOIj4=",
        "PCFET0NUWVBFIG5vdGUgU1lTVEVNICJuLmR0ZCI+",
        "PCFET0NUWVBFIHggUFVCTElDICJhIiAiYiI+",
        "PD94bWwgdmVyc2lvbj0iMS4wIj8+",
        "PD9YTUwgdmVyc2lvbj0iMS4wIj8+PGEvPg==",
        "PHJzcyB2ZXJzaW9uPSIyLjAiPg==",
        "PGE+MTwvYT4=",
        "PGRpdj54PC9kaXY+",
        "PGZvbz54PC9mb28+",
        "PGZvby8+",
        "PHA+dDwvcD4=",
        "PHggeT0iMSIvPg==",
        "PCEtLSBjIC0tPg==",
        "PCEtLSBjIC0tPiA=",
        "Ly9jCg==",
        "LyogYyAqLw==",
        "eyJhIjoxfQ==",
        "e2E6MX0=",
        "e30=",
        "eyB9",
        "WzEsMl0=",
        "W10=",
        "WyJhIiwiYiJd",
        "W3RydWUsZmFsc2UsbnVsbF0=",
        "W3siYSI6MX0sWzJdXQ==",
        "Wy0xLjVlKzMsIDJd",
        "WzEgLCAyIF0=",
        "ZnVuY3Rpb24gZigpe30=",
        "dmFyIHg9MTs=",
        "Zm9yICg7Oyl7fQ==",
        "ZG9jdW1lbnQud3JpdGUoMSk=",
        "dHJ5e3goKX1jYXRjaChlKXt9",
        "dHJ5IHs=",
        "eCA9IDE=",
        "Zm9vKDEp",
        "Ym9keSB7IGNvbG9yOiByZWQgfQ==",
        "QGltcG9ydCB1cmwoYS5jc3MpOw==",
        "e1xydGYxIGhlbGxvfQ==",
        "aGVsbG8gd29ybGQ=",
        "cGxhaW4gdGV4dAo=",
        "AAECYmluYXJ5",
        "R0lGODlhAAECAw==",
        "iVBORw0KGgoAAA==",
        "Qk0AAAAAAA==",
        "RldTAAAAAA==",
        "Q1dTAQIDBA==",
        "d09GRgABAAA=",
        "d09GMgABAAA=",
        "/9j/4AAQSkZJRgD/2Q==",
        "/9j/4AAQSkZJRgA=",
        "SUkqAAgA",
        "SUlCAAECAw==",
        "TU0AQgECAw==",
        "77u/PGh0bWw+",
        "77u/aGVsbG8=",
        "/v8AaABp",
        "ICAg",
        "Cgo=",
        "PGNyb3NzLWRvbWFpbi1wb2xpY3k+PGFsbG93Lz48L2Nyb3NzLWRvbWFpbi1wb2xpY3k+",
        "PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==",
        "PHRpdGxlPnQ8L3RpdGxlPg==",
        "PGltZyBzcmM9eD4=",
        "PGEgaHJlZj0ieCI+eTwvYT4=",
        "PHRhYmxlPjwvdGFibGU+",
        "dGV4dCA8Yj5ib2xkPC9iPg==",
        "YQFi",
        "eHh4eHg=",
        "AQEBYWJjZGVm",
        "PCEtLSBvbmx5IC0tPg==",
        "PD94bWwgdmVyc2lvbj0iMS4wIj8+PCEtLSBjIC0tPg==",
        "PGhlYWQ+PHRpdGxlPg==",
        "InN0ciI=",
        "MTIz",
        "dHJ1ZQ==",
        "bnVsbA==",
        "KnttYXJnaW46MH0=",
        "YSB7YjpjfQ==",
        "PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciPjwvc3ZnPg==",
        "PG5vdGU+PHRvPng8L3RvPjwvbm90ZT4=",
        "PCFET0NUWVBFIGh0bWwgUFVCTElDICItLy9XM0MvL0RURCBYSFRNTCAxLjAvL0VOIiAieCI+",
        "PCFET0NUWVBFIHN2ZyBQVUJMSUMgIi0vL1czQy8vRFREIFNWRyAxLjEvL0VOIiAiaHR0cDovL3d3dy53My5vcmcvR3JhcGhpY3MvU1ZHLzEuMS9EVEQvc3ZnMTEuZHRkIj4=",
        "CQ0KeyJrIjogInYifQo=",
        "WwogIHsiaWQiOiAxfSwKICB7ImlkIjogMn0KXQ==",
        "WzEsXQ==",
        "WyJhXCJiIl0=",
        "eyJhXCJiIjoxfQ==",
        "eDt5O3o=",
        "PCEtLT4=",
        "PDw+Pg==",
        "PA==",
        "Pg==",
        "YQ==",
        "ew==",
        "Ww==",
        "MAEBdmFyIGh0bWw8Zm9vMCwt",
        "JF1cJCovAT4=",
        "ZR8JLzxkaXaJPC9kaXY+PHJzcyw6eA==",
        "PC9mb28+eEhUTUw/KW51bGwq",
        "U1lTVEVNfTsNO0VodG1sKmZhbHNlRVBVQkxJQw==",
        "Ly+JdHJ5LypIVE1MLyo=",
        "PD94bWxAaW1wb3J0Ly8tAB8s77u/AFBVQkxJQ3RydWU=",
        "dHJ1ZSovOw==",
        "Pz50cnVlRSI9Oj5IVE1MKi8=",
        "PC0tPmh0bWw+O2Uw",
        "ZmFsc2VmdW5jdGlvbokhiSove0hUTUwvKzxmb2+JLw==",
        "U1lTVEVNK3gtCQ==",
        "77u/DT47PCFkb2N0eXBle3RydWUiayIgCQk=",
        "77u/JCovKy1mYWxzZXRydWUNMA==",
        "WwlbDf88IWRvY3R5cGU8P3htbFBVQkxJQz48cnNzPC9kaXY+ezs=",
        "W1NZU1RFTUUtPHJzcx8uOiwfAABudWxs",
        "W++7vy0NPD94bWw=",
        "Ii8qMC0/KnZhciBodG1sdHJ1ZQ==",
        "ZQ==",
        "PD94bWwqLyovfSHvu78fMCIgOiJrIm51bGw=",
        "PTw/eG1sKi88IWRvY3R5cGUtLy8NISI=",
        "YTxkaXYpAIldIFz/iVNZU1RFTTxkaXYx",
        "K2H/QGltcG9ydCJrIjxmb28sSFRNTHRyef8p",
        "PCEtLTxkaXYr",
        "PC9kaXY+MA0qLSsuKABTWVNURU1QVUJMSUM=",
        "bnVsbB9dDS4vLCQA",
        "PQ==",
        "PHJzc2Eq",
        "PHJzcw==",
        "CT0rLTs=",
        "HwEiayKJPx99W2h0bWw8AWh0bWwv",
        "OjwvZm9vPlNZU1RFTSFmYWxzZTxkaXYvCmh0bWw=",
        "Pzxyc3N4IiJrIiE8Zm9vPD94bWwg",
        "UFVCTElDRS0tPlBVQkxJQ3RyeQ==",
        "LS0+XDwvZGl2Pg==",
        "XCQ/IDwvZm9vPjxmb288cnNzCiov",
        "UFVCTElDZmFsc2U/Pgpd",
        "PGZvb++7vzE/PGZvbyovAGU=",
        "PC9kaXY+",
        "dmFyIDwhLS0pLSFcZXZhciBbZmFsc2VlbnVsbC8q",
        "PGRpdi8vIA0JLSpAaW1wb3J0ImsiaHRtbDwvZGl2Pgk9",
        "MDxyc3M8IWRvY3R5cGUuIg==",
        "UFVCTElD77u/bnVsbD8+Kf99Ij4=",
        "PGRpdijvu78sPCFkb2N0eXBleGErPA==",
        "KSovMSg=",
        "CTwvZGl2PlNZU1RFTT14ZnVuY3Rpb246",
        "ZnVuY3Rpb24=",
        "MSp7XC3/PC9kaXY+Wy8v",
        "dmFyICQfCkBpbXBvcnRmYWxzZS8v",
        "Ly97PC9kaXY+XDtcfV0K",
        "KQ==",
        "Ki88IS0taHRtbD8vKio8L2Rpdj6JZnVuY3Rpb24=",
        "ADw8P3htbA10cnVlLS0+ZmFsc2U=",
        "Pjrvu790cnVlLiohPC9kaXY+PQ==",
        "dHJ5aHRtbCEvLyEkPGRpdlBVQkxJQy8qKjA=",
        "W1xIVE1MLS0+Ki8/PiEwCTxodG1sWzwvZGl2Pg==",
        "fV0vKokpPC9mb28+LQ0f",
        "PCBudWxsMSo=",
        "Pz4=",
        "aHRtbCEt",
        "QGltcG9ydAkuPis=",
        "LyoJKwFAaW1wb3J0PGZvbyk=",
        "Ly08IS0tPCEtLT12YXIgZmFsc2VmdW5jdGlvbjxkaXYvL0U9ZmFsc2U=",
        "PCEtLQEJCSxmYWxzZWZ1bmN0aW9u",
        "dHJ5PGRpdokkDXRydWUKKDo=",
        "PC9mb28+Ki8g",
        "PC9mb28+Wy90cnVlLjwhLS08P3htbA==",
        "LS0+dHJ5dHJ1ZQ==",
        "XQlodG1sPGZvbygvLyxhPQ==",
        "PGRpdlw6",
        "dmFyID48P3htbD2JKi8+",
        "AA==",
        "O3RydWVmdW5jdGlvbg==",
        "dHJ1ZQBAaW1wb3J0PD94bWxIVE1MXDw8IS0tMQ==",
        "UFVCTElDIigtLT5cPCFkb2N0eXBlIi8vIkBpbXBvcnQ8ZGl2Ook=",
        "dHJ5SFRNTDwhLS0=",
        "W1BVQkxJQytFOw==",
        "U1lTVEVN/2V2YXIgKl0pQGltcG9ydD4NfQ==",
        "W251bGw9dHJ5Kjo8ZGl2ZmFsc2UgPGRpdi4JiQ==",
        "LS0+iVNZU1RFTT0qLw==",
        "ZQ0idHJ1ZTE8PHJzcw==",
        "Ly8K77u/O/9ldHJ1ZQ==",
        "MTxkaXYBPy8vLXhQVUJMSUN9aHRtbCJQVUJMSUMtLT4=",
        "PGZvby0JOlNZU1RFTTw/eG1sfTwhLS0NPGZvb2UvKgE=",
        "PzwhZG9jdHlwZTw/eG1sMGE=",
        "Lwok",
        "LS0+",
        "PGRpdi8qezxmb29d",
        "KQovKmUrLS0+ID9TWVNURU0=",
        "aHRtbGh0bWxmdW5jdGlvbg==",
        "OmZhbHNlPGZvbw==",
        "IWZhbHNlaHRtbGEgDX17KQ==",
        "aHRtbA==",
        "Lyp9PCEtLQEqLy0tPj4=",
        "XDwhLS08IS0tIgA=",
        "IjwvZGl2Pi8qOlNZU1RFTQ==",
        "MTxkaXY8Zm9vOjxmb28vLzxmb28=",
        "dHJ5Ki90cnks77u/iWE=",
        "PHJzc++7vyovSFRNTCFIVE1MPCFkb2N0eXBlUFVCTElDYYk8L2Zvbz4kXA==",
        "KQkJdmFyICov/wE=",
        "Pz4iayJodG1s",
        "PXg+MT8+PXRyeT1mdW5jdGlvbngwLypl",
        "Ly8odmFyIDuJPXtIVE1MPW51bGwu",
        "dHJ5Ly8w",
        "PT0kKTwvZm9vPnuJLzwhLS0KLSJrIi4=",
        "SFRNTAoJdHJ5KSJrIj1IVE1MZmFsc2Xvu78B",
        "Pz48AXgK",
        "Pz4=",
        "Ki8=",
        "LSkiayJFSFRNTCIu",
        "PGh0bWxldmFyIC48L2Zvbz57dmFyICqJLg==",
        "eCovfXZhciA8L2Rpdj57Pz48IS0tPD94bWx4AWZhbHNlKi8=",
        "PC9kaXY+PCEtLTxmb28rHy5FHzxkaXY=",
        "Cg==",
        "PHJzc112YXIgIjxkaXY/Pi8qIDwvZGl2PmZ1bmN0aW9ubnVsbA==",
        "LTs8IWRvY3R5cGUqMS0tPi4=",
        "YSkA/zErKi88IS0taHRtbA==",
        "DUUo//9QVUJMSUMhUFVCTElDMTwvZGl2Pio=",
        "Ww==",
        "QGltcG9ydDxAaW1wb3J0Ki//RTwhZG9jdHlwZSJrIgE8P3htbCA8IS0tHw==",
        "IjB9PCFkb2N0eXBlLlx0cnlodG1sDQ==",
        "eDoNeCAtImsi",
        "PD94bWx4PQ==",
        "aHRtbHRydWVhPIkhMAEJISov",
        "dHJ1ZUhUTUxQVUJMSUMvL2Z1bmN0aW9uSFRNTO+7vw==",
        "/w08L2Zvbz48P3htbC48P3htbC0tPg==",
        "Kw==",
        "IQ==",
        "eywN",
        "LGh0bWwvL1xIVE1MKi+JKi9mYWxzZVNZU1RFTSF0cnko",
        "PjwvZGl2PlwkP10NdHJ1ZTxyc3NTWVNURU0iayIqLyI=",
        "KGF2YXIgOzxkaXZ0cnlmdW5jdGlvbgFudWxseDEqLA==",
        "Kg==",
        "PGZvbzw/eG1sZQ==",
        "PHJzc1NZU1RFTWUfKA==",
        "KQ==",
        "PHJzc3RyeUhUTUxcL1NZU1RFTT08P3htbDwvZGl2Pg==",
        "Pz57LS0+",
        "dHJ1ZToKPC9mb28+77u/",
        "RVtdPGRpdmF4AA==",
        "PCEtLSw9PC9kaXY+KAkKLi48IWRvY3R5cGU8cnNzbnVsbEU=",
        "iS88cnNzLD9FMDp0cnk=",
        "PA==",
        "dmFyIGVmdW5jdGlvbi4rIitlKTwvZGl2Piw9PQ==",
        "77u/MTw/eG1s",
        "U1lTVEVNPC9kaXY+dHJ1ZYk/Pm51bGw8P3htbB8vL0hUTUwAIWZhbHNl",
        "PD94bWw=",
        "PGRpdg==",
        "CTBh",
        "PGZvb3tFdHJ1ZVBVQkxJQw==",
        "PC9kaXY+SFRNTHZhciA=",
        "MP88cnNz",
        "Ki8vLyJrIlNZU1RFTSj/LTwvZm9vPnRyeTwvZGl2PmZhbHNlPHJzczo=",
        "ImsiW251bGyJOi0iayI=",
        "Li08L2Zvbz50cnVlPGZvbyAKLDs+SFRNTHZhciAu",
        "Ki88IS0taHRtbA==",
        "e3RydWU7",
        "Oz4t",
        "ZTwhLS08IS0tPCEtLSF7PGRpdh8N",
        "ImsiJDxmb29FAQ2JKm51bGw8L2Rpdj4A",
        "LA09",
        "QGltcG9ydIk/ZTwhZG9jdHlwZS48IWRvY3R5cGU8IWRvY3R5cGU=",
        "MXg/RXRydWVodG1sZmFsc2U=",
        "PC9mb28+Ki9mYWxzZQ==",
        "LA==",
        "Ki8+KjtIVE1M",
        "IiJrInRydWUiLyo=",
        "KkBpbXBvcnR7",
        "/++7vy0tPg==",
        "PC9mb28+DWE8IWRvY3R5cGVl",
        "KWh0bWwo",
        "Pz4BKDw8KEV7IQA8cnNz",
        "Lg==",
        "MHg8cnNz",
        "Pz4fPC9mb28+KjwhZG9jdHlwZTwvZm9vPnZhciBmYWxzZSov",
        "ZmFsc2UtQGltcG9ydDw/eG1sAVw8ZUU=",
        "PAA+dHJ5CSA+",
        "YQkiPz4vLy8vPz4kPD94bWwqLw==",
        "LS0+OjCJaHRtbA==",
        "eDwhZG9jdHlwZSw=",
        "Ly8uMA==",
        "DSxbbnVsbCJrImEuIT88L2Rpdj4qLw==",
        "iStdPCEtLSAJU1lTVEVNLyoN",
        "MA==",
        "Ly8kdHJ5PGRpdi0tPg==",
        "XA==",
        "IiIvL1s8IWRvY3R5cGV4L3ZhciAs",
        "fS0tPj8+LTwhLS14K2Uu",
        "IGU/ATxyc3M7Imsi",
        "77u/",
        "CQ==",
        "RS4NClBVQkxJQ2V9ZmFsc2V0cnk=",
        "77u/PAABXTBTWVNURU0=",
        "KVNZU1RFTS8qPCw=",
        "LS4gbnVsbDo=",
        "dmFyIGZhbHNlPDxyc3N7",
        "ZmFsc2UhPA==",
        "dHJ5dmFyICp0cnkgADwvZm9vPi1odG1sIXs=",
        "ZQ==",
        "PHJzc3RyeUBpbXBvcnQ=",
        "PQ==",
        "HyB2YXIgU1lTVEVNPTE8L2Rpdj4=",
        "ew0+Ki0tPm51bGxcK0BpbXBvcnQ=",
        "ZnVuY3Rpb24wiSJAaW1wb3J0",
        "PC9mb28+LyohXStmdW5jdGlvbiE=",
        "XQ==",
        "LS0+dHJ5PC9kaXY+LSw8IS0tPz52YXIgPnRyeVswXA==",
        "SFRNTGZ1bmN0aW9uDSJrIjwhLS0=",
        "aHRtbA==",
        "dHJ1ZXtc",
        "ZUBpbXBvcnRQVUJMSUNmYWxzZWZ1bmN0aW9ufUBpbXBvcnRmYWxzZTo=",
        "ZnVuY3Rpb24sH1NZU1RFTR8iew==",
        "bnVsbC8qOw==",
        "U1lTVEVNe10KKzAfPD94bWxAaW1wb3J0PHJzcyQ=",
        "PC9mb28+PCFkb2N0eXBlLg==",
        "YXRyeS9heFNZU1RFTW51bGxodG1sPAA6",
        "XGZhbHNlUFVCTElDaHRtbEhUTUw=",
        "LyorPQ==",
        "Ow==",
        "DXhodG1sPHJzc1NZU1RFTXRydWV4PD94bWx7",
        "77u/U1lTVEVNU1lTVEVNdmFyIHRyeXRydWVddHJ1ZTwvZGl2PlBVQkxJQ30=",
        "IjsgXGUkdHJ5PGRpdi57ATwvZm9vPiA=",
        "KHg8L2Zvbz4=",
        "ImsiPD94bWwu",
        "PS0tPi8vezxkaXY=",
        "QGltcG9ydEBpbXBvcnRodG1sIC0vLy1mYWxzZSs=",
        "IB97CSkJLV0NQGltcG9ydCg8L2Zvbz4+",
        "iS0tPlt7CVBVQkxJQyovU1lTVEVNOik+",
        "bnVsbD8+QGltcG9ydB88L2Rpdj4pIS8qPCFkb2N0eXBl",
        "PD94bWw=",
        "Lyw8L2Rpdj4rPGRpdi8vKm51bGxmdW5jdGlvbls8L2Zvbz5cPA==",
        "Pj3/MDxmb29AaW1wb3J0O2Z1bmN0aW9uU1lTVEVN",
        "fTwhZG9jdHlwZTxcAWEqLzwhLS0vPz4/",
        "RS8viQ==",
        "iXRyeQA8P3htbEhUTUx0cnl0cnVlPGRpdiov",
        "dHJ1ZVsgdmFyIDw/eG1s",
        "JD0w",
        "ew==",
        "iQ08Zm9vCWV0cnVldHJ1ZQAf",
        "IlNZU1RFTVxTWVNURU0t",
        "ZS9hKl0NWysAPCFkb2N0eXBlLA==",
        "LwkuK3RydWUNKy8vPT8+Lyo/",
        "AA==",
        "dHJ1ZQpodG1sCShFbnVsbHZhciA8L2Rpdj5FU1lTVEVNLX0=",
        "YUBpbXBvcnQiIkV0cnlmdW5jdGlvbkhUTUwxMB8=",
        "DWU6LB8iKw==",
        "LkhUTUwJdHJ5PXRydWV4Ki8kLS0tPl1mYWxzZQ==",
        "JEhUTUyJKFwqLztcQGltcG9ydCEB",
        "DV12YXIgPGZvbzxmb29AaW1wb3J0KGZ1bmN0aW9uXQ==",
        "PGZvbyE/",
        "PHggeT0iMSIvPolQTkcNChoKAAA=",
        "PCEtLSBjIC0tPjwhLS0gYyAtLT4=",
        "e2E6MX1mb3IgKDs7KXt9",
        "PEhUTUw+PGJvZHk+eDwvYm9keT48L0hUTUw+PD9YTUwgdmVyc2lvbj0iMS4wIj8+PGEvPg==",
        "W117ImEiOjF9",
        "PCFET0NUWVBFIHggUFVCTElDICJhIiAiYiI+PD94bWwgdmVyc2lvbj0iMS4wIj8+PCEtLSBjIC0tPg==",
        "W3RydWUsZmFsc2UsbnVsbF14ID0gMQ==",
        "PEhUTUw+PGJvZHk+eDwvYm9keT48L0hUTUw+CQ0KeyJrIjogInYifQo=",
        "dmFyIHg9MTt0cnl7eCgpfWNhdGNoKGUpe30=",
        "PGEgaHJlZj0ieCI+eTwvYT5AaW1wb3J0IHVybChhLmNzcyk7",
        "dHJ5IHthAWI=",
        "ezxodG1sPg==",
        "W3g7eTt6",
        "eCA9IDFCTQAAAAAA",
        "Wy0xLjVlKzMsIDJdPD94bWwgdmVyc2lvbj0iMS4wIj8+",
        "Zm9yICg7Oyl7fXs=",
        "eyB9dHJ5e3goKX1jYXRjaChlKXt9",
    };

    static void run(Consumer<String> out) {
        json(out);

        // Action results, payloads, WebSocket and intercept verdicts, small value types.
        {
            burp.api.montoya.http.message.requests.HttpRequest rq = burp.api.montoya.http.message.requests.HttpRequest.httpRequest(burp.api.montoya.http.HttpService.httpService("a.test", 443, true), "GET /x?y=1 HTTP/1.1\r\nHost: a.test\r\n\r\n");
            burp.api.montoya.http.message.responses.HttpResponse rs = burp.api.montoya.http.message.responses.HttpResponse.httpResponse("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            burp.api.montoya.core.Annotations an = burp.api.montoya.core.Annotations.annotations("note", burp.api.montoya.core.HighlightColor.RED);
            java.util.function.Function<Object, String> rqs = o -> o == null ? "null" : esc(o.toString());
            java.util.function.Function<burp.api.montoya.core.Annotations, String> ans = a -> a == null ? "null" : esc(a.notes()) + "/" + a.highlightColor();
            one(out, "act.req", () -> { var x = burp.api.montoya.http.handler.RequestToBeSentAction.continueWith(rq); return x.action() + "|" + rqs.apply(x.request()) + "|" + ans.apply(x.annotations()); });
            one(out, "act.reqAn", () -> { var x = burp.api.montoya.http.handler.RequestToBeSentAction.continueWith(rq, an); return x.action() + "|" + ans.apply(x.annotations()); });
            one(out, "act.reqNull", () -> { var x = burp.api.montoya.http.handler.RequestToBeSentAction.continueWith(null); return x.action() + "|" + rqs.apply(x.request()); });
            one(out, "act.reqDrop", () -> { var x = burp.api.montoya.http.handler.RequestToBeSentAction.drop(); return x.action() + "|" + rqs.apply(x.request()) + "|" + ans.apply(x.annotations()); });
            one(out, "act.reqDropAn", () -> { var x = burp.api.montoya.http.handler.RequestToBeSentAction.drop(an); return x.action() + "|" + ans.apply(x.annotations()); });
            one(out, "act.reqSpoof", () -> { var x = burp.api.montoya.http.handler.RequestToBeSentAction.spoof(rs); return x.action() + "|" + rqs.apply(x.request()) + "|" + ans.apply(x.annotations()); });
            one(out, "act.reqSpoofAn", () -> { var x = burp.api.montoya.http.handler.RequestToBeSentAction.spoof(rs, an); return x.action() + "|" + ans.apply(x.annotations()); });
            one(out, "act.reqEq", () -> burp.api.montoya.http.handler.RequestToBeSentAction.continueWith(rq).equals(burp.api.montoya.http.handler.RequestToBeSentAction.continueWith(rq)));
            one(out, "act.resp", () -> { var x = burp.api.montoya.http.handler.ResponseReceivedAction.continueWith(rs); return x.action() + "|" + rqs.apply(x.response()) + "|" + ans.apply(x.annotations()); });
            one(out, "act.respAn", () -> { var x = burp.api.montoya.http.handler.ResponseReceivedAction.continueWith(rs, an); return ans.apply(x.annotations()); });
            one(out, "act.prq", () -> { var x = burp.api.montoya.proxy.http.ProxyRequestReceivedAction.continueWith(rq); return x.action() + "|" + ans.apply(x.annotations()); });
            one(out, "act.prqI", () -> burp.api.montoya.proxy.http.ProxyRequestReceivedAction.intercept(rq, an).action());
            one(out, "act.prqN", () -> burp.api.montoya.proxy.http.ProxyRequestReceivedAction.doNotIntercept(rq).action());
            one(out, "act.prqD", () -> { var x = burp.api.montoya.proxy.http.ProxyRequestReceivedAction.drop(); return x.action() + "|" + rqs.apply(x.request()) + "|" + ans.apply(x.annotations()); });
            one(out, "act.prqF", () -> { var x = burp.api.montoya.proxy.http.ProxyRequestReceivedAction.proxyRequestReceivedAction(rq, an, burp.api.montoya.proxy.MessageReceivedAction.DROP); return x.action() + "|" + ans.apply(x.annotations()); });
            one(out, "act.prqFnull", () -> burp.api.montoya.proxy.http.ProxyRequestReceivedAction.proxyRequestReceivedAction(rq, null, null).action());
            one(out, "act.prs", () -> { var x = burp.api.montoya.proxy.http.ProxyResponseReceivedAction.continueWith(rs); return x.action() + "|" + ans.apply(x.annotations()); });
            one(out, "act.prsD", () -> burp.api.montoya.proxy.http.ProxyResponseReceivedAction.drop().action());
            one(out, "act.prts", () -> { var x = burp.api.montoya.proxy.http.ProxyRequestToBeSentAction.continueWith(rq); return x.action() + "|" + ans.apply(x.annotations()); });
            one(out, "act.prtsD", () -> burp.api.montoya.proxy.http.ProxyRequestToBeSentAction.drop().action());
            one(out, "act.prtr", () -> { var x = burp.api.montoya.proxy.http.ProxyResponseToBeSentAction.continueWith(rs, an); return x.action() + "|" + ans.apply(x.annotations()); });
            one(out, "act.prtrD", () -> burp.api.montoya.proxy.http.ProxyResponseToBeSentAction.drop().action());
            one(out, "act.sess", () -> { var x = burp.api.montoya.http.sessions.ActionResult.actionResult(rq); return rqs.apply(x.request()) + "|" + ans.apply(x.annotations()); });
            one(out, "act.sessAn", () -> ans.apply(burp.api.montoya.http.sessions.ActionResult.actionResult(rq, an).annotations()));
            one(out, "act.sessNull", () -> rqs.apply(burp.api.montoya.http.sessions.ActionResult.actionResult(null).request()));
            one(out, "ws.txt", () -> { var x = burp.api.montoya.websocket.TextMessageAction.continueWith("hi"); return x.action() + "|" + esc(x.payload()); });
            one(out, "ws.txtD", () -> { var x = burp.api.montoya.websocket.TextMessageAction.drop(); return x.action() + "|" + esc(x.payload()); });
            one(out, "ws.txtA", () -> { var x = burp.api.montoya.websocket.TextMessageAction.textMessageAction("p", burp.api.montoya.websocket.MessageAction.DROP); return x.action() + "|" + esc(x.payload()); });
            one(out, "ws.txtNull", () -> esc(burp.api.montoya.websocket.TextMessageAction.continueWith((String) null).payload()));
            one(out, "ws.bin", () -> { var x = burp.api.montoya.websocket.BinaryMessageAction.continueWith(burp.api.montoya.core.ByteArray.byteArray("ab")); return x.action() + "|" + x.payload(); });
            one(out, "ws.binD", () -> { var x = burp.api.montoya.websocket.BinaryMessageAction.drop(); return x.action() + "|" + x.payload(); });
            one(out, "ws.binA", () -> burp.api.montoya.websocket.BinaryMessageAction.binaryMessageAction(burp.api.montoya.core.ByteArray.byteArray("q"), burp.api.montoya.websocket.MessageAction.CONTINUE).action());
            one(out, "ws.ptr", () -> { var x = burp.api.montoya.proxy.websocket.TextMessageReceivedAction.continueWith("t"); return x.action() + "|" + esc(x.payload()); });
            one(out, "ws.ptrI", () -> burp.api.montoya.proxy.websocket.TextMessageReceivedAction.intercept("t").action());
            one(out, "ws.ptrN", () -> burp.api.montoya.proxy.websocket.TextMessageReceivedAction.doNotIntercept("t").action());
            one(out, "ws.ptrD", () -> { var x = burp.api.montoya.proxy.websocket.TextMessageReceivedAction.drop(); return x.action() + "|" + esc(x.payload()); });
            one(out, "ws.pbr", () -> burp.api.montoya.proxy.websocket.BinaryMessageReceivedAction.intercept(burp.api.montoya.core.ByteArray.byteArray("z")).action());
            one(out, "ws.pbrD", () -> { var x = burp.api.montoya.proxy.websocket.BinaryMessageReceivedAction.drop(); return x.action() + "|" + x.payload(); });
            one(out, "ws.pts", () -> { var x = burp.api.montoya.proxy.websocket.TextMessageToBeSentAction.continueWith("s"); return x.action() + "|" + esc(x.payload()); });
            one(out, "ws.ptsD", () -> burp.api.montoya.proxy.websocket.TextMessageToBeSentAction.drop().action());
            one(out, "ws.pbs", () -> { var x = burp.api.montoya.proxy.websocket.BinaryMessageToBeSentAction.continueWith(burp.api.montoya.core.ByteArray.byteArray("b")); return x.action() + "|" + x.payload(); });
            one(out, "ws.pbsD", () -> { var x = burp.api.montoya.proxy.websocket.BinaryMessageToBeSentAction.drop(); return x.action() + "|" + x.payload(); });
            one(out, "pl.str", () -> burp.api.montoya.intruder.GeneratedPayload.payload("abc").value().toString());
            one(out, "pl.bytes", () -> burp.api.montoya.intruder.GeneratedPayload.payload(burp.api.montoya.core.ByteArray.byteArray("xy")).value().toString());
            one(out, "pl.end", () -> String.valueOf(burp.api.montoya.intruder.GeneratedPayload.end().value()));
            one(out, "pl.null", () -> String.valueOf(burp.api.montoya.intruder.GeneratedPayload.payload((String) null).value()));
            one(out, "pl.use", () -> { var x = burp.api.montoya.intruder.PayloadProcessingResult.usePayload(burp.api.montoya.core.ByteArray.byteArray("u")); return x.action() + "|" + x.processedPayload(); });
            one(out, "pl.skip", () -> { var x = burp.api.montoya.intruder.PayloadProcessingResult.skipPayload(); return x.action() + "|" + x.processedPayload(); });
            one(out, "pl.ppr", () -> { var x = burp.api.montoya.intruder.PayloadProcessingResult.payloadProcessingResult(burp.api.montoya.core.ByteArray.byteArray("v"), burp.api.montoya.intruder.PayloadProcessingAction.SKIP_PAYLOAD); return x.action() + "|" + x.processedPayload(); });
            one(out, "sel.bytes", () -> { var x = burp.api.montoya.ui.Selection.selection(burp.api.montoya.core.ByteArray.byteArray("sel")); return x.contents() + "|" + x.offsets(); });
            one(out, "sel.range", () -> { var x = burp.api.montoya.ui.Selection.selection(2, 5); return x.contents() + "|" + (x.offsets() == null ? "null" : x.offsets().startIndexInclusive() + "-" + x.offsets().endIndexExclusive()); });
            one(out, "sel.both", () -> { var x = burp.api.montoya.ui.Selection.selection(burp.api.montoya.core.ByteArray.byteArray("s"), 1, 3); return x.contents() + "|" + x.offsets().startIndexInclusive() + "-" + x.offsets().endIndexExclusive(); });
            one(out, "sel.bad", () -> burp.api.montoya.ui.Selection.selection(5, 2).offsets().startIndexInclusive());
            one(out, "key.str", () -> esc(burp.api.montoya.collaborator.SecretKey.secretKey("k123").toString()));
            one(out, "key.null", () -> String.valueOf(burp.api.montoya.collaborator.SecretKey.secretKey(null)));
            one(out, "ar.list", () -> burp.api.montoya.scanner.AuditResult.auditResult(List.of()).auditIssues().size());
            one(out, "ar.var", () -> burp.api.montoya.scanner.AuditResult.auditResult().auditIssues().size());
            one(out, "ar.null", () -> String.valueOf(burp.api.montoya.scanner.AuditResult.auditResult((List<burp.api.montoya.scanner.audit.issues.AuditIssue>) null).auditIssues()));
            one(out, "cc.seed", () -> burp.api.montoya.scanner.CrawlConfiguration.crawlConfiguration("https://a.test/", "https://b.test/").seedUrls());
            one(out, "cc.none", () -> burp.api.montoya.scanner.CrawlConfiguration.crawlConfiguration().seedUrls());
            one(out, "ac.cfg", () -> burp.api.montoya.scanner.AuditConfiguration.auditConfiguration(burp.api.montoya.scanner.BuiltInAuditConfiguration.LEGACY_PASSIVE_AUDIT_CHECKS) != null);
            one(out, "src.req", () -> { var x = burp.api.montoya.http.execution.SourcedRequest.sourcedRequest(rq); return rqs.apply(x.request()) + "|" + esc(x.label()); });
            one(out, "src.lbl", () -> esc(burp.api.montoya.http.execution.SourcedRequest.sourcedRequest(rq, "L1").label()));
            one(out, "src.null", () -> esc(burp.api.montoya.http.execution.SourcedRequest.sourcedRequest(rq, null).label()));
            one(out, "hk.ok", () -> { var x = burp.api.montoya.ui.hotkey.HotKey.hotKey("Do it", "Ctrl+Shift+D"); return esc(x.name()) + "|" + esc(x.hotkey()); });
            one(out, "hk.null", () -> esc(burp.api.montoya.ui.hotkey.HotKey.hotKey(null, null).name()));
            one(out, "menu.cap", () -> { var x = burp.api.montoya.ui.menu.Menu.menu("M"); return esc(x.caption()) + "|" + x.menuItems().size(); });
            one(out, "menu.items", () -> { var x = burp.api.montoya.ui.menu.Menu.menu("M").withMenuItems(burp.api.montoya.ui.menu.BasicMenuItem.basicMenuItem("a"), burp.api.montoya.ui.menu.BasicMenuItem.basicMenuItem("b")); return x.menuItems().size() + "|" + esc(x.menuItems().get(1).caption()); });
            one(out, "menu.recap", () -> esc(burp.api.montoya.ui.menu.Menu.menu("M").withCaption("N").caption()));
            one(out, "menu.immut", () -> { var x = burp.api.montoya.ui.menu.Menu.menu("M"); x.withCaption("Z"); return esc(x.caption()); });
            one(out, "mi.cap", () -> esc(burp.api.montoya.ui.menu.BasicMenuItem.basicMenuItem("x").caption()));
            one(out, "mi.run", () -> { int[] n = {0}; burp.api.montoya.ui.menu.BasicMenuItem.basicMenuItem("x").withAction(() -> n[0]++).action(); return n[0]; });
            one(out, "mi.noact", () -> { burp.api.montoya.ui.menu.BasicMenuItem.basicMenuItem("x").action(); return "ran"; });
            one(out, "mi.recap", () -> esc(burp.api.montoya.ui.menu.BasicMenuItem.basicMenuItem("x").withCaption("y").caption()));
            one(out, "ro.make", () -> burp.api.montoya.http.RequestOptions.requestOptions().withHttpMode(burp.api.montoya.http.HttpMode.HTTP_1).withResponseTimeout(5).withConnectionId("c").withServerNameIndicator("s").withUpstreamTLSVerification().withRedirectionMode(burp.api.montoya.http.RedirectionMode.ALWAYS) != null);
            one(out, "rp.make", () -> burp.api.montoya.http.execution.ResourcePool.resourcePool().withConcurrentRequestLimit(3).withMaxRetries(1).withThrottle(java.time.Duration.ofMillis(5)) != null);
            one(out, "rp.dflt", () -> burp.api.montoya.http.execution.ResourcePool.defaultResourcePool() != null);
            one(out, "rp.exist", () -> burp.api.montoya.http.execution.ResourcePool.existingResourcePool("Default resource pool") != null);
            one(out, "reo.make", () -> burp.api.montoya.http.execution.RequestEngineOptions.requestEngineOptions().withName("n").withResourcePool(burp.api.montoya.http.execution.ResourcePool.resourcePool()) != null);
            one(out, "ai.po", () -> burp.api.montoya.ai.chat.PromptOptions.promptOptions().withTemperature(0.5) != null);
            one(out, "ai.msgs", () -> (burp.api.montoya.ai.chat.Message.systemMessage("s") != null) + "|" + (burp.api.montoya.ai.chat.Message.userMessage("u") != null) + "|" + (burp.api.montoya.ai.chat.Message.assistantMessage("a") != null));
            one(out, "pl.lists", () -> {
                StringBuilder b = new StringBuilder();
                b.append(burp.api.montoya.persistence.PersistedList.persistedStringList().getClass().getInterfaces().length > 0);
                var l = burp.api.montoya.persistence.PersistedList.persistedIntegerList(); l.add(3); l.add(1); b.append("|").append(new java.util.ArrayList<>(l));
                var s = burp.api.montoya.persistence.PersistedList.persistedStringList(); s.add("a"); s.add(null); b.append("|").append(new java.util.ArrayList<>(s)).append("|").append(s.size());
                return b.toString();
            });
            one(out, "po.make", () -> { var p = burp.api.montoya.persistence.PersistedObject.persistedObject(); p.setString("k", "v"); p.setInteger("n", 4); return esc(p.getString("k")) + "|" + p.getInteger("n") + "|" + p.stringKeys() + "|" + p.getString("missing") + "|" + p.getInteger("missing"); });
            one(out, "ip.make", () -> {
                var ip = burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint.auditInsertionPoint("y", rq, 9, 10);
                return esc(ip.name()) + "|" + esc(ip.baseValue()) + "|" + ip.type() + "|" + esc(ip.buildHttpRequestWithPayload(burp.api.montoya.core.ByteArray.byteArray("PAY")).toString()) + "|" + ip.issueHighlights(burp.api.montoya.core.ByteArray.byteArray("PAY")).stream().map(r -> r.startIndexInclusive() + "-" + r.endIndexExclusive()).toList();
            });
            one(out, "ip.bad", () -> burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint.auditInsertionPoint("y", rq, 10, 9).baseValue());
            one(out, "ip.past", () -> burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint.auditInsertionPoint("y", rq, 0, 999).baseValue());
            one(out, "ba.len", () -> { var b = burp.api.montoya.core.ByteArray.byteArrayOfLength(3); return b.length() + "|" + b.getByte(0); });
            one(out, "ba.neg", () -> burp.api.montoya.core.ByteArray.byteArrayOfLength(-1).length());
        }


        // Settings panel builder and settings (validation and data before registration).
        {
            Call[] mk = {
                () -> burp.api.montoya.ui.settings.SettingsPanelSetting.stringSetting("s"),
                () -> burp.api.montoya.ui.settings.SettingsPanelSetting.stringSetting("s", "d"),
                () -> burp.api.montoya.ui.settings.SettingsPanelSetting.stringSetting("Head", "s", "d"),
                () -> burp.api.montoya.ui.settings.SettingsPanelSetting.integerSetting("i"),
                () -> burp.api.montoya.ui.settings.SettingsPanelSetting.integerSetting("i", 5),
                () -> burp.api.montoya.ui.settings.SettingsPanelSetting.integerSetting("Head", "i", 5),
                () -> burp.api.montoya.ui.settings.SettingsPanelSetting.booleanSetting("b"),
                () -> burp.api.montoya.ui.settings.SettingsPanelSetting.booleanSetting("b", true),
                () -> burp.api.montoya.ui.settings.SettingsPanelSetting.booleanSetting("Head", "b", true),
                () -> burp.api.montoya.ui.settings.SettingsPanelSetting.listSetting("l", "x", "y"),
                () -> burp.api.montoya.ui.settings.SettingsPanelSetting.listSetting("l", List.of("x", "y"), "y"),
                () -> burp.api.montoya.ui.settings.SettingsPanelSetting.listSetting("Head", "l", List.of("x", "y"), "y"),
                () -> burp.api.montoya.ui.settings.SettingsPanelSetting.listSetting("l", List.of("x", "y"), "z"),
                () -> burp.api.montoya.ui.settings.SettingsPanelSetting.listSetting("l"),
                () -> burp.api.montoya.ui.settings.SettingsPanelSetting.listSetting("l", List.of(), null),
                () -> burp.api.montoya.ui.settings.SettingsPanelSetting.listSetting("l", (List<String>) null, "x"),
                () -> burp.api.montoya.ui.settings.SettingsPanelSetting.stringSetting(null),
                () -> burp.api.montoya.ui.settings.SettingsPanelSetting.stringSetting(""),
                () -> burp.api.montoya.ui.settings.SettingsPanelSetting.stringSetting("s", (String) null),
                () -> burp.api.montoya.ui.settings.SettingsPanelSetting.stringSetting("", "s", "d"),
                () -> burp.api.montoya.ui.settings.SettingsPanelSetting.stringSetting(null, "s", "d"),
                () -> burp.api.montoya.ui.settings.SettingsPanelSetting.integerSetting("i", "Head"),
                () -> burp.api.montoya.ui.settings.SettingsPanelSetting.booleanSetting("b", "Head"),
            };
            for (int i = 0; i < mk.length; i++) {
                Call c = mk[i];
                one(out, "set.mk[" + i + "]", () -> { Object s = c.get(); return s == null ? "null" : "ok"; });
            }
            one(out, "set.build", () -> {
                var p = burp.api.montoya.ui.settings.SettingsPanelBuilder.settingsPanel()
                        .withTitle("T").withDescription("D").withPersistence(burp.api.montoya.ui.settings.SettingsPanelPersistence.PROJECT_SETTINGS)
                        .withSettings(burp.api.montoya.ui.settings.SettingsPanelSetting.stringSetting("s", "dflt"), burp.api.montoya.ui.settings.SettingsPanelSetting.booleanSetting("b", true),
                                burp.api.montoya.ui.settings.SettingsPanelSetting.integerSetting("i", 7), burp.api.montoya.ui.settings.SettingsPanelSetting.listSetting("l", List.of("x", "y"), "y"))
                        .withKeywords("k1", "k2").withKeywords(List.of("k2", "k3")).build();
                java.util.TreeSet<String> kw = new java.util.TreeSet<>(p.keywords());
                return esc(p.getString("s")) + "|" + p.getBoolean("b") + "|" + p.getInteger("i") + "|" + esc(p.getString("l")) + "|" + esc(p.getString("missing")) + "|" + p.getInteger("s") + "|" + kw;
            });
            one(out, "set.dup", () -> burp.api.montoya.ui.settings.SettingsPanelBuilder.settingsPanel().withSetting(burp.api.montoya.ui.settings.SettingsPanelSetting.stringSetting("s"))
                    .withSetting(burp.api.montoya.ui.settings.SettingsPanelSetting.integerSetting("s")).build() == null);
            one(out, "set.foreign", () -> burp.api.montoya.ui.settings.SettingsPanelBuilder.settingsPanel().withSetting(new burp.api.montoya.ui.settings.SettingsPanelSetting() {}).build() == null);
            one(out, "set.null", () -> burp.api.montoya.ui.settings.SettingsPanelBuilder.settingsPanel().withSetting(null).build() == null);
            one(out, "set.empty", () -> { var p = burp.api.montoya.ui.settings.SettingsPanelBuilder.settingsPanel().build(); return p.keywords().size() + "|" + esc(p.getString("x")); });
            one(out, "set.nokw", () -> burp.api.montoya.ui.settings.SettingsPanelBuilder.settingsPanel().withKeywords((String[]) null).build() == null);
        }


        // HTTP/2 requests built from a header list (HttpRequest.http2Request).
        {
            HttpService hs = HttpService.httpService("h.test", 443, true);
            List<HttpHeader> base = List.of(HttpHeader.httpHeader(":method", "POST"), HttpHeader.httpHeader(":path", "/a/b?x=1&y=2"),
                    HttpHeader.httpHeader(":authority", "h.test"), HttpHeader.httpHeader(":scheme", "https"),
                    HttpHeader.httpHeader("content-type", "application/x-www-form-urlencoded"), HttpHeader.httpHeader("cookie", "a=1"),
                    HttpHeader.httpHeader("cookie", "b=2"), HttpHeader.httpHeader("X-Mixed", "V"));
            List<List<HttpHeader>> variants = List.of(base,
                    List.of(HttpHeader.httpHeader(":method", "GET"), HttpHeader.httpHeader(":path", "/")),
                    List.of(HttpHeader.httpHeader(":path", "/p"), HttpHeader.httpHeader(":method", "PUT"), HttpHeader.httpHeader("a", "1")),
                    List.of(HttpHeader.httpHeader("a", "1")),
                    List.of(),
                    List.of(HttpHeader.httpHeader(":method", "GET"), HttpHeader.httpHeader(":path", "/"), HttpHeader.httpHeader("content-length", "99")),
                    List.of(HttpHeader.httpHeader(":method", "GET"), HttpHeader.httpHeader(":path", "/q?x=%41"), HttpHeader.httpHeader(":authority", "other.test:8443")),
                    List.of(HttpHeader.httpHeader(":method", "GET"), HttpHeader.httpHeader(":path", "/"), HttpHeader.httpHeader("Host", "hh.test")));
            String[] bodies = { "x=1&z=3", "", null };
            for (int v = 0; v < variants.size(); v++) {
                for (int bi = 0; bi < bodies.length; bi++) {
                    List<HttpHeader> hl = variants.get(v);
                    String body = bodies[bi];
                    String tag = "h2[" + v + "," + bi + "]";
                    one(out, tag, () -> HttpRequest.http2Request(hs, hl, body));
                    one(out, tag + ".hdrs", () -> {
                        StringBuilder b = new StringBuilder();
                        for (HttpHeader h : HttpRequest.http2Request(hs, hl, body).headers()) b.append(esc(h.name())).append('=').append(esc(h.value())).append(' ');
                        return b.toString();
                    });
                    one(out, tag + ".meta", () -> {
                        HttpRequest q = HttpRequest.http2Request(hs, hl, body);
                        return esc(q.httpVersion()) + "|" + esc(q.method()) + "|" + esc(q.path()) + "|" + esc(q.url()) + "|" + q.body().length() + "|" + esc(q.toString());
                    });
                }
            }
            one(out, "h2.bytes", () -> HttpRequest.http2Request(hs, base, ByteArray.byteArray("b\u00e9")));
            one(out, "h2.nullHeaders", () -> HttpRequest.http2Request(hs, null, "x"));
            one(out, "h2.nullService", () -> HttpRequest.http2Request(null, base, "x"));
            one(out, "h2.edit.hdr", () -> HttpRequest.http2Request(hs, base, "x").withAddedHeader("new", "1"));
            one(out, "h2.edit.hdrs", () -> {
                StringBuilder b = new StringBuilder();
                for (HttpHeader h : HttpRequest.http2Request(hs, base, "x").withAddedHeader("new", "1").withRemovedHeader("cookie").headers()) b.append(esc(h.name())).append('=').append(esc(h.value())).append(' ');
                return b.toString();
            });
            one(out, "h2.edit.body", () -> HttpRequest.http2Request(hs, base, "x").withBody("longer body"));
            one(out, "h2.edit.method", () -> HttpRequest.http2Request(hs, base, "x").withMethod("PATCH"));
            one(out, "h2.edit.path", () -> HttpRequest.http2Request(hs, base, "x").withPath("/new?q"));
            one(out, "h2.edit.param", () -> HttpRequest.http2Request(hs, base, "x=1").withAddedParameters(HttpParameter.urlParameter("u", "v")));
            one(out, "h2.eq", () -> HttpRequest.http2Request(hs, base, "x").equals(HttpRequest.http2Request(hs, base, "x")) + "|" + HttpRequest.http2Request(hs, base, "x").equals(HttpRequest.httpRequest(hs, HttpRequest.http2Request(hs, base, "x").toString())));
        }
        // SiteMapFilter.prefixFilter.
        for (String pf : new String[] { null, "", "https://h.test/a", "HTTPS://h.test/a", "https://h.test/a/b?x" }) {
            one(out, "smf[" + pf + "]", () -> {
                var f = burp.api.montoya.sitemap.SiteMapFilter.prefixFilter(pf);
                StringBuilder b = new StringBuilder();
                for (String u : new String[] { "https://h.test/a", "https://h.test/a/b?x=1", "https://h.test/", "http://h.test/a" }) b.append(f.matches(smNode(u)) ? 'Y' : 'n');
                return b.toString();
            });
        }

        HttpService svc = HttpService.httpService("h.test", 8443, true);
        for (int i = 0; i < REQUESTS.length; i++) {
            String raw = REQUESTS[i];
            one(out, "req[" + i + "]", () -> HttpRequest.httpRequest(raw));
            one(out, "req[" + i + "].svc", () -> HttpRequest.httpRequest(svc, raw));
            one(out, "req[" + i + "].bytes", () -> HttpRequest.httpRequest(ByteArray.byteArray(raw)));
        }
        HttpRequest get = HttpRequest.httpRequest(svc, REQUESTS[0]);
        HttpRequest post = HttpRequest.httpRequest(svc, REQUESTS[1]);
        HttpRequest json = HttpRequest.httpRequest(svc, REQUESTS[2]);
        HttpRequest xml = HttpRequest.httpRequest(svc, REQUESTS[3]);
        HttpRequest multi = HttpRequest.httpRequest(svc, REQUESTS[4]);
        HttpRequest ck = HttpRequest.httpRequest(svc, REQUESTS[5]);
        HttpRequest bare = HttpRequest.httpRequest(REQUESTS[6]);
        HttpRequest[] all = { get, post, json, xml, multi, ck, bare };
        String[] names = { "get", "post", "json", "xml", "multi", "ck", "bare" };
        for (int i = 0; i < all.length; i++) {
            HttpRequest r = all[i];
            String n = names[i];
            one(out, n + ".addUrl", () -> r.withAddedParameters(HttpParameter.urlParameter("n w", "a b&c=d\u00e9")));
            one(out, n + ".addBody", () -> r.withAddedParameters(HttpParameter.bodyParameter("nb", "v v")));
            one(out, n + ".addCookie", () -> r.withAddedParameters(HttpParameter.cookieParameter("nc", "v;w")));
            one(out, n + ".addJson", () -> r.withAddedParameters(HttpParameter.parameter("nj", "1", HttpParameterType.JSON)));
            one(out, n + ".updX", () -> r.withUpdatedParameters(HttpParameter.urlParameter("x", "9 9")));
            one(out, n + ".updB", () -> r.withUpdatedParameters(HttpParameter.bodyParameter("b", "Z")));
            one(out, n + ".updMissing", () -> r.withUpdatedParameters(HttpParameter.urlParameter("missing", "1")));
            one(out, n + ".updJson", () -> r.withUpdatedParameters(HttpParameter.parameter("b", "Z", HttpParameterType.JSON)));
            one(out, n + ".updXml", () -> r.withUpdatedParameters(HttpParameter.parameter("b", "Z", HttpParameterType.XML)));
            one(out, n + ".updXmlAttr", () -> r.withUpdatedParameters(HttpParameter.parameter("a", "Z", HttpParameterType.XML_ATTRIBUTE)));
            one(out, n + ".updCookie", () -> r.withUpdatedParameters(HttpParameter.cookieParameter("a", "Z")));
            one(out, n + ".rmX", () -> r.withRemovedParameters(HttpParameter.urlParameter("x", "")));
            one(out, n + ".rmB", () -> r.withRemovedParameters(HttpParameter.bodyParameter("b", "")));
            one(out, n + ".rmCookie", () -> r.withRemovedParameters(HttpParameter.cookieParameter("b", "")));
            one(out, n + ".withParam", () -> r.withParameter(HttpParameter.urlParameter("y", "new")));
            one(out, n + ".withParamNew", () -> r.withParameter(HttpParameter.bodyParameter("zz", "1")));
            one(out, n + ".body", () -> r.withBody("new body"));
            one(out, n + ".bodyEmpty", () -> r.withBody(""));
            one(out, n + ".hdrAdd", () -> r.withAddedHeader("X-New", "1"));
            one(out, n + ".hdrAddDup", () -> r.withAddedHeader("Host", "dup"));
            one(out, n + ".hdrUpd", () -> r.withUpdatedHeader("host", "upd"));
            one(out, n + ".hdrUpdMissing", () -> r.withUpdatedHeader("X-Missing", "1"));
            one(out, n + ".hdrWith", () -> r.withHeader("X-With", "1"));
            one(out, n + ".hdrWithExisting", () -> r.withHeader("HOST", "w"));
            one(out, n + ".hdrRm", () -> r.withRemovedHeader("host"));
            one(out, n + ".method", () -> r.withMethod("PUT"));
            one(out, n + ".path", () -> r.withPath("/new/p.aspx?q=1"));
            one(out, n + ".toggle", () -> r.withTransformationApplied(HttpTransformation.TOGGLE_METHOD));
            one(out, n + ".toggle2", () -> r.withTransformationApplied(HttpTransformation.TOGGLE_METHOD).withTransformationApplied(HttpTransformation.TOGGLE_METHOD));
            one(out, n + ".service", () -> r.withService(HttpService.httpService("o.test", 80, false)));
            one(out, n + ".defaults", () -> r.withDefaultHeaders());
            one(out, n + ".param(x)", () -> r.parameter("x"));
            one(out, n + ".paramValue(b,BODY)", () -> r.parameterValue("b", HttpParameterType.BODY));
            one(out, n + ".hasParam(a,COOKIE)", () -> r.hasParameter("a", HttpParameterType.COOKIE));
            one(out, n + ".hasParams", () -> r.hasParameters());
            one(out, n + ".hasParams(JSON)", () -> r.hasParameters(HttpParameterType.JSON));
            one(out, n + ".params(XML)", () -> r.parameters(HttpParameterType.XML).size());
            one(out, n + ".hasHeader(HOST)", () -> r.hasHeader("HOST"));
            one(out, n + ".hasHeader(host,H.TEST)", () -> r.hasHeader("host", "H.TEST"));
            one(out, n + ".header(host)", () -> r.header("host"));
            one(out, n + ".headerValue(missing)", () -> r.headerValue("missing"));
            one(out, n + ".contains(X,ci)", () -> r.contains("HOST", false));
            one(out, n + ".contains(X,cs)", () -> r.contains("HOST", true));
        }
        one(out, "fromUrl", () -> HttpRequest.httpRequestFromUrl("https://h.test:8443/a/b?c=d&e=f#frag"));
        one(out, "fromUrlPlain", () -> HttpRequest.httpRequestFromUrl("http://h.test"));
        one(out, "fromUrlPort", () -> HttpRequest.httpRequestFromUrl("http://h.test:80/x"));
        one(out, "fromUrlBad", () -> HttpRequest.httpRequestFromUrl("not a url"));
        one(out, "empty", () -> HttpRequest.httpRequest());
        one(out, "emptyDefaults", () -> HttpRequest.httpRequest().withDefaultHeaders());
        one(out, "svc(h)", () -> svc(HttpService.httpService("h.test")));
        one(out, "svc(url)", () -> svc(HttpService.httpService("https://h.test:9/x")));
        one(out, "svc(h,tls)", () -> svc(HttpService.httpService("h.test", true)));
        one(out, "param.type", () -> HttpParameter.parameter("a", "b", HttpParameterType.MULTIPART_ATTRIBUTE).type());



        // Value types: HttpHeader, HttpParameter, HttpService, ByteArray.
        String[] hdrs = { "A: b", "A:b", "A:  b  ", "A", ": b", "A: ", "A:b:c", "", " A : b", "A:\tb" };
        for (int i = 0; i < hdrs.length; i++) {
            String h = hdrs[i];
            one(out, "hdr[" + i + "]", () -> { HttpHeader x = HttpHeader.httpHeader(h); return esc(x.name()) + "|" + esc(x.value()) + "|" + esc(x.toString()); });
        }
        one(out, "hdr.two", () -> { HttpHeader x = HttpHeader.httpHeader("N", "v"); return esc(x.name()) + "|" + esc(x.value()) + "|" + esc(x.toString()); });
        one(out, "hdr.nulls", () -> HttpHeader.httpHeader((String) null, "v"));
        one(out, "hdr.eq", () -> HttpHeader.httpHeader("A", "b").equals(HttpHeader.httpHeader("A: b")) + "," + HttpHeader.httpHeader("A", "b").equals(HttpHeader.httpHeader("a", "b")));
        one(out, "hdr.hash", () -> HttpHeader.httpHeader("A", "b").hashCode() == HttpHeader.httpHeader("A: b").hashCode());
        one(out, "hdr.fromReq", () -> get.headers().get(0).equals(HttpHeader.httpHeader("Host", "h.test")));
        one(out, "param.eq", () -> HttpParameter.urlParameter("a", "b").equals(HttpParameter.urlParameter("a", "b")) + "," + HttpParameter.urlParameter("a", "b").equals(HttpParameter.bodyParameter("a", "b")));
        one(out, "param.hash", () -> HttpParameter.urlParameter("a", "b").hashCode() == HttpParameter.urlParameter("a", "b").hashCode());
        one(out, "param.parsedEq", () -> get.parameters().get(0).equals(HttpParameter.urlParameter("x", "1")));
        one(out, "param.parsedStr", () -> esc(get.parameters().get(0).toString()));
        one(out, "param.nullName", () -> HttpParameter.urlParameter(null, "b").name());
        one(out, "param.nullValue", () -> HttpParameter.urlParameter("a", null).value());
        one(out, "svc.eq", () -> HttpService.httpService("h.test", 443, true).equals(HttpService.httpService("h.test", 443, true)) + "," + HttpService.httpService("h.test", 443, true).equals(HttpService.httpService("H.TEST", 443, true)));
        one(out, "svc.hash", () -> HttpService.httpService("h.test", 443, true).hashCode() == HttpService.httpService("h.test", 443, true).hashCode());
        one(out, "svc.str", () -> esc(HttpService.httpService("h.test", 443, true).toString()) + " " + esc(HttpService.httpService("h.test", 80, false).toString()) + " " + esc(HttpService.httpService("h.test", 8080, true).toString()));
        one(out, "svc.badPort", () -> svc(HttpService.httpService("h.test", 70000, false)));
        one(out, "svc.negPort", () -> svc(HttpService.httpService("h.test", -1, false)));
        one(out, "svc.nullHost", () -> svc(HttpService.httpService(null, 80, false)));
        one(out, "svc.emptyHost", () -> svc(HttpService.httpService("", 80, false)));
        one(out, "svc.urlPathless", () -> svc(HttpService.httpService("http://h.test")));
        one(out, "svc.urlUpper", () -> svc(HttpService.httpService("HTTPS://H.TEST")));
        one(out, "svc.reqSvcEq", () -> get.httpService().equals(svc));
        one(out, "ba.eq", () -> ByteArray.byteArray("ab").equals(ByteArray.byteArray("ab")) + "," + (ByteArray.byteArray("ab").hashCode() == ByteArray.byteArray("ab").hashCode()));
        one(out, "ba.eqBody", () -> post.body().equals(ByteArray.byteArray("b=3&c=%20&d=&e&f=+x")));
        one(out, "ba.str", () -> esc(ByteArray.byteArray(new byte[] { 0x41, 0, (byte) 0xe9 }).toString()));


        // Intruder HttpRequestTemplate (insertion points from a request).
        for (int i = 0; i < 6; i++) {
            HttpRequest t = all[i];
            String n = names[i];
            for (burp.api.montoya.intruder.HttpRequestTemplateGenerationOptions opt : burp.api.montoya.intruder.HttpRequestTemplateGenerationOptions.values()) {
                one(out, "tpl." + n + "." + opt, () -> {
                    var x = burp.api.montoya.intruder.HttpRequestTemplate.httpRequestTemplate(t, opt);
                    StringBuilder b = new StringBuilder(esc(x.content().toString())).append(" @");
                    for (Range r : x.insertionPointOffsets()) b.append(' ').append(range(r));
                    return b.toString();
                });
            }
        }
        one(out, "tpl.ranges", () -> {
            var x = burp.api.montoya.intruder.HttpRequestTemplate.httpRequestTemplate(get, List.of(Range.range(4, 6), Range.range(0, 3)));
            StringBuilder b = new StringBuilder(esc(x.content().toString())).append(" @");
            for (Range r : x.insertionPointOffsets()) b.append(' ').append(range(r));
            return b.toString();
        });
        one(out, "tpl.bytes", () -> {
            var x = burp.api.montoya.intruder.HttpRequestTemplate.httpRequestTemplate(ByteArray.byteArray("GET /\u00a7a\u00a7 HTTP/1.1"), List.of(Range.range(1, 2)));
            return esc(x.content().toString()) + " @" + x.insertionPointOffsets().size();
        });

        // HttpRequestResponse, Marker, Range and Annotations (burp.Zxoe, Zg9_, Zx4t, Zmwp).
        Marker m1 = Marker.marker(0, 3), m2 = Marker.marker(Range.range(5, 9));
        one(out, "marker.str", () -> m1.toString());
        one(out, "range.str", () -> Range.range(5, 9).toString());
        one(out, "range.contains", () -> Range.range(5, 9).contains(9) + "," + Range.range(5, 9).contains(5));
        one(out, "range.eq", () -> Range.range(1, 2).equals(Range.range(1, 2)) + "," + (Range.range(1, 2).hashCode() == Range.range(1, 2).hashCode()));
        one(out, "range.neg", () -> range(Range.range(-1, -5)));
        one(out, "marker.eq", () -> Marker.marker(1, 2).equals(Marker.marker(1, 2)));
        one(out, "marker.null", () -> Marker.marker((Range) null));
        one(out, "req.markers", () -> marks(get.markers()));
        one(out, "req.withMarkers", () -> marks(get.withMarkers(m1, m2).markers()));
        one(out, "req.withMarkersEmpty", () -> marks(get.withMarkers(List.of()).markers()));
        one(out, "req.withMarkersNull", () -> marks(get.withMarkers((List<Marker>) null).markers()));
        HttpRequest gm = get.withMarkers(m1, m2);
        one(out, "req.m.body", () -> marks(gm.withBody("x").markers()));
        one(out, "req.m.hdr", () -> marks(gm.withAddedHeader("A", "b").markers()));
        one(out, "req.m.method", () -> marks(gm.withMethod("POST").markers()));
        one(out, "req.m.path", () -> marks(gm.withPath("/z").markers()));
        one(out, "req.m.param", () -> marks(gm.withAddedParameters(HttpParameter.urlParameter("q", "1")).markers()));
        one(out, "req.m.service", () -> marks(gm.withService(HttpService.httpService("o.test", 80, false)).markers()));
        one(out, "req.m.toggle", () -> marks(gm.withTransformationApplied(HttpTransformation.TOGGLE_METHOD).markers()));
        one(out, "req.m.temp", () -> marks(gm.copyToTempFile().markers()));
        one(out, "req.m.str", () -> gm.toString().equals(get.toString()));
        HttpResponse r0 = HttpResponse.httpResponse(RESPONSES[0]);
        HttpResponse rm = r0.withMarkers(m2);
        one(out, "resp.markers", () -> marks(r0.markers()));
        one(out, "resp.withMarkers", () -> marks(rm.markers()));
        one(out, "resp.m.body", () -> marks(rm.withBody("x").markers()));
        one(out, "resp.m.status", () -> marks(rm.withStatusCode((short) 201).markers()));
        one(out, "resp.m.hdr", () -> marks(rm.withAddedHeader("A", "b").markers()));
        one(out, "resp.m.temp", () -> marks(rm.copyToTempFile().markers()));
        one(out, "resp.m.upd", () -> marks(rm.withUpdatedHeader("Content-Type", "x/y").markers()));
        one(out, "resp.m.rm", () -> marks(rm.withRemovedHeader("Content-Type").markers()));
        one(out, "resp.m.reason", () -> marks(rm.withReasonPhrase("Fine").markers()));
        one(out, "resp.m.version", () -> marks(rm.withHttpVersion("HTTP/1.0").markers()));
        one(out, "resp.m.bodyBytes", () -> marks(rm.withBody(ByteArray.byteArray("y")).markers()));
        one(out, "req.eq", () -> get.equals(HttpRequest.httpRequest(svc, REQUESTS[0])) + "," + (get.hashCode() == HttpRequest.httpRequest(svc, REQUESTS[0]).hashCode()));
        one(out, "req.eqMarkers", () -> get.equals(gm) + "," + gm.equals(get.withMarkers(Marker.marker(0, 3), Marker.marker(5, 9))));
        one(out, "req.eqNoSvc", () -> HttpRequest.httpRequest(REQUESTS[0]).equals(get) + "," + HttpRequest.httpRequest(REQUESTS[0]).equals(HttpRequest.httpRequest(REQUESTS[0])));
        one(out, "req.eqOtherSvc", () -> get.equals(get.withService(HttpService.httpService("h.test", 8443, false))));
        one(out, "req.eqString", () -> get.equals(get.toString()));
        one(out, "resp.eq", () -> r0.equals(HttpResponse.httpResponse(RESPONSES[0])) + "," + (r0.hashCode() == HttpResponse.httpResponse(RESPONSES[0]).hashCode()));
        one(out, "resp.eqMarkers", () -> r0.equals(rm) + "," + rm.equals(r0.withMarkers(Marker.marker(5, 9))));
        one(out, "marker.hash", () -> Marker.marker(1, 2).hashCode() == Marker.marker(Range.range(1, 2)).hashCode());
        Annotations an = Annotations.annotations("Note HOST here", HighlightColor.RED);
        HttpRequestResponse[] xs = {
            HttpRequestResponse.httpRequestResponse(get, r0),
            HttpRequestResponse.httpRequestResponse(get, null),
            HttpRequestResponse.httpRequestResponse(get, r0, an),
            HttpRequestResponse.httpRequestResponse(null, null),
            HttpRequestResponse.httpRequestResponse(bare, r0),
            HttpRequestResponse.httpRequestResponse(json, null, Annotations.annotations(HighlightColor.GREEN)),
        };
        String[] xn = { "rr", "rrNoResp", "rrAnn", "rrNull", "rrBare", "rrJson" };
        for (int i = 0; i < xs.length; i++) {
            HttpRequestResponse x = xs[i];
            String n = xn[i];
            one(out, n, () -> x);
            one(out, n + ".contains(HOST,cs)", () -> x.contains("HOST", true));
            one(out, n + ".contains(host,ci)", () -> x.contains("host", false));
            one(out, n + ".contains(note,ci)", () -> x.contains("note", false));
            one(out, n + ".contains(note,cs)", () -> x.contains("note", true));
            one(out, n + ".contains(OK,cs)", () -> x.contains("OK", true));
            one(out, n + ".contains(re)", () -> x.contains(java.util.regex.Pattern.compile("N.te|h\\.test")));
            one(out, n + ".contains(reMiss)", () -> x.contains(java.util.regex.Pattern.compile("zzz")));
            one(out, n + ".contains(empty)", () -> x.contains("", true));
            one(out, n + ".withAnn", () -> x.withAnnotations(Annotations.annotations("w", HighlightColor.BLUE)));
            one(out, n + ".withAnnNull", () -> x.withAnnotations(null));
            one(out, n + ".withReqM", () -> x.withRequestMarkers(m1));
            one(out, n + ".withRespM", () -> x.withResponseMarkers(List.of(m2)));
            one(out, n + ".temp", () -> x.copyToTempFile());
            one(out, n + ".tempEq", () -> x.copyToTempFile().equals(x));
            one(out, n + ".selfEq", () -> x.equals(x));
        }
        one(out, "rr.eqSame", () -> HttpRequestResponse.httpRequestResponse(get, r0).equals(HttpRequestResponse.httpRequestResponse(get, r0)));
        one(out, "rr.hash", () -> HttpRequestResponse.httpRequestResponse(get, r0).hashCode() == HttpRequestResponse.httpRequestResponse(get, r0).hashCode());
        one(out, "rr.eqAnn", () -> HttpRequestResponse.httpRequestResponse(get, r0, Annotations.annotations("a")).equals(HttpRequestResponse.httpRequestResponse(get, r0, Annotations.annotations("a"))));
        one(out, "rr.eqAnnDiff", () -> HttpRequestResponse.httpRequestResponse(get, r0, Annotations.annotations("a")).equals(HttpRequestResponse.httpRequestResponse(get, r0, Annotations.annotations("b"))));
        one(out, "rr.eqCopy", () -> HttpRequestResponse.httpRequestResponse(get, r0).equals(HttpRequestResponse.httpRequestResponse(HttpRequest.httpRequest(svc, REQUESTS[0]), HttpResponse.httpResponse(RESPONSES[0]))));
        one(out, "rr.annShared", () -> { HttpRequestResponse x = HttpRequestResponse.httpRequestResponse(get, r0, an); x.annotations().setNotes("changed"); return an.notes(); });

        // AuditIssue factory and accessors (Montoya scanner.audit.issues).
        burp.api.montoya.scanner.audit.issues.AuditIssue iss = burp.api.montoya.scanner.audit.issues.AuditIssue.auditIssue(
                "Name <b>", "detail <i>", "remediation", "https://h.test:8443/a/b?c=d",
                burp.api.montoya.scanner.audit.issues.AuditIssueSeverity.HIGH, burp.api.montoya.scanner.audit.issues.AuditIssueConfidence.FIRM,
                "background", "remBackground", burp.api.montoya.scanner.audit.issues.AuditIssueSeverity.MEDIUM,
                HttpRequestResponse.httpRequestResponse(get, r0));
        one(out, "issue.name", () -> iss.name());
        one(out, "issue.detail", () -> iss.detail());
        one(out, "issue.remediation", () -> iss.remediation());
        one(out, "issue.baseUrl", () -> iss.baseUrl());
        one(out, "issue.svc", () -> svc(iss.httpService()));
        one(out, "issue.sev", () -> iss.severity() + "/" + iss.confidence());
        one(out, "issue.rrs", () -> iss.requestResponses().size());
        one(out, "issue.collab", () -> iss.collaboratorInteractions().size());
        one(out, "issue.def", () -> { var d = iss.definition(); return esc(d.name()) + "|" + esc(d.background()) + "|" + esc(d.remediation()) + "|" + d.typicalSeverity() + "|" + d.typeIndex(); });
        one(out, "issue.eqSame", () -> iss.equals(iss));
        one(out, "issue.str", () -> iss.toString().startsWith("burp.") ? "default" : esc(iss.toString()));
        one(out, "issue.nulls", () -> { var x = burp.api.montoya.scanner.audit.issues.AuditIssue.auditIssue("n", null, null, "http://h.test/", burp.api.montoya.scanner.audit.issues.AuditIssueSeverity.INFORMATION,
                burp.api.montoya.scanner.audit.issues.AuditIssueConfidence.TENTATIVE, null, null, null); return esc(x.detail()) + "|" + esc(x.remediation()) + "|" + x.requestResponses().size() + "|" + esc(x.definition().background()) + "|" + x.definition().typicalSeverity() + "|" + svc(x.httpService()); });
        one(out, "issue.badUrl", () -> burp.api.montoya.scanner.audit.issues.AuditIssue.auditIssue("n", "d", "r", "not a url", burp.api.montoya.scanner.audit.issues.AuditIssueSeverity.LOW,
                burp.api.montoya.scanner.audit.issues.AuditIssueConfidence.CERTAIN, "b", "rb", burp.api.montoya.scanner.audit.issues.AuditIssueSeverity.LOW).baseUrl());
        one(out, "issue.listRrs", () -> burp.api.montoya.scanner.audit.issues.AuditIssue.auditIssue("n", "d", "r", "http://h.test/", burp.api.montoya.scanner.audit.issues.AuditIssueSeverity.LOW,
                burp.api.montoya.scanner.audit.issues.AuditIssueConfidence.CERTAIN, "b", "rb", burp.api.montoya.scanner.audit.issues.AuditIssueSeverity.LOW, List.of(HttpRequestResponse.httpRequestResponse(get, r0), HttpRequestResponse.httpRequestResponse(post, null))).requestResponses().size());
        one(out, "issue.defFactory", () -> { var d = burp.api.montoya.scanner.audit.issues.AuditIssueDefinition.auditIssueDefinition("N", "B", "R", burp.api.montoya.scanner.audit.issues.AuditIssueSeverity.LOW); return esc(d.name()) + "|" + d.typeIndex() + "|" + esc(d.toString().startsWith("burp.") ? "default" : d.toString()); });
        one(out, "ann", () -> Annotations.annotations("n", HighlightColor.BLUE));
        one(out, "ann.empty", () -> Annotations.annotations());
        one(out, "ann.color", () -> Annotations.annotations(HighlightColor.ORANGE));
        one(out, "ann.nullNotes", () -> Annotations.annotations((String) null));
        one(out, "ann.eq", () -> Annotations.annotations("n", HighlightColor.BLUE).equals(Annotations.annotations("n", HighlightColor.BLUE)));
        one(out, "ann.hash", () -> Annotations.annotations("n", HighlightColor.BLUE).hashCode() == Annotations.annotations("n", HighlightColor.BLUE).hashCode());
        one(out, "ann.withNotesNull", () -> Annotations.annotations("n", HighlightColor.BLUE).withNotes(null));
        one(out, "ann.withColorNull", () -> Annotations.annotations("n", HighlightColor.BLUE).withHighlightColor(null));
        one(out, "ann.setNull", () -> { Annotations a = Annotations.annotations("n", HighlightColor.BLUE); a.setNotes(null); a.setHighlightColor(null); return a; });
        one(out, "ann.setEmpty", () -> { Annotations a = Annotations.annotations("n", HighlightColor.BLUE); a.setNotes(""); a.setHighlightColor(HighlightColor.NONE); return a; });
        one(out, "ann.withKeeps", () -> { Annotations a = Annotations.annotations("n", HighlightColor.BLUE); Annotations b = a.withNotes("m"); return ann(a) + " | " + ann(b); });

        for (int i = 0; i < RESPONSES.length; i++) {
            String raw = RESPONSES[i];
            one(out, "resp[" + i + "]", () -> HttpResponse.httpResponse(raw));
            HttpResponse r = HttpResponse.httpResponse(raw);
            one(out, "resp[" + i + "].2xx", () -> r.isStatusCodeClass(StatusCodeClass.CLASS_2XX_SUCCESS));
            one(out, "resp[" + i + "].cookie(t)", () -> r.cookie("t"));
            one(out, "resp[" + i + "].cookieValue(s)", () -> r.cookieValue("s"));
            one(out, "resp[" + i + "].hasCookie(u)", () -> r.hasCookie("u"));
        }
        HttpResponse base = HttpResponse.httpResponse(RESPONSES[0]);
        HttpResponse noBody = HttpResponse.httpResponse(RESPONSES[2]);
        HttpResponse[] rs = { base, noBody, HttpResponse.httpResponse() };
        String[] rn = { "base", "noBody", "emptyResp" };
        for (int i = 0; i < rs.length; i++) {
            HttpResponse r = rs[i];
            String n = rn[i];
            one(out, n + ".status", () -> r.withStatusCode((short) 404));
            one(out, n + ".reason", () -> r.withReasonPhrase("Gone Away"));
            one(out, n + ".version", () -> r.withHttpVersion("HTTP/1.0"));
            one(out, n + ".body", () -> r.withBody("new"));
            one(out, n + ".bodyEmpty", () -> r.withBody(""));
            one(out, n + ".hdrAdd", () -> r.withAddedHeader("X-A", "1"));
            one(out, n + ".hdrUpd", () -> r.withUpdatedHeader("content-type", "text/plain"));
            one(out, n + ".hdrRm", () -> r.withRemovedHeader("SET-COOKIE"));
            one(out, n + ".headers", () -> r.headers().size());
        }
        for (int i = 0; i < SNIFF.length; i++) {
            byte[] body = java.util.Base64.getDecoder().decode(SNIFF[i]);
            byte[] head = "HTTP/1.1 200 OK\r\n\r\n".getBytes(java.nio.charset.StandardCharsets.ISO_8859_1);
            byte[] plainHead = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n".getBytes(java.nio.charset.StandardCharsets.ISO_8859_1);
            byte[] r1 = new byte[head.length + body.length], r2 = new byte[plainHead.length + body.length];
            System.arraycopy(head, 0, r1, 0, head.length); System.arraycopy(body, 0, r1, head.length, body.length);
            System.arraycopy(plainHead, 0, r2, 0, plainHead.length); System.arraycopy(body, 0, r2, plainHead.length, body.length);
            one(out, "sniff[" + i + "]", () -> HttpResponse.httpResponse(burp.api.montoya.core.ByteArray.byteArray(r1)).inferredMimeType());
            one(out, "sniffPlain[" + i + "]", () -> HttpResponse.httpResponse(burp.api.montoya.core.ByteArray.byteArray(r2)).mimeType());
        }
    }
}
