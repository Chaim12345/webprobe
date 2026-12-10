// Montoya JSON nodes against Burp 2026.7.1 (#635): runs the golden corpus
// (qa/burp-captures-2026-12-09/montoya-json/JsonCorpus.java, kept identical
// below) and logs one "jcorpus" line per result. Compiled by the ext_host
// tests.

import burp.api.montoya.utilities.json.*;
import java.util.*;
import java.util.function.Supplier;
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

public class JsonCorpusExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("JSON corpus");
        for (String l : JsonCorpus.run()) api.logging().logToError("jcorpus " + l);
        api.logging().logToError("jcorpus end");
    }
}

/** Montoya JSON node corpus (JsonNode.jsonNode parsing, the node factories,
 *  object and array editing, typed getters, conversions and serialisation):
 *  each line is a call and what it gave, or the exception it threw. Run
 *  against Burp's own classes and through WebProbe's bridge; the outputs
 *  must match line for line. */
final class JsonCorpus {
    static List<String> out;

    static String kind(JsonNode n) {
        if (n == null) return "null";
        return (n.isObject() ? "O" : "") + (n.isArray() ? "A" : "") + (n.isString() ? "S" : "") + (n.isNumber() ? "N" : "") + (n.isBoolean() ? "B" : "") + (n.isNull() ? "Z" : "");
    }

    static String show(Object v) {
        if (v == null) return "null";
        if (v instanceof JsonNode n) return kind(n) + " " + n.toJsonString().replace("\n", "\\n");
        if (v instanceof Number x) return x.getClass().getSimpleName() + ":" + x;
        return v.getClass().getSimpleName() + ":" + v;
    }

    static void t(String name, Supplier<Object> f) {
        String r;
        try {
            r = show(f.get());
        } catch (Throwable e) {
            r = e.getClass().getName() + ": " + e.getMessage();
        }
        out.add("js." + name + " = " + r);
    }

    static void parse(String name, String json) {
        t("parse." + name, () -> JsonNode.jsonNode(json));
    }

    public static List<String> run() {
        out = new ArrayList<>();
        parse("obj", "{\"a\":1,\"b\":[true,null,\"x\"],\"c\":{\"d\":2.5}}");
        parse("order", "{\"z\":1,\"a\":2,\"m\":3}");
        parse("dupkey", "{\"a\":1,\"a\":2}");
        parse("ws", "  { \"a\" : [ 1 , 2 ] }  ");
        parse("str", "\"hi\"");
        parse("num.int", "42");
        parse("num.neg", "-7");
        parse("num.big", "12345678901234567890");
        parse("num.dbl", "3.14");
        parse("num.exp", "1e3");
        parse("num.exp2", "2.5E-2");
        parse("num.zero", "-0");
        parse("bool", "true");
        parse("null", "null");
        parse("escapes", "\"a\\\"b\\\\c\\/d\\n\\u00e9\\u4e2d\"");
        parse("unicode", "\"\u00e9\u4e2d\"");
        parse("empty", "");
        parse("bad", "{a:1}");
        parse("trailing", "{\"a\":1}x");
        parse("trailingComma", "[1,2,]");
        parse("single", "'a'");
        parse("nullArg", null);
        parse("nested", "[[[]],{}]");
        parse("nan", "NaN");
        parse("leadingZero", "012");
        // factories
        t("f.obj", () -> JsonObjectNode.jsonObjectNode());
        t("f.objMap", () -> { Map<String, JsonNode> m = new LinkedHashMap<>(); m.put("b", JsonNumberNode.jsonNumberNode(1)); m.put("a", JsonStringNode.jsonStringNode("x")); return JsonObjectNode.jsonObjectNode(m); });
        t("f.objMapNull", () -> JsonObjectNode.jsonObjectNode(null));
        t("f.arr", () -> JsonArrayNode.jsonArrayNode());
        t("f.arrList", () -> JsonArrayNode.jsonArrayNode(List.of(JsonBooleanNode.jsonBooleanNode(true), JsonNullNode.jsonNullNode())));
        t("f.arrVar", () -> JsonArrayNode.jsonArrayNode(JsonNumberNode.jsonNumberNode(1.5), JsonStringNode.jsonStringNode("s")));
        t("f.arrNullList", () -> JsonArrayNode.jsonArrayNode((List<JsonNode>) null));
        t("f.numLong", () -> JsonNumberNode.jsonNumberNode(5L));
        t("f.numDbl", () -> JsonNumberNode.jsonNumberNode(5.0));
        t("f.numDblFrac", () -> JsonNumberNode.jsonNumberNode(0.1));
        t("f.numNaN", () -> JsonNumberNode.jsonNumberNode(Double.NaN));
        t("f.numInf", () -> JsonNumberNode.jsonNumberNode(Double.POSITIVE_INFINITY));
        t("f.numBig", () -> JsonNumberNode.jsonNumberNode(new java.math.BigDecimal("1.50")));
        t("f.numInt", () -> JsonNumberNode.jsonNumberNode(Integer.valueOf(7)));
        t("f.numNull", () -> JsonNumberNode.jsonNumberNode((Number) null));
        t("f.str", () -> JsonStringNode.jsonStringNode("q\"\\\n\t\u0001\u00e9/"));
        t("f.strNull", () -> JsonStringNode.jsonStringNode(null));
        t("f.bool", () -> JsonBooleanNode.jsonBooleanNode(false));
        t("f.null", () -> JsonNullNode.jsonNullNode());
        t("f.null.value", () -> JsonNullNode.jsonNullNode().getValue());
        // object editing and getters
        t("o.put", () -> { JsonObjectNode o = JsonObjectNode.jsonObjectNode(); o.putString("s", "v"); o.putBoolean("b", true); o.putNumber("l", 3L); o.putNumber("d", 2.0); o.putNumber("n", (Number) Integer.valueOf(9)); o.put("o", JsonObjectNode.jsonObjectNode()); return o; });
        t("o.replace", () -> { JsonObjectNode o = JsonObjectNode.jsonObjectNode(); o.putString("a", "1"); o.putString("b", "2"); o.putString("a", "3"); return o; });
        t("o.putNull", () -> { JsonObjectNode o = JsonObjectNode.jsonObjectNode(); o.put("a", null); return o; });
        t("o.putNullKey", () -> { JsonObjectNode o = JsonObjectNode.jsonObjectNode(); o.putString(null, "x"); return o; });
        t("o.putStringNull", () -> { JsonObjectNode o = JsonObjectNode.jsonObjectNode(); o.putString("a", null); return o; });
        JsonObjectNode g = (JsonObjectNode) JsonNode.jsonNode("{\"s\":\"str\",\"i\":7,\"d\":1.5,\"b\":false,\"z\":null,\"a\":[1],\"o\":{}}");
        for (String k : new String[] { "s", "i", "d", "b", "z", "a", "o", "missing" }) {
            t("o.get." + k, () -> g.get(k));
            t("o.getString." + k, () -> g.getString(k));
            t("o.getBoolean." + k, () -> g.getBoolean(k));
            t("o.getLong." + k, () -> g.getLong(k));
            t("o.getDouble." + k, () -> g.getDouble(k));
            t("o.getNumber." + k, () -> g.getNumber(k));
            t("o.has." + k, () -> g.has(k) + "," + g.hasString(k) + "," + g.hasBoolean(k) + "," + g.hasNumber(k) + "," + g.hasArray(k) + "," + g.hasObject(k));
        }
        t("o.remove", () -> { JsonObjectNode o = (JsonObjectNode) JsonNode.jsonNode("{\"a\":1,\"b\":2}"); o.remove("a"); o.remove("missing"); return o; });
        t("o.asMap.mutable", () -> { JsonObjectNode o = JsonObjectNode.jsonObjectNode(); o.asMap().put("x", JsonBooleanNode.jsonBooleanNode(true)); return o; });
        t("o.getValue.type", () -> g.getValue().getClass().getSimpleName());
        // array editing and getters
        t("a.add", () -> { JsonArrayNode a = JsonArrayNode.jsonArrayNode(); a.addString("s"); a.addBoolean(true); a.addNumber(1L); a.addNumber(2.5); a.addNumber((Number) Short.valueOf((short) 3)); a.add(JsonNullNode.jsonNullNode()); return a; });
        t("a.addNull", () -> { JsonArrayNode a = JsonArrayNode.jsonArrayNode(); a.add(null); return a; });
        JsonArrayNode ar = (JsonArrayNode) JsonNode.jsonNode("[\"s\",7,1.5,true,null]");
        for (int i = 0; i < 6; i++) {
            int k = i;
            t("a.get." + k, () -> ar.get(k));
            t("a.getString." + k, () -> ar.getString(k));
            t("a.getLong." + k, () -> ar.getLong(k));
            t("a.getDouble." + k, () -> ar.getDouble(k));
            t("a.getBoolean." + k, () -> ar.getBoolean(k));
        }
        t("a.get.neg", () -> ar.get(-1));
        t("a.remove", () -> { JsonArrayNode a = (JsonArrayNode) JsonNode.jsonNode("[1,2,3]"); a.remove(1); return a; });
        t("a.remove.oob", () -> { JsonArrayNode a = (JsonArrayNode) JsonNode.jsonNode("[1]"); a.remove(5); return a; });
        // conversions on scalars
        JsonNode s = JsonNode.jsonNode("\"12\"");
        JsonNode n = JsonNode.jsonNode("12.75");
        JsonNode b = JsonNode.jsonNode("true");
        JsonNode z = JsonNode.jsonNode("null");
        for (Object[] e : new Object[][] { { "s", s }, { "n", n }, { "b", b }, { "z", z } }) {
            String k = (String) e[0];
            JsonNode x = (JsonNode) e[1];
            t("c." + k + ".asString", x::asString);
            t("c." + k + ".asNumber", x::asNumber);
            t("c." + k + ".asLong", x::asLong);
            t("c." + k + ".asDouble", x::asDouble);
            t("c." + k + ".asBoolean", x::asBoolean);
            t("c." + k + ".asArray", x::asArray);
            t("c." + k + ".asObject", x::asObject);
            t("c." + k + ".getValue", x::getValue);
        }
        t("c.int.getValue", () -> JsonNode.jsonNode("5").getValue());
        t("c.long.getValue", () -> JsonNode.jsonNode("5000000000").getValue());
        t("eq.parse", () -> JsonNode.jsonNode("{\"a\":1}").equals(JsonNode.jsonNode("{\"a\":1}")));
        t("eq.str", () -> JsonStringNode.jsonStringNode("a").equals(JsonStringNode.jsonStringNode("a")));
        out.add("js.done");
        return out;
    }
}
