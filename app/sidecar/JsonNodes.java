// JsonNodes.java: Montoya's JsonNode family (JsonNode.jsonNode(..),
// JsonObjectNode, JsonArrayNode ..) as Burp 2026.7 behaves (burp.Zskw, Zedm
// and its subclasses, checked on the golden corpus): a lenient parser, the
// smallest number type that holds a parsed number, and Burp's pretty printer.

import burp.api.montoya.utilities.json.JsonArrayNode;
import burp.api.montoya.utilities.json.JsonBooleanNode;
import burp.api.montoya.utilities.json.JsonException;
import burp.api.montoya.utilities.json.JsonNode;
import burp.api.montoya.utilities.json.JsonNullNode;
import burp.api.montoya.utilities.json.JsonNumberNode;
import burp.api.montoya.utilities.json.JsonObjectNode;
import burp.api.montoya.utilities.json.JsonParseException;
import burp.api.montoya.utilities.json.JsonStringNode;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

final class JsonNodes {
    private JsonNodes() {}

    enum Kind { ARRAY, OBJECT, STRING, NUMBER, BOOLEAN, NULL }

    /** Shared behaviour of every node: type tests, the as* conversions a node
     *  of another type refuses, and toJsonString. */
    abstract static class Base implements JsonNode {
        abstract Kind kind();

        @Override public String toJsonString() {
            StringBuilder b = new StringBuilder();
            write(this, b, 0);
            return b.toString();
        }

        @Override public boolean isArray() { return kind() == Kind.ARRAY; }
        @Override public boolean isObject() { return kind() == Kind.OBJECT; }
        @Override public boolean isString() { return kind() == Kind.STRING; }
        @Override public boolean isNumber() { return kind() == Kind.NUMBER; }
        @Override public boolean isBoolean() { return kind() == Kind.BOOLEAN; }
        @Override public boolean isNull() { return kind() == Kind.NULL; }
        @Override public Boolean asBoolean() { throw new IllegalStateException("Node is not of JSON type boolean"); }
        @Override public String asString() { throw new IllegalStateException("Node is not of JSON type string"); }
        @Override public Number asNumber() { throw new IllegalStateException("Node is not of JSON type number"); }
        @Override public Long asLong() { throw new IllegalStateException("Node is not of JSON type number"); }
        @Override public Double asDouble() { throw new IllegalStateException("Node is not of JSON type number"); }
        @Override public JsonArrayNode asArray() { throw new IllegalStateException("Node is not of JSON type array"); }
        @Override public JsonObjectNode asObject() { throw new IllegalStateException("Node is not of JSON type object"); }
    }

    static final class Str extends Base implements JsonStringNode {
        private final String v;
        Str(String v) { this.v = v; }
        @Override Kind kind() { return Kind.STRING; }
        @Override public String getValue() { return v; }
        @Override public String asString() { return v; }
        @Override public boolean equals(Object o) { return this == o || o != null && o.getClass() == getClass() && Objects.equals(v, ((Str) o).v); }
        @Override public int hashCode() { return Objects.hashCode(v); }
    }

    static final class Num extends Base implements JsonNumberNode {
        private final Number v;
        Num(Number v) { this.v = v; }
        @Override Kind kind() { return Kind.NUMBER; }
        @Override public Number getValue() { return v; }
        @Override public Number asNumber() { return v; }
        @Override public Long asLong() { return v.longValue(); }
        @Override public Double asDouble() { return v.doubleValue(); }
        @Override public boolean equals(Object o) { return this == o || o != null && o.getClass() == getClass() && Objects.equals(v, ((Num) o).v); }
        @Override public int hashCode() { return Objects.hashCode(v); }
    }

    static final class Bool extends Base implements JsonBooleanNode {
        private final Boolean v;
        Bool(Boolean v) { this.v = v; }
        @Override Kind kind() { return Kind.BOOLEAN; }
        @Override public Boolean getValue() { return v; }
        @Override public Boolean asBoolean() { return v; }
        @Override public boolean equals(Object o) { return this == o || o != null && o.getClass() == getClass() && Objects.equals(v, ((Bool) o).v); }
        @Override public int hashCode() { return Objects.hashCode(v); }
    }

    static final class Null extends Base implements JsonNullNode {
        @Override Kind kind() { return Kind.NULL; }
        @Override public Object getValue() { return null; }
        @Override public boolean equals(Object o) { return this == o || o != null && o.getClass() == getClass(); }
        @Override public int hashCode() { return 0; }
    }

    static final class Arr extends Base implements JsonArrayNode {
        private final List<JsonNode> v;
        Arr(List<JsonNode> v) { this.v = v; }
        @Override Kind kind() { return Kind.ARRAY; }
        @Override public List<JsonNode> getValue() { return v; }
        @Override public List<JsonNode> asList() { return v; }
        @Override public JsonArrayNode asArray() { return this; }
        @Override public void add(JsonNode n) { v.add(n); }
        @Override public void addString(String s) { v.add(new Str(Objects.requireNonNull(s, "Value is null"))); }
        @Override public void addBoolean(boolean b) { v.add(new Bool(b)); }
        @Override public void addNumber(long n) { v.add(new Num(n)); }
        @Override public void addNumber(double n) { v.add(new Num(n)); }
        @Override public void addNumber(Number n) { v.add(new Num(n)); }
        @Override public JsonNode get(int i) { return v.get(i); }
        @Override public String getString(int i) { JsonNode n = v.get(i); return n.isString() ? n.asString() : null; }
        @Override public Boolean getBoolean(int i) { JsonNode n = v.get(i); return n.isBoolean() ? n.asBoolean() : null; }
        @Override public Long getLong(int i) { JsonNode n = v.get(i); return n.isNumber() ? n.asLong() : null; }
        @Override public Double getDouble(int i) { JsonNode n = v.get(i); return n.isNumber() ? n.asDouble() : null; }
        @Override public Number getNumber(int i) { JsonNode n = v.get(i); return n.isNumber() ? n.asNumber() : null; }
        @Override public void remove(int i) { v.remove(i); }
        @Override public boolean equals(Object o) { return this == o || o != null && o.getClass() == getClass() && Objects.equals(v, ((Arr) o).v); }
        @Override public int hashCode() { return Objects.hashCode(v); }
    }

    static final class Obj extends Base implements JsonObjectNode {
        private final Map<String, JsonNode> v;
        Obj(Map<String, JsonNode> v) { this.v = v; }
        @Override Kind kind() { return Kind.OBJECT; }
        @Override public Map<String, JsonNode> getValue() { return v; }
        @Override public Map<String, JsonNode> asMap() { return v; }
        @Override public JsonObjectNode asObject() { return this; }
        @Override public void put(String k, JsonNode n) { v.put(k, n); }
        @Override public void putString(String k, String s) { v.put(k, new Str(Objects.requireNonNull(s, "Value is null"))); }
        @Override public void putBoolean(String k, boolean b) { v.put(k, new Bool(b)); }
        @Override public void putNumber(String k, long n) { v.put(k, new Num(n)); }
        @Override public void putNumber(String k, double n) { v.put(k, new Num(n)); }
        @Override public void putNumber(String k, Number n) { v.put(k, new Num(n)); }
        @Override public JsonNode get(String k) { return v.get(k); }
        @Override public String getString(String k) { JsonNode n = v.get(k); return n.isString() ? n.asString() : null; }
        @Override public Boolean getBoolean(String k) { JsonNode n = v.get(k); return n.isBoolean() ? n.asBoolean() : null; }
        @Override public Long getLong(String k) { JsonNode n = v.get(k); return n.isNumber() ? n.asLong() : null; }
        @Override public Double getDouble(String k) { JsonNode n = v.get(k); return n.isNumber() ? n.asDouble() : null; }
        @Override public Number getNumber(String k) { JsonNode n = v.get(k); return n.isNumber() ? n.asNumber() : null; }
        @Override public void remove(String k) { v.remove(k); }
        @Override public boolean has(String k) { return v.containsKey(k); }
        @Override public boolean hasString(String k) { JsonNode n = v.get(k); return n != null && n.isString(); }
        @Override public boolean hasBoolean(String k) { JsonNode n = v.get(k); return n != null && n.isBoolean(); }
        @Override public boolean hasNumber(String k) { JsonNode n = v.get(k); return n != null && n.isNumber(); }
        @Override public boolean hasArray(String k) { JsonNode n = v.get(k); return n != null && n.isArray(); }
        @Override public boolean hasObject(String k) { JsonNode n = v.get(k); return n != null && n.isObject(); }
        @Override public boolean equals(Object o) { return this == o || o != null && o.getClass() == getClass() && Objects.equals(v, ((Obj) o).v); }
        @Override public int hashCode() { return Objects.hashCode(v); }
    }

    // ---- factory entry points (MontoyaObjectFactory) ----

    static JsonStringNode string(String s) { return new Str(s); }
    static JsonNumberNode numberNode(Number n) { return new Num(n); }
    static JsonBooleanNode bool(boolean b) { return new Bool(b); }
    static JsonNullNode nul() { return new Null(); }
    static JsonArrayNode array() { return new Arr(new ArrayList<>()); }
    static JsonArrayNode array(List<? extends JsonNode> l) { return new Arr(new ArrayList<>(l)); }
    static JsonArrayNode array(JsonNode... l) { return new Arr(new ArrayList<>(List.of(l))); }
    static JsonObjectNode object() { return new Obj(new HashMap<>()); }
    static JsonObjectNode object(Map<String, ? extends JsonNode> m) { return new Obj(new LinkedHashMap<>(m)); }

    static JsonNode parse(String s) {
        if (s == null) throw new IllegalArgumentException("Not able to convert json value.");
        Parser p = new Parser(s);
        p.ws();
        if (p.i >= s.length()) throw new IllegalArgumentException("Not able to convert json value.");
        JsonNode n;
        try {
            n = p.value();
            p.ws();
            if (p.i < s.length()) throw new Bad();
        } catch (Bad | NumberFormatException | StringIndexOutOfBoundsException e) {
            throw new JsonParseException("Error parsing json string.");
        }
        return n;
    }

    private static final class Bad extends RuntimeException {
        Bad() { super(null, null, false, false); }
    }

    /** Burp's lax reader: single-quoted strings, unquoted keys that start
     *  with a letter, extra commas in arrays and after object members, and
     *  NaN/Infinity; no comments. */
    private static final class Parser {
        final String s;
        int i;
        Parser(String s) { this.s = s; }

        char peek() { if (i >= s.length()) throw new Bad(); return s.charAt(i); }

        void ws() {
            while (i < s.length()) {
                char c = s.charAt(i);
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == 0) i++;
                else break;
            }
        }

        boolean word(String w) {
            if (s.startsWith(w, i)) { i += w.length(); return true; }
            return false;
        }

        JsonNode value() {
            char c = peek();
            switch (c) {
                case '{': return object();
                case '[': return array();
                case '"': case '\'': return new Str(string());
                default: break;
            }
            if (word("true")) return new Bool(true);
            if (word("false")) return new Bool(false);
            if (word("null")) return new Null();
            if (word("NaN")) return new Num(Double.NaN);
            if (word("Infinity")) return new Num(Double.POSITIVE_INFINITY);
            if (word("-Infinity")) return new Num(Double.NEGATIVE_INFINITY);
            return number();
        }

        JsonNode object() {
            i++;
            Map<String, JsonNode> m = new LinkedHashMap<>();
            ws();
            if (peek() == '}') { i++; return new Obj(m); }
            while (true) {
                String k = key();
                ws();
                if (peek() != ':') throw new Bad();
                i++;
                ws();
                m.put(k, value());
                ws();
                if (peek() == '}') { i++; return new Obj(m); }
                if (peek() != ',') throw new Bad();
                while (true) {
                    ws();
                    if (peek() == ',') { i++; continue; }
                    break;
                }
                if (peek() == '}') { i++; return new Obj(m); }
            }
        }

        String key() {
            char c = peek();
            if (c == '"' || c == '\'') return string();
            if (!(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z')) throw new Bad();
            int start = i;
            while (i < s.length()) {
                char d = s.charAt(i);
                if (d == ':' || d == ' ' || d == '\t' || d == '\n' || d == '\r' || d == 0) break;
                i++;
            }
            return s.substring(start, i);
        }

        JsonNode array() {
            i++;
            List<JsonNode> l = new ArrayList<>();
            while (true) {
                ws();
                if (peek() == ',') { i++; continue; }
                if (peek() == ']') { i++; return new Arr(l); }
                l.add(value());
                ws();
                char c = peek();
                if (c == ']') { i++; return new Arr(l); }
                if (c != ',') throw new Bad();
            }
        }

        String string() {
            char q = s.charAt(i++);
            StringBuilder b = new StringBuilder();
            while (true) {
                char c = peek();
                i++;
                if (c == q) return b.toString();
                if (c != '\\') { b.append(c); continue; }
                char e = peek();
                i++;
                switch (e) {
                    case '"': case '\\': case '/': b.append(e); break;
                    case 'b': b.append('\b'); break;
                    case 'f': b.append('\f'); break;
                    case 'n': b.append('\n'); break;
                    case 'r': b.append('\r'); break;
                    case 't': b.append('\t'); break;
                    case 'u': {
                        if (i + 4 > s.length()) throw new Bad();
                        int v = 0;
                        for (int k = 0; k < 4; k++) {
                            int h = Character.digit(s.charAt(i + k), 16);
                            if (h < 0) throw new Bad();
                            v = v * 16 + h;
                        }
                        i += 4;
                        b.append((char) v);
                        break;
                    }
                    default:
                        if (e == q) { b.append(e); break; }
                        throw new Bad();
                }
            }
        }

        JsonNode number() {
            int start = i;
            if (i < s.length() && (s.charAt(i) == '-' || s.charAt(i) == '+')) i++;
            int digits = 0;
            while (i < s.length() && Character.isDigit(s.charAt(i))) { i++; digits++; }
            boolean decimal = false;
            if (i < s.length() && s.charAt(i) == '.') {
                decimal = true;
                i++;
                while (i < s.length() && Character.isDigit(s.charAt(i))) { i++; digits++; }
            }
            if (digits == 0) throw new Bad();
            if (i < s.length() && (s.charAt(i) == 'e' || s.charAt(i) == 'E')) {
                decimal = true;
                i++;
                if (i < s.length() && (s.charAt(i) == '-' || s.charAt(i) == '+')) i++;
                int exp = 0;
                while (i < s.length() && Character.isDigit(s.charAt(i))) { i++; exp++; }
                if (exp == 0) throw new Bad();
            }
            String t = s.substring(start, i);
            if (t.startsWith("+")) t = t.substring(1);
            if (decimal) {
                double d = Double.parseDouble(t);
                return new Num((double) (float) d == d ? (Number) Float.valueOf((float) d) : (Number) Double.valueOf(d));
            }
            BigInteger v = new BigInteger(t);
            if (v.bitLength() > 63) throw new Bad();
            long l = v.longValue();
            if (l == (byte) l) return new Num((byte) l);
            if (l == (short) l) return new Num((short) l);
            if (l == (int) l) return new Num((int) l);
            return new Num(l);
        }
    }

    // ---- printer ----

    private static final double SAFE = 9007199254740992d; // 2^53

    static void write(JsonNode n, StringBuilder b, int indent) {
        // Burp accepts a null node in put/add and fails here, when printing.
        if (n == null) throw new NullPointerException("Cannot invoke \"burp.api.montoya.utilities.json.JsonNode.isArray()\" because \"<parameter1>\" is null");
        if (n.isArray()) {
            List<JsonNode> l = n.asArray().getValue();
            if (l.isEmpty()) { b.append("[]"); return; }
            b.append("[\n");
            for (int k = 0; k < l.size(); k++) {
                pad(b, indent + 2);
                write(l.get(k), b, indent + 2);
                b.append(k + 1 < l.size() ? ",\n" : "\n");
            }
            pad(b, indent);
            b.append(']');
        } else if (n.isObject()) {
            Map<String, JsonNode> m = n.asObject().getValue();
            if (m.isEmpty()) { b.append("{}"); return; }
            b.append("{\n");
            int k = 0;
            for (Map.Entry<String, JsonNode> e : m.entrySet()) {
                pad(b, indent + 2);
                if (e.getKey() == null) throw new IllegalArgumentException("key cannot be null");
                quote(e.getKey(), b);
                b.append(": ");
                write(e.getValue(), b, indent + 2);
                b.append(++k < m.size() ? ",\n" : "\n");
            }
            pad(b, indent);
            b.append('}');
        } else if (n.isString()) {
            String s = n.asString();
            if (s == null) b.append("null"); else quote(s, b);
        } else if (n.isNumber()) {
            b.append(number(n.asNumber()));
        } else if (n.isBoolean()) {
            b.append(n.asBoolean());
        } else if (n.isNull()) {
            b.append("null");
        } else {
            throw new IllegalArgumentException("Not able to convert JsonNode: " + n);
        }
    }

    static String number(Number v) {
        if (v == null) return "null";
        if (v instanceof Float f) {
            float x = f;
            if (Float.isNaN(x) || Float.isInfinite(x)) throw new JsonException("Error converting JsonNode to String.");
            if (x == Math.rint(x) && Math.abs((double) x) <= SAFE) return Long.toString((long) x);
            return Float.toString(x);
        }
        if (v instanceof Double d) {
            double x = d;
            if (Double.isNaN(x) || Double.isInfinite(x)) throw new JsonException("Error converting JsonNode to String.");
            if (x == Math.rint(x) && Math.abs(x) < SAFE) return Long.toString((long) x);
            return Double.toString(x);
        }
        if (v instanceof BigDecimal || v instanceof BigInteger) return v.toString();
        return v.toString();
    }

    private static void pad(StringBuilder b, int n) {
        for (int k = 0; k < n; k++) b.append(' ');
    }

    static void quote(String s, StringBuilder b) {
        b.append('"');
        for (int k = 0; k < s.length(); k++) {
            char c = s.charAt(k);
            switch (c) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '/':
                    // Only a slash that could close a tag ("</") or opens the text.
                    if (k == 0 || s.charAt(k - 1) == '<') b.append("\\/"); else b.append(c);
                    break;
                case '\b': b.append("\\b"); break;
                case '\f': b.append("\\f"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                default:
                    if (c < 0x20 || c >= 0x7f && c <= 0x9f) b.append(String.format("\\u%04x", (int) c));
                    else b.append(c);
            }
        }
        b.append('"');
    }
}
