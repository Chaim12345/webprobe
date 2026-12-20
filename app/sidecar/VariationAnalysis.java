// Response attributes and ResponseVariationsAnalyzer, the objects behind
// HttpResponse.attributes and http().createResponseVariationsAnalyzer.
//
// M5 (#635): the attribute values come from WebProbe's port of Burp's
// attribute engine (webprobe_variations, burp.Zx33) over the
// "response.attributes" host call; this side keeps only the analyzer's
// bookkeeping, as Burp's own analyzer (burp.Zm7a) does over the integers
// HttpResponse.attributes returns. Before, the attributes were this file's
// own approximations (a Java tag scan), which did not match Burp's numbers.
//
// As in Burp: before any response every attribute is invariant; an
// attribute whose value differs from the first response's becomes variant.
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.http.message.responses.analysis.Attribute;
import burp.api.montoya.http.message.responses.analysis.AttributeType;
import burp.api.montoya.http.message.responses.analysis.ResponseVariationsAnalyzer;
import java.util.ArrayList;
import java.util.Base64;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

final class VariationAnalysis implements ResponseVariationsAnalyzer {
    private Map<AttributeType, Object> first;
    private final Set<AttributeType> variants = EnumSet.noneOf(AttributeType.class);

    @Override
    public synchronized Set<AttributeType> variantAttributes() {
        return Set.copyOf(variants);
    }

    @Override
    public synchronized Set<AttributeType> invariantAttributes() {
        EnumSet<AttributeType> all = EnumSet.allOf(AttributeType.class);
        all.removeAll(variants);
        return Set.copyOf(all);
    }

    @Override
    public void updateWith(HttpResponse response) {
        Map<AttributeType, Object> values = attributesOf(Objects.requireNonNull(response, "response"));
        synchronized (this) {
            if (first == null) {
                first = values;
                return;
            }
            for (AttributeType type : AttributeType.values())
                if (!Objects.equals(first.get(type), values.get(type))) variants.add(type);
        }
    }

    /** Every attribute of one response (Integer values). */
    static Map<AttributeType, Object> attributesOf(HttpResponse response) {
        return attributesOf(List.of(response)).get(0);
    }

    /** The attributes of several responses in one host call. */
    @SuppressWarnings("unchecked")
    static List<Map<AttributeType, Object>> attributesOf(List<HttpResponse> responses) {
        StringBuilder args = new StringBuilder("{\"responses\":[");
        for (int i = 0; i < responses.size(); i++) {
            if (i > 0) args.append(',');
            byte[] raw = responses.get(i).toByteArray().getBytes();
            args.append('"').append(Base64.getEncoder().encodeToString(raw)).append('"');
        }
        args.append("]}");
        List<Object> got = (List<Object>) Wire.call("response.attributes", args.toString());
        List<Map<AttributeType, Object>> out = new ArrayList<>();
        for (Object o : got) {
            Map<String, Object> m = (Map<String, Object>) o;
            Map<AttributeType, Object> values = new EnumMap<>(AttributeType.class);
            for (AttributeType type : AttributeType.values()) {
                Object v = m.get(type.name());
                values.put(type, v instanceof Number n ? n.intValue() : 0);
            }
            out.add(values);
        }
        return out;
    }

    /** HttpResponse.attributes(types): one Attribute per type asked for, in
     *  that order (no types: none). */
    /** The order Burp lists attributes in: its own attribute enum
     *  (burp.Zb6a), not the order they were asked for. */
    static final AttributeType[] BURP_ORDER = {
        AttributeType.STATUS_CODE, AttributeType.ETAG_HEADER, AttributeType.LAST_MODIFIED_HEADER, AttributeType.CONTENT_TYPE, AttributeType.CONTENT_LENGTH, AttributeType.COOKIE_NAMES, AttributeType.TAG_NAMES, AttributeType.TAG_IDS, AttributeType.DIV_IDS, AttributeType.BODY_CONTENT, AttributeType.VISIBLE_TEXT, AttributeType.WORD_COUNT, AttributeType.VISIBLE_WORD_COUNT, AttributeType.COMMENTS, AttributeType.INITIAL_CONTENT, AttributeType.CANONICAL_LINK, AttributeType.PAGE_TITLE, AttributeType.FIRST_HEADER_TAG, AttributeType.HEADER_TAGS, AttributeType.ANCHOR_LABELS, AttributeType.INPUT_SUBMIT_LABELS, AttributeType.BUTTON_SUBMIT_LABELS, AttributeType.CSS_CLASSES, AttributeType.LINE_COUNT, AttributeType.LIMITED_BODY_CONTENT, AttributeType.OUTBOUND_EDGE_COUNT, AttributeType.OUTBOUND_EDGE_TAG_NAMES, AttributeType.INPUT_IMAGE_LABELS, AttributeType.CONTENT_LOCATION, AttributeType.LOCATION, AttributeType.NON_HIDDEN_FORM_INPUT_TYPES, AttributeType.COLON_COUNT, AttributeType.HEADER_NAMES,
    };

    /** HttpResponse.attributes(types): each type asked for once, in Burp's
     *  order (burp.Ziwz.attributes walks Zb6a.values() and keeps the types
     *  asked for). */
    static List<Attribute> attributes(HttpResponse response, Object[] types) {
        java.util.EnumSet<AttributeType> wanted = java.util.EnumSet.noneOf(AttributeType.class);
        for (Object t : types) {
            if (t instanceof AttributeType[] many) {
                for (AttributeType x : many) if (x != null) wanted.add(x);
            } else if (t instanceof AttributeType x) {
                wanted.add(x);
            }
        }
        if (wanted.isEmpty()) return new ArrayList<>();
        Map<AttributeType, Object> values = attributesOf(response);
        List<Attribute> out = new ArrayList<>();
        for (AttributeType x : BURP_ORDER) if (wanted.contains(x)) out.add(attribute(x, (Integer) values.get(x)));
        return out;
    }

    static Attribute attribute(AttributeType type, int value) {
        return Api.obj()
                .on("type", a -> type)
                .on("value", a -> value)
                .text(type + ": " + value)
                .as(Attribute.class);
    }
}
