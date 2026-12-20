// Factory.java: the MontoyaObjectFactory behind the API's static creators
// (HttpRequest.httpRequest(..), HttpHeader.httpHeader(..),
// RequestToBeSentAction.continueWith(..), ProxyRequestReceivedAction.drop(),
// Annotations.annotations(..) ...). Methods it does not know fail with the
// usual UnsupportedOperationException.

import burp.api.montoya.core.Annotations;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.internal.MontoyaObjectFactory;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

final class Factory {
    private Factory() {}

    static MontoyaObjectFactory create() {
        InvocationHandler h = (proxy, m, args) -> call(m, args == null ? new Object[0] : args);
        return (MontoyaObjectFactory) Proxy.newProxyInstance(Factory.class.getClassLoader(), new Class<?>[] { MontoyaObjectFactory.class }, h);
    }

    private static byte[] raw(Object o) {
        if (o instanceof ByteArray b) return b.getBytes();
        if (o instanceof byte[] b) return b;
        return String.valueOf(o).getBytes(Messages.L1);
    }

    @SuppressWarnings("unchecked")
    private static Object call(Method m, Object[] a) {
        String n = m.getName();
        Class<?> ret = m.getReturnType();
        switch (n) {
            case "toString": return "WebProbe MontoyaObjectFactory";
            case "hashCode": return 0;
            case "equals": return false;
            case "httpHeader":
                if (a.length == 2) {
                    if (a[0] instanceof byte[] hn) return Messages.header(new String(hn, StandardCharsets.ISO_8859_1), a[1] == null ? null : new String((byte[]) a[1], StandardCharsets.ISO_8859_1));
                    return Messages.header((String) a[0], (String) a[1]);
                }
                return Messages.headerLine((String) a[0]);
            case "byteArray":
                // Burp's factory gives null for null (burp.Zg_d.Zh, Zn, Zg).
                if (a[0] == null) return null;
                if (a[0] instanceof int[] ints) return Messages.bytes(Bytes.lowBytes(ints));
                return Messages.bytes(a[0] instanceof String s ? Messages.lowBytes(s) : raw(a[0]));
            case "byteArrayOfLength": return Messages.bytes(new byte[((Number) a[0]).intValue()]);
            case "httpService":
                if (a.length == 1) {
                    // Burp's httpService(String) takes a URL; a bare host is refused.
                    if (!String.valueOf(a[0]).contains("://")) throw new IllegalArgumentException(a[0] + " is invalid");
                    return Messages.service(Messages.svcFromUrl(String.valueOf(a[0])));
                }
                if (a.length == 2) {
                    boolean secure = (Boolean) a[1];
                    return Messages.service(new Messages.Svc((String) a[0], secure ? 443 : 80, secure));
                }
                return Messages.service(new Messages.Svc((String) a[0], ((Number) a[1]).intValue(), (Boolean) a[2]));
            case "requestOptions": return Bridge.requestOptions();
            case "requestEngineOptions": return Bridge.requestEngineOptions();
            case "resourcePool": return Bridge.resourcePool();
            case "defaultResourcePool": return Bridge.defaultResourcePool();
            case "existingResourcePool": return Bridge.existingResourcePool(a[0]);
            case "sourcedRequest": return Bridge.sourcedRequest((HttpRequest) a[0], a.length > 1 ? a[1] : null);
            case "httpRequest":
                if (a.length == 0) return Messages.request("GET / HTTP/1.1\r\n\r\n".getBytes(Messages.L1), new Messages.Svc("", 80, false), null, HttpRequest.class);
                if (a.length == 1) return Messages.request(raw(a[0]), new Messages.Svc("", 80, false), null, HttpRequest.class);
                return Messages.request(raw(a[1]), Messages.svcOf((HttpService) a[0]), null, HttpRequest.class);
            case "httpRequestFromUrl": {
                String url = String.valueOf(a[0]);
                Messages.Svc svc = Messages.svcFromUrl(url);
                int i = url.indexOf("://");
                int slash = url.indexOf('/', i < 0 ? 0 : i + 3);
                String path = slash < 0 ? "/" : url.substring(slash);
                int hash = path.indexOf('#');
                if (hash >= 0) path = path.substring(0, hash);
                // Burp builds a browser-like request (burp.Zbvy.Zj over its
                // request builder): Host, then the default header set ending
                // in "Connection: close"; no fragment (captured from Burp
                // 2026.7.1, qa/burp-captures-2026-12-09/montoya-scanner/
                // request-from-url.txt).
                StringBuilder req = new StringBuilder("GET ").append(path).append(" HTTP/1.1\r\nHost: ").append(hostHeader(svc)).append("\r\n");
                for (String[] h : Messages.DEFAULT_HEADERS) req.append(h[0]).append(": ").append(h[1]).append("\r\n");
                req.append("\r\n");
                return Messages.request(req.toString().getBytes(Messages.L1), svc, null, HttpRequest.class);
            }
            case "httpResponse":
                return Messages.response(a.length == 0 ? new byte[0] : raw(a[0]), null, HttpResponse.class);
            case "httpRequestResponse":
                return Messages.requestResponse((HttpRequest) a[0], (HttpResponse) a[1], a.length > 2 ? (Annotations) a[2] : Messages.annotations("", HighlightColor.NONE));
            case "annotations": {
                // By parameter type: an explicit null colour is kept (burp.Zmwp).
                String notes = "";
                HighlightColor c = HighlightColor.NONE;
                Class<?>[] ps = m.getParameterTypes();
                for (int i = 0; i < a.length; i++) {
                    if (ps[i] == HighlightColor.class) c = (HighlightColor) a[i]; else notes = (String) a[i];
                }
                return Messages.annotations(notes, c);
            }
            case "highlightColor": {
                // HighlightColor.highlightColor("Red"): by display name or constant name.
                String want = String.valueOf(a[0]).trim();
                for (HighlightColor c : HighlightColor.values()) {
                    if (c.name().equalsIgnoreCase(want) || c.displayName().equalsIgnoreCase(want)) return c;
                }
                return HighlightColor.NONE;
            }
            case "range": return Ui.range(((Number) a[0]).intValue(), ((Number) a[1]).intValue());
            case "marker":
                if (a.length == 1) {
                    if (a[0] == null) throw new IllegalArgumentException("Range cannot be null");
                    return new Ui.MarkerV((burp.api.montoya.core.Range) a[0]);
                }
                return new Ui.MarkerV(Ui.range(((Number) a[0]).intValue(), ((Number) a[1]).intValue()));
            case "selection":
                // burp.Zp2x: contents alone keep offsets -1..-1; offsets alone keep no contents.
                if (a.length == 1) return Ui.selection((ByteArray) a[0], -1, -1);
                if (a.length == 2) return Ui.selection(null, ((Number) a[0]).intValue(), ((Number) a[1]).intValue());
                return Ui.selection((ByteArray) a[0], ((Number) a[1]).intValue(), ((Number) a[2]).intValue());
            case "urlParameter": return Messages.parameter((String) a[0], (String) a[1], burp.api.montoya.http.message.params.HttpParameterType.URL);
            case "bodyParameter": return Messages.parameter((String) a[0], (String) a[1], burp.api.montoya.http.message.params.HttpParameterType.BODY);
            case "cookieParameter": return Messages.parameter((String) a[0], (String) a[1], burp.api.montoya.http.message.params.HttpParameterType.COOKIE);
            case "parameter":
                return Messages.parameter((String) a[0], (String) a[1], (burp.api.montoya.http.message.params.HttpParameterType) a[2]);
            case "auditIssue": return Engine.issueFromFactory(a, m.getParameterTypes()[9].isArray());
            case "auditIssueDefinition":
                return Engine.issueDefinition((String) a[0], (String) a[1], (String) a[2], (burp.api.montoya.scanner.audit.issues.AuditIssueSeverity) a[3], Engine.EXTENSION_GENERATED_TYPE);
            case "secretKey": return Api.obj().text(String.valueOf(a[0])).as(burp.api.montoya.collaborator.SecretKey.class);
            case "interactionIdFilter": case "interactionPayloadFilter": {
                String want = String.valueOf(a[0]);
                return Api.obj().on("matches", x -> {
                    String id = ((burp.api.montoya.collaborator.Interaction) x[1]).id().toString();
                    return want.equals(id) || want.startsWith(id + ".");
                }).as(burp.api.montoya.collaborator.InteractionFilter.class);
            }
            // AI value objects (F-21): PromptOptions carries its temperature
            // and Message its role and content as builder state, which
            // Bridge.aiExecute reads back with Api.stateOf when it builds the
            // host call. The interfaces expose no getters, so the state is the
            // only way the values cross.
            case "promptOptions": return promptOptions(null);
            case "systemMessage": case "userMessage": case "assistantMessage": {
                String role = switch (n) {
                    case "systemMessage" -> "system";
                    case "assistantMessage" -> "assistant";
                    default -> "user";
                };
                return Api.obj()
                        .state(new String[] { role, String.valueOf(a[0]) })
                        .text(n + ": " + a[0])
                        .as(burp.api.montoya.ai.chat.Message.class);
            }
            // AuditConfiguration.auditConfiguration(builtIn): accepted, not
            // applied (WebProbe audits with its own scan settings).
            case "auditConfiguration": {
                Object builtIn = a.length > 0 ? a[0] : null;
                return Api.obj().text("AuditConfiguration " + builtIn).as(burp.api.montoya.scanner.AuditConfiguration.class);
            }
            // CrawlConfiguration.crawlConfiguration(seedUrls...): a value object.
            case "crawlConfiguration": {
                // Burp: List.of(seedUrls), so a null array or a null URL throws.
                String[] many = (String[]) a[0];
                if (many == null) throw new NullPointerException("Cannot read the array length because \"elements\" is null");
                List<String> seeds = List.of(many);
                return Api.obj().on("seedUrls", x -> seeds).text("CrawlConfiguration " + seeds)
                        .as(burp.api.montoya.scanner.CrawlConfiguration.class);
            }
            // HotKey.hotKey(name, keys): a plain value object.
            case "hotKey": case "hotkey": {
                Object[] k = a;
                return Api.obj().on("name", x -> k.length > 0 ? k[0] : null).on("hotkey", x -> k.length > 1 ? k[1] : null)
                        .text("HotKey " + (k.length > 0 ? k[0] : "")).as(burp.api.montoya.ui.hotkey.HotKey.class);
            }
            case "auditResult": {
                // burp.Zbk0: the list as given (null stays null), varargs as List.of.
                boolean varargs = m.getParameterTypes()[0].isArray();
                if (varargs && a[0] == null) throw new NullPointerException("Cannot read the array length because \"elements\" is null");
                List<?> issues = varargs ? List.of((Object[]) a[0]) : (List<?>) a[0];
                return Api.obj().on("auditIssues", x -> issues).as(burp.api.montoya.scanner.AuditResult.class);
            }
            case "auditInsertionPoint": return Engine.rangePoint((String) a[0], (HttpRequest) a[1], ((Number) a[2]).intValue(), ((Number) a[3]).intValue());
            case "persistedObject": return Persist.object(new Persist.Store());
            case "payload":
                // burp: a null value stays null; a string becomes bytes by each
                // char's low byte, as ByteArray.byteArray(String) does.
                if (a[0] == null) return Engine.generated(null);
                return Engine.generated(a[0] instanceof ByteArray b ? b : Messages.bytes(Messages.lowBytes((String) a[0])));
            case "payloadEnd": return Engine.generated(null);
            case "menu": return Ui.menu((String) a[0], List.of());
            case "basicMenuItem": return Ui.basicMenuItem((String) a[0], null);
            case "actionResult": {
                // burp.Zezb: annotations stay null when none were given.
                Object req = a[0];
                Object ann = a.length > 1 ? a[1] : null;
                return value(Api.obj().on("request", x -> req).on("annotations", x -> ann), burp.api.montoya.http.sessions.ActionResult.class,
                        "RequestResult{request=" + req + ", annotations=" + ann + "}", req, ann);
            }
            case "usePayload": return Engine.processed((ByteArray) a[0], burp.api.montoya.intruder.PayloadProcessingAction.USE_PAYLOAD);
            case "skipPayload": return Engine.processed(null, burp.api.montoya.intruder.PayloadProcessingAction.SKIP_PAYLOAD);
            case "payloadProcessingResult": return Engine.processed((ByteArray) a[0], (burp.api.montoya.intruder.PayloadProcessingAction) a[1]);
            case "http2Request":
                return Http2.request((HttpService) a[0], (List<burp.api.montoya.http.message.HttpHeader>) a[1],
                        a[2] == null ? null : a[2] instanceof String s ? s.getBytes(StandardCharsets.ISO_8859_1) : ((ByteArray) a[2]).getBytes());
            case "prefixFilter": {
                String pf = (String) a[0];
                return (burp.api.montoya.sitemap.SiteMapFilter) node -> pf == null || node.url().startsWith(pf);
            }
            case "settingsPanel": return new Settings.Builder();
            case "executeOptions": return Shell.Opts.DEFAULT;
            case "stringSetting": case "integerSetting": case "booleanSetting": case "listSetting": return Settings.create(n, a);
            case "jsonNode": return JsonNodes.parse((String) a[0]);
            case "jsonStringNode": return JsonNodes.string((String) a[0]);
            case "jsonNumberNode": return JsonNodes.numberNode((Number) a[0]);
            case "jsonBooleanNode": return JsonNodes.bool((Boolean) a[0]);
            case "jsonNullNode": return JsonNodes.nul();
            case "jsonArrayNode":
                if (a.length == 0) return JsonNodes.array();
                if (a[0] instanceof burp.api.montoya.utilities.json.JsonNode[] arr) return JsonNodes.array(arr);
                return JsonNodes.array((List<? extends burp.api.montoya.utilities.json.JsonNode>) a[0]);
            case "jsonObjectNode":
                if (a.length == 0) return JsonNodes.object();
                return JsonNodes.object((java.util.Map<String, ? extends burp.api.montoya.utilities.json.JsonNode>) a[0]);
            case "httpRequestTemplate": {
                // By parameter type: which overload was called decides the
                // messages for null arguments (burp.Zcry).
                Class<?>[] ps = m.getParameterTypes();
                if (a[0] == null) throw new IllegalArgumentException(ps[0] == HttpRequest.class ? "HttpRequest cannot be null." : "ByteArray cannot be null.");
                if (ps[1] == burp.api.montoya.intruder.HttpRequestTemplateGenerationOptions.class) {
                    if (a[1] == null) throw new IllegalArgumentException("HttpRequestTemplateGenerationOptions cannot be null.");
                    return Engine.template(a[0], (burp.api.montoya.intruder.HttpRequestTemplateGenerationOptions) a[1]);
                }
                return Engine.template(a[0], (List<?>) a[1]);
            }
            default:
                break;
        }
        if (n.startsWith("persisted") && n.endsWith("List")) return Persist.list();
        if (n.contains("TextMessage") || n.contains("BinaryMessage") || n.equals("textMessageAction") || n.equals("binaryMessageAction")) return wsAction(n, ret, a);
        if (ret.getSimpleName().endsWith("Action")) return action(n, ret, a);
        throw Api.unsupported("MontoyaObjectFactory", n);
    }

    private static String hostHeader(Messages.Svc s) {
        boolean dflt = s.port() == (s.secure() ? 443 : 80);
        return dflt ? s.host() : s.host() + ":" + s.port();
    }

    /** The verdict a factory method name or enum argument stands for. */
    private static String kind(String method, Object[] a) {
        for (Object o : a) if (o instanceof Enum<?> e) return e.name();
        String m = method.toLowerCase(Locale.ROOT);
        if (m.endsWith("drop")) return "DROP";
        if (m.endsWith("donotintercept")) return "DO_NOT_INTERCEPT";
        if (m.endsWith("followuserrules")) return "FOLLOW_USER_RULES";
        if (m.endsWith("intercept")) return "INTERCEPT";
        return "CONTINUE";
    }

    /** A handler result: verdict, message and annotations. */
    /** WebSocket message actions (continueWithTextMessage, dropInitial..,
     *  interceptInitialProxyTextMessage, textMessageAction(p, action) ..). */
    static Object wsAction(String method, Class<?> iface, Object[] a) {
        String kind = method.startsWith("drop") ? "DROP" : method.startsWith("doNotIntercept") ? "DO_NOT_INTERCEPT"
                : method.startsWith("intercept") ? "INTERCEPT" : "CONTINUE";
        boolean explicit = false;
        for (Object o : a) if (o instanceof Enum<?> e) { kind = e.name(); explicit = true; }
        // textMessageAction(payload, null) / binaryMessageAction(payload, null): no verdict, as in Burp.
        if (!explicit && a.length == 2) kind = null;
        Object payload = a.length == 0 || a[0] instanceof Enum<?> ? null : a[0];
        Object verdict = kind == null ? null : verdict(iface, kind);
        boolean text = iface.getSimpleName().startsWith("Text");
        String shown = text ? "WebSocketTextMessage{action=" + verdict + ", payload='" + payload + "'}"
                : "WebSocketBinaryMessage{action=" + verdict + ", payload=" + payload + "}";
        return value(Api.obj().on("action", x -> verdict).on("payload", x -> payload), iface, shown, verdict, payload);
    }

    /** A handler or session-rule result as Burp makes them (burp.Ziv7, Zife,
     *  Zr0s, Zezb): its verdict, message and annotations, which stay null
     *  when the extension gave none (the exchange then keeps its own), with
     *  value equality. */
    static Object action(String method, Class<?> iface, Object[] a) {
        String m = method.toLowerCase(Locale.ROOT);
        boolean generic = m.equals("proxyrequestreceivedaction") || m.equals("proxyresponsereceivedaction")
                || m.equals("proxyrequesttobesentaction") || m.equals("proxyresponsetobesentaction");
        String kind = kind(method, a);
        boolean hasEnum = false;
        for (Object o : a) if (o instanceof Enum<?>) hasEnum = true;
        Object msg = null;
        Annotations ann = null;
        for (Object o : a) {
            if (o instanceof HttpRequest || o instanceof HttpResponse) { if (msg == null) msg = o; }
            else if (o instanceof Annotations an) ann = an;
        }
        String simple = iface.getSimpleName();
        boolean spoof = m.equals("spoof") || m.contains("spoof");
        if (simple.equals("RequestToBeSentAction") && !kind.equals("DROP") && !spoof && msg == null && !m.equals("requestresult"))
            throw new IllegalArgumentException("Request cannot be null.");
        if (simple.equals("RequestToBeSentAction") && m.equals("requestresult") && a.length < 4 && msg == null)
            throw new IllegalArgumentException("Request cannot be null.");
        if (spoof && msg == null) throw new IllegalArgumentException("Response cannot be null.");
        Object message = msg;
        Annotations annotations = ann;
        Object verdict = generic && !hasEnum ? null : verdict(iface, spoof ? "SPOOF" : kind);
        boolean isRequest = message instanceof HttpRequest;
        String shown;
        Object[] fields;
        switch (simple) {
            case "ResponseReceivedAction":
                shown = "ResponseResult{response=" + message + ", annotations=" + annotations + "}";
                fields = new Object[] { message, annotations };
                break;
            case "RequestToBeSentAction":
            case "ActionResult":
                shown = "RequestResult{request=" + (isRequest ? message : null) + ", annotations=" + annotations + "}";
                fields = new Object[] { verdict, message, annotations };
                break;
            case "ProxyRequestReceivedAction":
                shown = "RequestInitialInterceptResult{action=" + verdict + ", request=" + message + ", annotations=" + annotations + "}";
                fields = new Object[] { verdict, message, annotations };
                break;
            default:
                shown = simple + "{action=" + verdict + ", message=" + message + ", annotations=" + annotations + "}";
                fields = new Object[] { verdict, message, annotations };
                break;
        }
        return value(Api.obj()
                .on("action", x -> verdict)
                .on("request", x -> isRequest ? message : null)
                .on("response", x -> message instanceof HttpResponse ? message : null)
                .on("annotations", x -> annotations), iface, shown, fields);
    }

    /** A proxy with Burp's value semantics: equal to another of the same
     *  interface made here with equal fields; toString as given. */
    static Object value(Api.Obj o, Class<?> iface, String shown, Object... fields) {
        java.util.List<Object> f = java.util.Arrays.asList(fields);
        return o.state(new Value(iface, f))
                .on("equals", x -> x[0] != null && java.lang.reflect.Proxy.isProxyClass(x[0].getClass()) && new Value(iface, f).equals(Api.stateOf(x[0])))
                .on("hashCode", x -> java.util.Objects.hash(fields))
                .text(shown)
                .as(iface);
    }

    record Value(Class<?> iface, java.util.List<Object> fields) {}

    /** PromptOptions.promptOptions(): the builder, with its temperature (or
     *  none) as state for Bridge.aiExecute (F-21). */
    private static Object promptOptions(Double temperature) {
        return Api.obj()
                .on("withTemperature", x -> promptOptions(((Number) x[0]).doubleValue()))
                .state(temperature)
                .text("PromptOptions")
                .as(burp.api.montoya.ai.chat.PromptOptions.class);
    }

    /** The interface's verdict enum constant named `kind` (CONTINUE when
     *  the enum has no such constant, as with FOLLOW_USER_RULES in older
     *  APIs). */
    @SuppressWarnings({ "unchecked", "rawtypes" })
    private static Object verdict(Class<?> iface, String kind) {
        try {
            Class<?> e = iface.getMethod("action").getReturnType();
            if (!e.isEnum()) return null;
            for (Object c : e.getEnumConstants()) if (((Enum) c).name().equals(kind)) return c;
            if (kind.equals("SPOOF")) for (Object c : e.getEnumConstants()) if (((Enum) c).name().startsWith("SPOOF")) return c;
            return Enum.valueOf((Class) e, "CONTINUE");
        } catch (NoSuchMethodException ex) {
            return null;
        }
    }
}
