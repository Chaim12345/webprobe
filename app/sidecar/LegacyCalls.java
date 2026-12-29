// LegacyCalls.java: the calls of the old API's IBurpExtenderCallbacks that
// hand something to WebProbe's tools or read its lists (#633): the send-to
// calls, Proxy history, the site map, scan issues, the cookie jar, markers,
// project options and HTTP/2 sends; and the hooks beside the listeners and
// checks of Legacy: scanner and scope listeners, insertion point providers,
// payload generators, session handling actions, message editor tabs, and the
// Collaborator client.
// Each goes through the bridge object the Montoya API uses for the same thing.

import burp.api.montoya.collaborator.Interaction;
import burp.api.montoya.collaborator.PayloadOption;
import burp.api.montoya.core.Annotations;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.Marker;
import burp.api.montoya.core.Range;
import burp.api.montoya.core.Registration;
import burp.api.montoya.http.HttpMode;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.http.sessions.ActionResult;
import burp.api.montoya.http.sessions.SessionHandlingAction;
import burp.api.montoya.http.sessions.SessionHandlingActionData;
import burp.api.montoya.intruder.AttackConfiguration;
import burp.api.montoya.intruder.IntruderInsertionPoint;
import burp.api.montoya.intruder.PayloadGenerator;
import burp.api.montoya.intruder.PayloadGeneratorProvider;
import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint;
import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPointType;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.ui.Selection;
import burp.api.montoya.ui.editor.extension.EditorCreationContext;
import burp.api.montoya.ui.editor.extension.EditorMode;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedHttpRequestEditor;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedHttpResponseEditor;
import burp.api.montoya.ui.editor.extension.HttpRequestEditorProvider;
import burp.api.montoya.ui.editor.extension.HttpResponseEditorProvider;

import java.util.ArrayList;
import java.util.List;

final class LegacyCalls {
    private LegacyCalls() {}

    static void tools(Api.Obj o) {
        o.on("sendToRepeater", a -> { Engine.repeater().sendToRepeater(request(a), a[4] == null ? "" : (String) a[4]); return null; })
         // Without positions WebProbe marks them itself, as for a request the
         // user sends there; with them, only the given {start, end} pairs.
         .on("sendToIntruder", a -> {
             if (a.length < 5 || a[4] == null) { Engine.intruder().sendToIntruder(request(a)); return null; }
             List<Range> at = new ArrayList<>();
             for (int[] p : offsets((List<?>) a[4])) at.add(Ui.range(p[0], p[1]));
             Engine.intruder().sendToIntruder(request(a).httpService(), Engine.template(Messages.bytes((byte[]) a[3]), at));
             return null;
         })
         .on("sendToComparer", a -> { Engine.comparer().sendToComparer(Messages.bytes((byte[]) a[0])); return null; })
         .on("getProxyHistory", a -> messages(Engine.paged("proxy.history", LegacyCalls::proxied, m -> true)))
         .on("getSiteMap", a -> messages(Engine.paged("sitemap.items", Ui::pair, rr -> under((String) a[0], rr.request().url())).stream().map(LegacyCalls::listed).toList()))
         .on("addToSiteMap", a -> { Engine.siteMap().add(Legacy.montoyaMessage(a[0])); return null; })
         .on("getScanIssues", a -> array("burp.IScanIssue", Engine.issues().stream().filter(i -> under((String) a[0], i.baseUrl())).map(Legacy::legacyIssue).toList()))
         .on("generateScanReport", a -> {
             List<AuditIssue> issues = new ArrayList<>();
             for (Object i : (Object[]) a[1]) issues.add(Legacy.auditIssue(i));
             Engine.report(issues, String.valueOf(a[0]).toUpperCase(java.util.Locale.ROOT), ((java.io.File) a[2]).toPath());
             return null;
         })
         .on("getCookieJarContents", a -> {
             List<Object> out = new ArrayList<>();
             for (var c : Engine.cookieJar().cookies()) out.add(Legacy.proxy("burp.ICookie", Api.obj()
                     .on("getName", x -> c.name()).on("getValue", x -> c.value()).on("getDomain", x -> c.domain()).on("getPath", x -> c.path())
                     .on("getExpiration", x -> c.expiration().map(t -> java.util.Date.from(t.toInstant())).orElse(null))
                     .text(c.name() + "=" + c.value())));
             return out;
         })
         // A cookie of this domain and name is changed, one with a null value
         // is removed, any other is added.
         .on("updateCookieJar", a -> {
             java.util.Date until = (java.util.Date) of("burp.ICookie", a[0], "getExpiration");
             StringBuilder s = new StringBuilder("{\"expires\":" + (until == null ? null : Math.max(0, until.getTime() / 1000)));
             for (String f : new String[] { "Name", "Value", "Domain", "Path" })
                 s.append(",\"").append(f.toLowerCase(java.util.Locale.ROOT)).append("\":").append(Wire.Json.esc((String) of("burp.ICookie", a[0], "get" + f)));
             Wire.call("cookiejar.update", s.append('}').toString());
             return null;
         })
         .on("setProxyInterceptionEnabled", a -> { Wire.call("proxy.intercept", "{\"on\":" + a[0] + "}"); return null; })
         .on("applyMarkers", a -> marked(a[0], offsets((List<?>) a[1]), offsets((List<?>) a[2])))
         .on("saveConfigAsJson", a -> Bridge.exportOptions("suite.project-options", a))
         .on("loadConfigFromJson", a -> { Bridge.importOptions("suite.import-project-options", a[0]); return null; })
         // (service, headers, body[, force HTTP/2[, connection id]]).
         .on("makeHttp2Request", a -> {
             List<HttpHeader> headers = new ArrayList<>();
             for (Object h : (List<?>) a[1]) headers.add(Messages.header((String) of("burp.IHttpHeader", h, "getName"), (String) of("burp.IHttpHeader", h, "getValue")));
             ByteArray body = Messages.bytes(a[2] == null ? new byte[0] : (byte[]) a[2]);
             Bridge.ReqOpts opts = Bridge.modeOpts(a.length > 3 && Boolean.TRUE.equals(a[3]) ? HttpMode.HTTP_2_IGNORE_ALPN : HttpMode.HTTP_2);
             if (a.length > 4) opts.connectionId = (String) a[4];
             HttpRequestResponse got = Bridge.sendWith(HttpRequest.http2Request(Messages.service(Legacy.svcOf(a[0])), headers, body), opts);
             return got.response() == null ? new byte[0] : Messages.rawOf(got.response());
         });
    }

    /** A copy of an old message with {start, end} pairs marked on each side. */
    static Object marked(Object message, List<int[]> request, List<int[]> response) {
        return Legacy.proxy("burp.IHttpRequestResponseWithMarkers", Legacy.messageTable(Legacy.unpack(message))
                .on("getRequestMarkers", a -> request)
                .on("getResponseMarkers", a -> response));
    }

    /** The {start, end} pairs of a list as the interface has them. Jython and
     *  JRuby convert an argument to its declared type, but not what is in a
     *  list: there a script's own [start, end] is a List of numbers and its
     *  array('l') a long[]. What is no pair (a null too) is left out. */
    static List<int[]> offsets(List<?> l) {
        List<int[]> out = new ArrayList<>();
        if (l != null) for (Object p : l) { int[] at = offset(p); if (at != null) out.add(at); }
        return out;
    }

    /** One {start, end} pair from an array or a List of numbers, or null. */
    static int[] offset(Object p) {
        List<?> l = p instanceof List<?> x ? x : null;
        if (p == null || l == null && !p.getClass().isArray()) return null;
        if ((l != null ? l.size() : java.lang.reflect.Array.getLength(p)) < 2) return null;
        Object from = l != null ? l.get(0) : java.lang.reflect.Array.get(p, 0), to = l != null ? l.get(1) : java.lang.reflect.Array.get(p, 1);
        return from instanceof Number a && to instanceof Number b ? new int[] { a.intValue(), b.intValue() } : null;
    }

    static List<int[]> pairs(List<Marker> l) {
        return l == null ? List.of() : l.stream().map(m -> new int[] { m.range().startIndexInclusive(), m.range().endIndexExclusive() }).toList();
    }

    /** What an old message has marked on one side. */
    static List<Marker> markers(Object message, String side) {
        String iface = "burp.IHttpRequestResponseWithMarkers";
        List<Marker> out = new ArrayList<>();
        if (Legacy.cls(iface).isInstance(message) && of(iface, message, side) instanceof List<?> l)
            for (int[] at : offsets(l)) out.add(new Ui.MarkerV(Ui.range(at[0], at[1])));
        return out;
    }

    static void hooks(Api.Obj o) {
        hook(o, "ScannerListener", x -> Bridge.register(Engine.ISSUE_HANDLERS,
                i -> of("burp.IScannerListener", x, "newScanIssue", Legacy.legacyIssue(i))));
        hook(o, "ScopeChangeListener", x -> Engine.scope().registerScopeChangeHandler(c -> of("burp.IScopeChangeListener", x, "scopeChanged")));
        hook(o, "ScannerInsertionPointProvider", x -> Engine.reg(Engine.POINT_PROVIDERS, rr -> {
            List<AuditInsertionPoint> out = new ArrayList<>();
            if (of("burp.IScannerInsertionPointProvider", x, "getInsertionPoints", Legacy.legacyMessage(rr)) instanceof List<?> l)
                for (Object p : l) if (p != null) out.add(point(rr, p));
            return out;
        }));
        hook(o, "IntruderPayloadGeneratorFactory", x -> Engine.reg(Engine.GENERATORS, Api.obj()
                .on("displayName", a -> of("burp.IIntruderPayloadGeneratorFactory", x, "getGeneratorName"))
                .on("providePayloadGenerator", a -> generator(x, (AttackConfiguration) a[0]))
                .as(PayloadGeneratorProvider.class)));
        hook(o, "SessionHandlingAction", x -> Engine.reg(Engine.SESSION_ACTIONS, Api.obj()
                .on("name", a -> of("burp.ISessionHandlingAction", x, "getActionName"))
                .on("performAction", a -> {
                    var data = (SessionHandlingActionData) a[0];
                    Legacy.Msg m = new Legacy.Msg();
                    m.request = Messages.rawOf(data.request());
                    m.svc = Messages.svcOf(data.request().httpService());
                    // Without a macro before it the old method gets null.
                    Object[] ran = messages(data.macroRequestResponses().stream().map(Legacy::legacyMessage).toList());
                    of("burp.ISessionHandlingAction", x, "performAction", Legacy.message(m), ran.length == 0 ? null : ran);
                    return ActionResult.actionResult((HttpRequest) Messages.request(m.request, m.svc, null, HttpRequest.class));
                })
                .as(SessionHandlingAction.class)));
        // One factory makes the tabs of requests and those of responses.
        hook(o, "MessageEditorTabFactory", x -> {
            var q = (Registration) Ui.registerEditors((HttpRequestEditorProvider) c -> (ExtensionProvidedHttpRequestEditor) tab(x, c, true), Ui.Kind.REQUEST);
            var r = (Registration) Ui.registerEditors((HttpResponseEditorProvider) c -> (ExtensionProvidedHttpResponseEditor) tab(x, c, false), Ui.Kind.RESPONSE);
            return Api.registration(() -> { q.deregister(); r.deregister(); });
        });
        o.on("createBurpCollaboratorClientContext", a -> collaborator());
    }

    /** `make` gives the Registration of the hook made for the old object. */
    private static void hook(Api.Obj o, String kind, java.util.function.Function<Object, Object> make) {
        Legacy.hook(o, kind, kind, x -> Legacy.install(kind, x, () -> make.apply(x)));
    }

    /** An old insertion point; Legacy hands the old object itself back to an
     *  old scan check. */
    private static AuditInsertionPoint point(HttpRequestResponse base, Object own) {
        String iface = "burp.IScannerInsertionPoint";
        return Api.obj().state(own)
                .on("name", a -> of(iface, own, "getInsertionPointName"))
                .on("baseValue", a -> of(iface, own, "getBaseValue"))
                .on("buildHttpRequestWithPayload", a -> Messages.request((byte[]) of(iface, own, "buildRequest", ((ByteArray) a[0]).getBytes()),
                        Messages.svcOf(base.request().httpService()), null, HttpRequest.class))
                .on("issueHighlights", a -> {
                    int[] at = offset(of(iface, own, "getPayloadOffsets", ((ByteArray) a[0]).getBytes()));
                    return at == null ? List.of() : List.of(Ui.range(at[0], at[1]));
                })
                .on("type", a -> AuditInsertionPointType.EXTENSION_PROVIDED)
                .as(AuditInsertionPoint.class);
    }

    /** An old message editor tab, for requests or for responses, which cannot
     *  be edited. Its controller answers from the message shown. */
    private static Object tab(Object factory, EditorCreationContext ctx, boolean request) {
        String iface = "burp.IMessageEditorTab";
        HttpRequestResponse[] shown = { null };
        Object made = of("burp.IMessageEditorTabFactory", factory, "createNewInstance", Legacy.proxy("burp.IMessageEditorController", Api.obj()
                .on("getHttpService", a -> shown[0] == null ? null : Legacy.service(Messages.svcOf(shown[0].request().httpService())))
                .on("getRequest", a -> shown[0] == null ? null : Messages.rawOf(shown[0].request()))
                .on("getResponse", a -> shown[0] == null ? null : Messages.rawOf(shown[0].response()))),
                request && ctx.editorMode() != EditorMode.READ_ONLY);
        java.util.function.Supplier<byte[]> side = () -> Messages.rawOf(request ? shown[0].request() : shown[0].response());
        java.util.function.Supplier<byte[]> now = () -> of(iface, made, "getMessage") instanceof byte[] b ? b : side.get();
        return Api.obj()
                .on("caption", a -> of(iface, made, "getTabCaption"))
                .on("uiComponent", a -> of(iface, made, "getUiComponent"))
                .on("isEnabledFor", a -> {
                    shown[0] = (HttpRequestResponse) a[0];
                    return side.get() != null && Boolean.TRUE.equals(of(iface, made, "isEnabled", side.get(), request));
                })
                .on("setRequestResponse", a -> {
                    shown[0] = (HttpRequestResponse) a[0];
                    return of(iface, made, "setMessage", side.get(), request);
                })
                .on("isModified", a -> of(iface, made, "isModified"))
                .on("selectedData", a -> of(iface, made, "getSelectedData") instanceof byte[] b ? Selection.selection(Messages.bytes(b)) : null)
                .on("getRequest", a -> Messages.request(now.get(), Messages.svcOf(shown[0].request().httpService()), null, HttpRequest.class))
                .on("getResponse", a -> Messages.response(now.get(), null, HttpResponse.class))
                .as(request ? ExtensionProvidedHttpRequestEditor.class : ExtensionProvidedHttpResponseEditor.class);
    }

    /** The generator an old factory makes for one attack. */
    private static Object generator(Object factory, AttackConfiguration cfg) {
        String iface = "burp.IIntruderPayloadGenerator";
        Object made = of("burp.IIntruderPayloadGeneratorFactory", factory, "createNewInstance", Legacy.proxy("burp.IIntruderAttack", Api.obj()
                .on("getHttpService", a -> cfg.httpService().isEmpty() ? null : Legacy.service(Messages.svcOf(cfg.httpService().get())))
                .on("getRequestTemplate", a -> Engine.marked(cfg.requestTemplate(), java.nio.charset.StandardCharsets.ISO_8859_1))));
        return Api.obj().on("generatePayloadFor", a -> {
            Object next = !Boolean.TRUE.equals(of(iface, made, "hasMorePayloads")) ? null
                    : of(iface, made, "getNextPayload", ((IntruderInsertionPoint) a[0]).baseValue().getBytes());
            return Engine.generated(next == null ? null : Messages.bytes((byte[]) next));
        }).as(PayloadGenerator.class);
    }

    /** IBurpCollaboratorClientContext: a client of its own. An interaction is
     *  fetched once, as from Burp's server, which forgets what it hands out.
     *  The property names and the time's format are those extensions read. */
    private static Object collaborator() {
        String key = java.util.UUID.randomUUID().toString();
        java.util.Set<Object> fetched = java.util.concurrent.ConcurrentHashMap.newKeySet();
        Api.Impl fetch = a -> {
            String id = a.length == 0 ? null : ((String) a[0]).split("\\.")[0];
            List<Object> out = new ArrayList<>();
            for (Object i : Engine.interactions(key, m -> (id == null || id.equals(m.get("token"))) && fetched.add(m.get("id")))) {
                java.util.Map<String, String> p = properties((Interaction) i);
                out.add(Legacy.proxy("burp.IBurpCollaboratorInteraction", Api.obj()
                        .on("getProperty", x -> p.get((String) x[0])).on("getProperties", x -> p).text(p.toString())));
            }
            return out;
        };
        return Legacy.proxy("burp.IBurpCollaboratorClientContext", Api.obj()
                .on("generatePayload", a -> Engine.payload(key, (Boolean) a[0] ? new Object[0] : new Object[] { PayloadOption.WITHOUT_SERVER_LOCATION }).toString())
                .on("fetchAllCollaboratorInteractions", fetch)
                .on("fetchCollaboratorInteractionsFor", fetch)
                // WebProbe has no Infiltrator, so nothing it reports.
                .on("fetchAllInfiltratorInteractions", a -> new ArrayList<>())
                .on("fetchInfiltratorInteractionsFor", a -> new ArrayList<>())
                .on("getCollaboratorServerLocation", a -> Engine.collaborator().createClient().server().address()));
    }

    private static java.util.Map<String, String> properties(Interaction i) {
        java.util.Map<String, String> p = new java.util.LinkedHashMap<>();
        p.put("interaction_id", i.id().toString());
        p.put("type", i.type().name());
        p.put("client_ip", i.clientIp().getHostAddress());
        p.put("time_stamp", i.timeStamp().withZoneSameInstant(java.time.ZoneId.of("UTC"))
                .format(java.time.format.DateTimeFormatter.ofPattern("yyyy-MMM-dd HH:mm:ss z", java.util.Locale.ENGLISH)));
        i.dnsDetails().ifPresent(d -> { p.put("query_type", d.queryType().name()); p.put("raw_query", Wire.b64(d.query().getBytes())); });
        i.httpDetails().ifPresent(d -> {
            p.put("protocol", d.protocol().name());
            p.put("request", Wire.b64(Messages.rawOf(d.requestResponse().request())));
            p.put("response", d.requestResponse().response() == null ? "" : Wire.b64(Messages.rawOf(d.requestResponse().response())));
        });
        i.smtpDetails().ifPresent(d -> { p.put("protocol", d.protocol().name()); p.put("conversation", Wire.b64(Messages.lowBytes(d.conversation()))); });
        return p;
    }

    /** The request of a call that starts (host, port, https, request). */
    private static HttpRequest request(Object[] a) {
        return (HttpRequest) Messages.request((byte[]) a[3], new Messages.Svc((String) a[0], (Integer) a[1], (Boolean) a[2]), null, HttpRequest.class);
    }

    /** An item of one of WebProbe's lists: a comment or highlight set on it
     *  is set on its row. */
    private static Object listed(HttpRequestResponse rr) {
        Legacy.Msg m = new Legacy.Msg();
        m.request = Messages.rawOf(rr.request());
        m.response = rr.response() == null ? null : Messages.rawOf(rr.response());
        m.svc = Messages.svcOf(rr.request().httpService());
        Annotations notes = rr.annotations();
        m.annotated(notes);
        return Legacy.proxy("burp.IHttpRequestResponse", Legacy.messageTable(m)
                .on("setComment", a -> { m.comment = a[0] == null ? "" : (String) a[0]; notes.setNotes(m.comment); return null; })
                .on("setHighlight", a -> { m.highlight = a[0] == null ? "" : (String) a[0]; notes.setHighlightColor(MontoyaBridge.color(m.highlight)); return null; }));
    }

    /** A Proxy history item: the request as sent, the response as received. */
    private static Object proxied(java.util.Map<String, Object> m) {
        var item = (burp.api.montoya.proxy.ProxyHttpRequestResponse) Engine.historyItem(m);
        return listed(Messages.requestResponse(item.finalRequest(), item.originalResponse(), item.annotations()));
    }

    /** Whether a URL starts with the prefix, as text and with case (null: any
     *  does). The prefix may name the scheme's own port, which WebProbe's URLs
     *  leave out. */
    static boolean under(String prefix, String url) {
        if (prefix == null || url.startsWith(prefix)) return true;
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("(http|https)://(\\[[^\\]]*\\]|[^/:?#]*)").matcher(url);
        if (!m.lookingAt() || url.startsWith(":", m.end())) return false;
        return (m.group() + (m.group(1).equals("https") ? ":443" : ":80") + url.substring(m.end())).startsWith(prefix);
    }

    /** What the extension's object answers to a method of its interface. */
    static Object of(String iface, Object o, String method, Object... args) {
        for (var m : Legacy.cls(iface).getMethods()) if (m.getName().equals(method)) return Legacy.call(m, o, args);
        throw new IllegalStateException(iface + "." + method + " is not available");
    }

    static Object[] messages(List<?> l) { return array("burp.IHttpRequestResponse", l); }

    static Object[] array(String iface, List<?> l) {
        return l.toArray((Object[]) java.lang.reflect.Array.newInstance(Legacy.cls(iface), 0));
    }
}
