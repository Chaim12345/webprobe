// LegacyCalls.java: the calls of the old API's IBurpExtenderCallbacks that
// hand something to WebProbe's tools or read its lists (#633): the send-to
// calls, Proxy history, the site map, scan issues, the cookie jar, markers,
// project options and HTTP/2 sends. Each goes through the bridge object the
// Montoya API uses for the same thing.

import burp.api.montoya.core.Annotations;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.Range;
import burp.api.montoya.http.HttpMode;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.audit.issues.AuditIssue;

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
             for (Object p : (List<?>) a[4]) at.add(Ui.range(((int[]) p)[0], ((int[]) p)[1]));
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
         .on("applyMarkers", a -> Legacy.proxy("burp.IHttpRequestResponseWithMarkers", Legacy.messageTable(Legacy.unpack(a[0]))
                 .on("getRequestMarkers", x -> a[1] == null ? List.of() : a[1])
                 .on("getResponseMarkers", x -> a[2] == null ? List.of() : a[2])))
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

    /** What a getter of an object the extension made says. */
    static Object of(String iface, Object o, String getter) {
        try { return Legacy.call(Legacy.cls(iface).getMethod(getter), o); }
        catch (NoSuchMethodException e) { throw new IllegalStateException(e); }
    }

    static Object[] messages(List<?> l) { return array("burp.IHttpRequestResponse", l); }

    static Object[] array(String iface, List<?> l) {
        return l.toArray((Object[]) java.lang.reflect.Array.newInstance(Legacy.cls(iface), 0));
    }
}
