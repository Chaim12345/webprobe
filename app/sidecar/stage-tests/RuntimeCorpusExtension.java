// Montoya runtime services against Burp 2026.7.1 (#635): runs the golden
// corpus (qa/burp-captures-2026-12-09/montoya-runtime/RuntimeCorpus.java,
// kept identical below) and logs it as one "rcorpus" message. Compiled by the
// ext_host tests; the test serves 127.0.0.1:18777 as srv.py does.

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Version;
import burp.api.montoya.http.HttpMode;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.http.message.Cookie;
import burp.api.montoya.organizer.OrganizerItem;
import burp.api.montoya.organizer.OrganizerItemStatus;
import java.util.*;
import java.util.function.Supplier;
import burp.api.montoya.BurpExtension;

public class RuntimeCorpusExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Runtime corpus");
        new Thread(() -> {
            // One message, lines joined by U+001E: the host keeps only an
            // extension's last 200 output lines.
            api.logging().logToError("rcorpus " + String.join("\u001e", RuntimeCorpus.run(api)));
            api.logging().logToError("rcorpus end");
        }, "runtime-corpus").start();
    }
}

/** Montoya runtime corpus (#635): http.sendRequest against a loopback
 *  server, the cookie jar, Organizer, Bambda and BCheck import, the Burp
 *  version and project. Needs a live MontoyaApi with an empty project and
 *  the corpus server on 127.0.0.1:18777. Run inside Burp and through
 *  WebProbe's bridge; the outputs must match line for line. */
final class RuntimeCorpus {
    static final String B = "http://127.0.0.1:18777";
    static List<String> out;

    static void t(String name, Supplier<Object> f) {
        String r;
        try { Object v = f.get(); r = v == null ? "null" : String.valueOf(v); }
        catch (Throwable e) { r = e.getClass().getName() + ": " + e.getMessage(); }
        out.add("rt." + name + " = " + r.replace("\r", "\\r").replace("\n", "\\n"));
    }

    static void run(String name, Runnable f) { t(name, () -> { f.run(); return "ok"; }); }

    static String hdrs(List<HttpHeader> hs) {
        List<String> l = new ArrayList<>();
        for (HttpHeader h : hs) if (!h.name().equalsIgnoreCase("Date") && !h.name().equalsIgnoreCase("Server")) l.add(h.name() + ": " + h.value());
        return l.toString();
    }

    static String rrs(HttpRequestResponse x) {
        if (x == null) return "null";
        HttpResponse s = x.response();
        String r = x.request() == null ? "no request" : x.request().method() + " " + x.request().url();
        return r + " -> " + (s == null ? "no response" : s.statusCode() + " " + s.reasonPhrase() + " " + hdrs(s.headers()) + " body=" + s.bodyToString())
            + " has=" + x.hasResponse();
    }

    static String cookies(List<Cookie> cs) {
        List<String> l = new ArrayList<>();
        for (Cookie c : cs) l.add(c.name() + "=" + c.value() + ";" + c.domain() + ";" + c.path() + ";" + c.expiration().isPresent());
        Collections.sort(l);
        return l.size() + " " + l;
    }

    static String items(List<OrganizerItem> l) {
        List<String> u = new ArrayList<>();
        for (OrganizerItem i : l) u.add(i.id() + " " + i.status() + " " + i.request().url() + " " + (i.response() == null ? "-" : String.valueOf(i.response().statusCode())));
        return l.size() + " " + u;
    }

    /** The top-level keys of an exported options document, not its values
     *  (they depend on the machine's Burp home). */
    static String head(String json) {
        if (json == null) return "null";
        List<String> keys = new ArrayList<>();
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("(?m)^ {4}\"([a-z_]+)\":").matcher(json);
        while (m.find()) keys.add(m.group(1));
        return json.length() > 0 ? "doc " + keys : "empty";
    }

    static void pause() { try { Thread.sleep(1500); } catch (InterruptedException e) { Thread.currentThread().interrupt(); } }

    static String imp(Object r) {
        if (r == null) return "null";
        try {
            Object st = r.getClass().getMethod("status").invoke(r);
            Object er = r.getClass().getMethod("importErrors").invoke(r);
            return st + " " + er;
        } catch (ReflectiveOperationException e) { return "reflect " + e; }
    }

    static final String BCHECK = "metadata:\n    language: v2-beta\n    name: \"Corpus check\"\n    description: \"corpus\"\n    author: \"corpus\"\n\ngiven response then\n    if {latest.response} matches \"zzz-never-zzz\" then\n        report issue:\n            severity: info\n            confidence: certain\n            detail: \"d\"\n    end if\n";

    public static List<String> run(MontoyaApi api) {
        out = new ArrayList<>();
        HttpRequest hello = HttpRequest.httpRequestFromUrl(B + "/hello");
        t("send.hello", () -> rrs(api.http().sendRequest(hello)));
        t("send.echo.post", () -> rrs(api.http().sendRequest(HttpRequest.httpRequestFromUrl(B + "/echo?a=1").withMethod("POST").withBody("x=2"))));
        t("send.redir", () -> rrs(api.http().sendRequest(HttpRequest.httpRequestFromUrl(B + "/redir"))));
        t("send.404", () -> rrs(api.http().sendRequest(HttpRequest.httpRequestFromUrl(B + "/missing"))));
        t("send.http1", () -> rrs(api.http().sendRequest(hello, HttpMode.HTTP_1)));
        t("send.auto", () -> rrs(api.http().sendRequest(hello, HttpMode.AUTO)));
        t("send.closed", () -> rrs(api.http().sendRequest(HttpRequest.httpRequestFromUrl("http://127.0.0.1:1/x"))));
        t("send.noservice", () -> rrs(api.http().sendRequest(HttpRequest.httpRequest("GET / HTTP/1.1\r\nHost: 127.0.0.1:18777\r\n\r\n"))));
        t("send.null", () -> rrs(api.http().sendRequest(null)));
        t("send.nullmode", () -> rrs(api.http().sendRequest(hello, (HttpMode) null)));
        t("sends.two", () -> { List<String> l = new ArrayList<>(); for (HttpRequestResponse x : api.http().sendRequests(List.of(hello, HttpRequest.httpRequestFromUrl(B + "/missing")))) l.add(rrs(x)); return l; });
        t("sends.empty", () -> api.http().sendRequests(List.of()).size());
        t("sends.null", () -> api.http().sendRequests(null));
        // cookie jar
        t("jar.after", () -> cookies(api.http().cookieJar().cookies()));
        t("send.cookie2", () -> rrs(api.http().sendRequest(HttpRequest.httpRequestFromUrl(B + "/cookie2"))));
        t("jar.after2", () -> cookies(api.http().cookieJar().cookies()));
        run("jar.set", () -> api.http().cookieJar().setCookie("k", "v", "127.0.0.1", "/", null));
        run("jar.set.dup", () -> api.http().cookieJar().setCookie("k", "v2", "127.0.0.1", "/", null));
        t("jar.set.after", () -> cookies(api.http().cookieJar().cookies()));
        run("jar.set.null", () -> api.http().cookieJar().setCookie(null, "v", "127.0.0.1", "/", null));
        t("send.withjar", () -> rrs(api.http().sendRequest(HttpRequest.httpRequestFromUrl(B + "/echo"))));
        // organizer
        t("org.0", () -> items(api.organizer().items()));
        run("org.send.req", () -> api.organizer().sendToOrganizer(hello));
        run("org.send.rr", () -> api.organizer().sendToOrganizer(HttpRequestResponse.httpRequestResponse(HttpRequest.httpRequestFromUrl(B + "/echo"), HttpResponse.httpResponse("HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n"))));
        run("org.send.nullreq", () -> api.organizer().sendToOrganizer((HttpRequest) null));
        run("org.send.nullrr", () -> api.organizer().sendToOrganizer((HttpRequestResponse) null));
        pause();
        t("org.1", () -> items(api.organizer().items()));
        t("org.filter.new", () -> items(api.organizer().items(i -> i.status() == OrganizerItemStatus.NEW)));
        t("org.filter.null", () -> items(api.organizer().items(null)));
        t("org.status", () -> { List<String> l = new ArrayList<>(); for (OrganizerItemStatus s : OrganizerItemStatus.values()) l.add(s + "=" + s.displayName()); return l; });
        // bambda and bcheck import
        t("bambda.empty", () -> imp(api.bambda().importBambda("")));
        t("bambda.null", () -> imp(api.bambda().importBambda(null)));
        t("bambda.junk", () -> imp(api.bambda().importBambda("this is not a bambda")));
        t("bcheck.ok", () -> imp(api.scanner().bChecks().importBCheck(BCHECK)));
        t("bcheck.ok.enabled", () -> imp(api.scanner().bChecks().importBCheck(BCHECK.replace("Corpus check", "Corpus check 2"), true)));
        t("bcheck.junk", () -> imp(api.scanner().bChecks().importBCheck("nonsense")));
        t("bcheck.empty", () -> imp(api.scanner().bChecks().importBCheck("")));
        t("bcheck.null", () -> imp(api.scanner().bChecks().importBCheck(null)));
        // burp suite and project
        t("bs.version", () -> { Version v = api.burpSuite().version(); return v.name() + "|" + v.major() + "|" + v.minor() + "|" + v.build() + "|" + v.edition() + "|" + v.buildNumber(); });
        t("project.name", () -> api.project().name());
        t("project.id.shape", () -> { String id = api.project().id(); return id == null ? "null" : id.length() + " " + id.matches("[a-z0-9]+"); });
        t("project.id.stable", () -> api.project().id().equals(api.project().id()));
        t("bs.export.user.none", () -> head(api.burpSuite().exportUserOptionsAsJson("no.such.path")));
        t("bs.export.project.none", () -> head(api.burpSuite().exportProjectOptionsAsJson("no.such.path")));
        t("bs.export.user.api", () -> api.burpSuite().exportUserOptionsAsJson("user_options.misc.api"));
        t("bs.export.project.ws", () -> api.burpSuite().exportProjectOptionsAsJson("proxy.intercept_web_sockets_messages"));
        t("bs.export.project.two", () -> api.burpSuite().exportProjectOptionsAsJson("proxy.intercept_web_sockets_messages", "repeater.follow_redirections"));
        t("bs.export.project.null", () -> head(api.burpSuite().exportProjectOptionsAsJson((String[]) null)));
        t("bs.export.project.empty", () -> head(api.burpSuite().exportProjectOptionsAsJson()));
        run("bs.import.project.bad", () -> api.burpSuite().importProjectOptionsFromJson("not json"));
        run("bs.import.user.bad", () -> api.burpSuite().importUserOptionsFromJson("not json"));
        run("bs.import.project.null", () -> api.burpSuite().importProjectOptionsFromJson(null));
        out.add("rt.done = ok");
        return out;
    }
}
