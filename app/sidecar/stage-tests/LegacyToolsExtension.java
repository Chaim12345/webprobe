// The old API's calls into WebProbe's tools and lists (#633): the send-to
// calls, Proxy history, the site map, scan issues, a report, the cookie jar,
// the intercept switch, markers and project options. Dual entry, compiled
// against the user-supplied Burp jar; no legacy interface source is committed.

import burp.IBurpExtender;
import burp.IBurpExtenderCallbacks;
import burp.ICookie;
import burp.IHttpRequestResponse;
import burp.IHttpRequestResponseWithMarkers;
import burp.IHttpService;
import burp.IScanIssue;
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

import java.io.File;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.Date;
import java.util.List;

public class LegacyToolsExtension implements BurpExtension, IBurpExtender {
    interface Step { Object run() throws Exception; }

    private static void say(IBurpExtenderCallbacks cb, String name, Step s) {
        Object said;
        try { said = s.run(); } catch (Throwable t) { said = "failed: " + t; }
        cb.printOutput(name + ": " + said);
    }

    private static String line(byte[] message) {
        return message == null ? "none" : new String(message, StandardCharsets.ISO_8859_1).split("\r\n")[0];
    }

    private static ICookie cookie(String domain, String name, String value) {
        return new ICookie() {
            public String getDomain() { return domain; }
            public String getPath() { return "/"; }
            public Date getExpiration() { return new Date(4_000_000_000_000L); }
            public String getName() { return name; }
            public String getValue() { return value; }
        };
    }

    private static String jar(IBurpExtenderCallbacks cb) {
        StringBuilder s = new StringBuilder();
        for (ICookie c : cb.getCookieJarContents())
            s.append(c.getDomain()).append(c.getPath()).append(' ').append(c.getName()).append('=').append(c.getValue())
             .append(' ').append(c.getExpiration() == null ? "session" : c.getExpiration().getTime()).append(';');
        return s.toString();
    }

    @Override
    public void registerExtenderCallbacks(IBurpExtenderCallbacks cb) {
        cb.setExtensionName("Legacy tools");
        byte[] req = "GET /send?a=1 HTTP/1.1\r\nHost: old.test\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1);
        say(cb, "repeater", () -> { cb.sendToRepeater("old.test", 8443, true, req, "Old tab"); return "sent"; });
        say(cb, "intruder", () -> { cb.sendToIntruder("old.test", 8443, true, req); return "sent"; });
        say(cb, "positions", () -> { cb.sendToIntruder("old.test", 80, false, req, List.of(new int[] { 12, 13 })); return "sent"; });
        say(cb, "comparer", () -> { cb.sendToComparer(new byte[] { 1, (byte) 0xff }); return "sent"; });
        say(cb, "history", () -> {
            IHttpRequestResponse[] all = cb.getProxyHistory();
            all[0].setComment("seen by the old API");
            all[0].setHighlight("red");
            return all.length + " " + line(all[0].getRequest()) + " | " + line(all[0].getResponse()) + " | " + all[0].getHttpService().getHost()
                    + ":" + all[0].getHttpService().getPort() + " " + all[0].getComment() + " " + all[0].getHighlight();
        });
        say(cb, "add to site map", () -> {
            IHttpRequestResponse[] all = cb.getProxyHistory();
            all[0].setRequest("GET /added HTTP/1.1\r\nHost: seen.test\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
            cb.addToSiteMap(all[0]);
            return "added";
        });
        say(cb, "site map", () -> cb.getSiteMap(null).length + " " + cb.getSiteMap("http://seen.test/add").length + " "
                + cb.getSiteMap("http://seen.test:80/").length + " " + cb.getSiteMap("http://seen.test:81/").length + " " + cb.getSiteMap("HTTP://seen.test/").length);
        say(cb, "issues", () -> {
            IScanIssue[] some = cb.getScanIssues("https://issue.test:8443/p");
            File report = File.createTempFile("wp-legacy", ".xml");
            cb.generateScanReport("xml", some, report);
            String text = Files.readString(report.toPath());
            report.delete();
            return cb.getScanIssues(null).length + " " + some.length + " " + cb.getScanIssues("https://issue.test/").length + " " + some[0].getIssueName()
                    + " " + some[0].getSeverity() + " " + (some[0].getIssueType() != 0) + " report " + text.contains("Listed issue");
        });
        say(cb, "cookies", () -> {
            cb.updateCookieJar(cookie("old.test", "sid", "1"));
            String first = jar(cb);
            cb.updateCookieJar(cookie("old.test", "sid", "2"));
            String second = jar(cb);
            cb.updateCookieJar(cookie("old.test", "sid", null));
            return first + " then " + second + " then [" + jar(cb) + "]";
        });
        say(cb, "intercept", () -> { cb.setProxyInterceptionEnabled(true); return "on"; });
        say(cb, "markers", () -> {
            IHttpRequestResponseWithMarkers m = cb.applyMarkers(cb.getProxyHistory()[0], List.of(new int[] { 1, 2 }), null);
            return line(m.getRequest()) + " " + m.getRequestMarkers().get(0)[1] + " " + m.getResponseMarkers().size();
        });
        say(cb, "marked issue", () -> {
            IHttpRequestResponse seen = cb.getProxyHistory()[0];
            // A point that cannot tell its payload's offsets answers null.
            cb.addScanIssue(new MarkedIssue(cb.applyMarkers(seen, Arrays.asList(new int[] { 4, 9 }, null), scripted())));
            IHttpRequestResponse back = cb.getScanIssues("http://marked.test/")[0].getHttpMessages()[0];
            IHttpRequestResponseWithMarkers m = (IHttpRequestResponseWithMarkers) back;
            StringBuilder s = new StringBuilder();
            for (int[] p : m.getRequestMarkers()) s.append(p[0]).append('-').append(p[1]).append(' ');
            for (int[] p : m.getResponseMarkers()) s.append(p[0]).append('-').append(p[1]).append(' ');
            return s.append("end").toString();
        });
        say(cb, "config", () -> {
            cb.loadConfigFromJson("{\"project_options\":{\"misc\":{\"new_tasks_paused\":true}}}");
            return cb.saveConfigAsJson("project_options.misc.new_tasks_paused").replaceAll("\\s", "") + " "
                    + cb.saveConfigAsJson("project_options.connections.timeouts.normal_timeout").replaceAll("\\s", "");
        });
        // Nobody listens on port 1: no answer reads as no bytes. By name,
        // because older jars have no HTTP/2 call.
        say(cb, "http2", () -> {
            for (java.lang.reflect.Method m : IBurpExtenderCallbacks.class.getMethods()) {
                if (!m.getName().equals("makeHttp2Request") || m.getParameterCount() != 4) continue;
                Object helpers = cb.getHelpers();
                java.lang.reflect.Method header = helpers.getClass().getMethod("buildHeader", String.class, String.class);
                return ((byte[]) m.invoke(cb, cb.getHelpers().buildHttpService("127.0.0.1", 1, true),
                        List.of(header.invoke(helpers, ":method", "GET"), header.invoke(helpers, ":path", "/")), new byte[0], true)).length;
            }
            return 0;
        });
        cb.printOutput("tools done");
    }

    /** Pairs as a Python or Ruby script may hand them over: its own array of
     *  longs, a list of numbers, and None. */
    @SuppressWarnings("unchecked")
    private static List<int[]> scripted() {
        return (List<int[]>) (List<?>) Arrays.asList(new long[] { 9, 12 }, null, List.of(38, java.math.BigInteger.valueOf(40)));
    }

    private record MarkedIssue(IHttpRequestResponse message) implements IScanIssue {
        public URL getUrl() { try { return new URL("http://marked.test/m"); } catch (Exception e) { throw new RuntimeException(e); } }
        public String getIssueName() { return "Marked issue"; }
        public int getIssueType() { return 0x08000000; }
        public String getSeverity() { return "Low"; }
        public String getConfidence() { return "Firm"; }
        public String getIssueBackground() { return null; }
        public String getRemediationBackground() { return null; }
        public String getIssueDetail() { return "marked"; }
        public String getRemediationDetail() { return null; }
        public IHttpRequestResponse[] getHttpMessages() { return new IHttpRequestResponse[] { message }; }
        public IHttpService getHttpService() { return message.getHttpService(); }
        // Newer Burp jars declare these; older ones do not (no @Override).
        public String getProtocol() { return "http"; }
        public String getHost() { return "marked.test"; }
        public int getPort() { return 80; }
    }

    @Override
    public void initialize(MontoyaApi api) {}
}
