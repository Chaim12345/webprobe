// Montoya value objects of the remaining factory groups against Burp
// 2026.7.1 (#635): runs the golden corpus (qa/burp-captures-2026-12-09/
// montoya-misc/MiscCorpus.java, kept identical below) and logs one
// "mcorpus" line per result. Compiled by the ext_host tests.

import burp.api.montoya.ai.chat.*;
import burp.api.montoya.collaborator.*;
import burp.api.montoya.core.*;
import burp.api.montoya.http.*;
import burp.api.montoya.http.execution.*;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.sessions.ActionResult;
import burp.api.montoya.intruder.*;
import burp.api.montoya.scanner.*;
import burp.api.montoya.ui.Selection;
import burp.api.montoya.ui.hotkey.HotKey;
import burp.api.montoya.ui.menu.*;
import java.lang.reflect.Method;
import java.time.Duration;
import java.util.*;
import java.util.function.Supplier;
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

public class MiscCorpusExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Misc corpus");
        for (String l : MiscCorpus.run()) api.logging().logToError("mcorpus " + l);
        api.logging().logToError("mcorpus end");
    }
}

/** Montoya value-object corpus for the remaining factory groups (AI messages
 *  and prompt options, request and engine options, resource pools, sourced
 *  requests, session action results, payload processing results, menus,
 *  hot keys, selections, crawl and audit configurations, audit results,
 *  Collaborator filters and secret keys). Objects are printed through their
 *  API interfaces' getters only. Run against Burp's own classes and through
 *  WebProbe's bridge; the outputs must match line for line. */
final class MiscCorpus {
    static List<String> out;
    static final Set<String> SKIP = Set.of("copyToTempFile", "toString", "hashCode", "uiComponent", "getClass");

    static List<Method> getters(Object o) {
        TreeMap<String, Method> m = new TreeMap<>();
        Deque<Class<?>> q = new ArrayDeque<>();
        for (Class<?> c = o.getClass(); c != null; c = c.getSuperclass()) q.addAll(Arrays.asList(c.getInterfaces()));
        Set<Class<?>> seen = new HashSet<>();
        while (!q.isEmpty()) {
            Class<?> i = q.poll();
            if (!seen.add(i)) continue;
            q.addAll(Arrays.asList(i.getInterfaces()));
            if (!i.getName().startsWith("burp.api.montoya.")) continue;
            for (Method x : i.getMethods())
                if (x.getParameterCount() == 0 && !java.lang.reflect.Modifier.isStatic(x.getModifiers()) && x.getReturnType() != void.class && !SKIP.contains(x.getName()) && !x.getName().startsWith("with") && x.getDeclaringClass().getName().startsWith("burp.api.montoya."))
                    m.putIfAbsent(x.getName(), x);
        }
        return new ArrayList<>(m.values());
    }

    static String fmt(Object v, int depth) {
        if (v == null) return "null";
        if (v instanceof String s) return '"' + s + '"';
        if (v instanceof ByteArray b) return "BA:" + b;
        if (v instanceof Range r) return "R" + r.startIndexInclusive() + "-" + r.endIndexExclusive();
        if (v instanceof Enum<?> e) return e.name();
        if (v instanceof Number || v instanceof Boolean || v instanceof Duration) return v.toString();
        if (v instanceof HttpRequest q) { String s = q.toString(); int i = s.indexOf("\r\n"); return "REQ:" + (i < 0 ? s : s.substring(0, i)); }
        if (v instanceof Collection<?> c) { StringBuilder b = new StringBuilder("["); for (Object x : c) { if (b.length() > 1) b.append(", "); b.append(fmt(x, depth)); } return b.append(']').toString(); }
        if (depth > 1) return "obj";
        List<Method> g = getters(v);
        if (g.isEmpty()) return "obj";
        StringBuilder b = new StringBuilder("{");
        for (Method x : g) {
            if (b.length() > 1) b.append(' ');
            b.append(x.getName()).append('=');
            try { b.append(fmt(x.invoke(v), depth + 1)); }
            catch (java.lang.reflect.InvocationTargetException e) { b.append("!").append(e.getCause().getClass().getSimpleName()).append(':').append(e.getCause().getMessage()); }
            catch (Exception e) { b.append("!").append(e); }
        }
        return b.append('}').toString();
    }

    static void t(String name, Supplier<Object> f) {
        String r;
        try { r = fmt(f.get(), 0); }
        catch (Throwable e) { r = e.getClass().getName() + ": " + e.getMessage(); }
        out.add("mc." + name + " = " + r);
    }

    public static List<String> run() {
        out = new ArrayList<>();
        HttpRequest q = HttpRequest.httpRequest(HttpService.httpService("e.test", 80, false), "GET /q HTTP/1.1\r\nHost: e.test\r\n\r\n");
        // AI
        t("ai.system", () -> Message.systemMessage("s"));
        t("ai.user", () -> Message.userMessage("u"));
        t("ai.assistant", () -> Message.assistantMessage("a"));
        t("ai.user.null", () -> Message.userMessage(null));
        t("ai.user.empty", () -> Message.userMessage(""));
        t("ai.prompt", () -> PromptOptions.promptOptions());
        t("ai.prompt.temp", () -> PromptOptions.promptOptions().withTemperature(0.5));
        t("ai.prompt.neg", () -> PromptOptions.promptOptions().withTemperature(-1));
        t("ai.prompt.big", () -> PromptOptions.promptOptions().withTemperature(2.5));
        t("ai.prompt.nan", () -> PromptOptions.promptOptions().withTemperature(Double.NaN));
        // request options
        t("ro", () -> RequestOptions.requestOptions());
        t("ro.mode", () -> RequestOptions.requestOptions().withHttpMode(HttpMode.HTTP_2));
        t("ro.mode.null", () -> RequestOptions.requestOptions().withHttpMode(null));
        t("ro.conn", () -> RequestOptions.requestOptions().withConnectionId("c1"));
        t("ro.conn.null", () -> RequestOptions.requestOptions().withConnectionId(null));
        t("ro.tls", () -> RequestOptions.requestOptions().withUpstreamTLSVerification());
        t("ro.redir", () -> RequestOptions.requestOptions().withRedirectionMode(RedirectionMode.ALWAYS));
        t("ro.redir.null", () -> RequestOptions.requestOptions().withRedirectionMode(null));
        t("ro.sni", () -> RequestOptions.requestOptions().withServerNameIndicator("sni.test"));
        t("ro.sni.null", () -> RequestOptions.requestOptions().withServerNameIndicator(null));
        t("ro.timeout", () -> RequestOptions.requestOptions().withResponseTimeout(1000));
        t("ro.timeout.neg", () -> RequestOptions.requestOptions().withResponseTimeout(-1));
        t("ro.timeout.zero", () -> RequestOptions.requestOptions().withResponseTimeout(0));
        // engine options and resource pools
        t("reo", () -> RequestEngineOptions.requestEngineOptions());
        t("reo.name", () -> RequestEngineOptions.requestEngineOptions().withName("n"));
        t("reo.name.null", () -> RequestEngineOptions.requestEngineOptions().withName(null));
        t("reo.pool", () -> RequestEngineOptions.requestEngineOptions().withResourcePool(ResourcePool.resourcePool()));
        t("reo.pool.null", () -> RequestEngineOptions.requestEngineOptions().withResourcePool(null));
        t("rp", () -> ResourcePool.resourcePool());
        t("rp.default", () -> ResourcePool.defaultResourcePool());
        t("rp.existing", () -> ResourcePool.existingResourcePool("pool"));
        t("rp.existing.null", () -> ResourcePool.existingResourcePool(null));
        t("rp.existing.empty", () -> ResourcePool.existingResourcePool(""));
        t("rp.limit", () -> ResourcePool.resourcePool().withConcurrentRequestLimit(5));
        t("rp.limit.zero", () -> ResourcePool.resourcePool().withConcurrentRequestLimit(0));
        t("rp.limit.neg", () -> ResourcePool.resourcePool().withConcurrentRequestLimit(-1));
        t("rp.throttle", () -> ResourcePool.resourcePool().withThrottle(Duration.ofMillis(250)));
        t("rp.throttle.null", () -> ResourcePool.resourcePool().withThrottle(null));
        t("rp.throttle.neg", () -> ResourcePool.resourcePool().withThrottle(Duration.ofMillis(-5)));
        t("rp.retries", () -> ResourcePool.resourcePool().withMaxRetries(3));
        t("rp.retries.neg", () -> ResourcePool.resourcePool().withMaxRetries(-1));
        t("rp.default.limit", () -> ResourcePool.defaultResourcePool().withConcurrentRequestLimit(2));
        t("rp.existing.limit", () -> ResourcePool.existingResourcePool("pool").withConcurrentRequestLimit(2));
        // sourced requests, session action results
        t("sr", () -> SourcedRequest.sourcedRequest(q));
        t("sr.label", () -> SourcedRequest.sourcedRequest(q, "lbl"));
        t("sr.null", () -> SourcedRequest.sourcedRequest(null));
        t("sr.label.null", () -> SourcedRequest.sourcedRequest(q, null));
        t("ar", () -> ActionResult.actionResult(q));
        t("ar.ann", () -> ActionResult.actionResult(q, Annotations.annotations("n", HighlightColor.BLUE)));
        t("ar.null", () -> ActionResult.actionResult(null));
        t("ar.ann.null", () -> ActionResult.actionResult(q, null));
        // payload processing
        t("pp.use", () -> PayloadProcessingResult.usePayload(ByteArray.byteArray("p")));
        t("pp.use.null", () -> PayloadProcessingResult.usePayload(null));
        t("pp.skip", () -> PayloadProcessingResult.skipPayload());
        t("pp.full", () -> PayloadProcessingResult.payloadProcessingResult(ByteArray.byteArray("x"), PayloadProcessingAction.SKIP_PAYLOAD));
        t("pp.full.nulls", () -> PayloadProcessingResult.payloadProcessingResult(null, null));
        // menus and hot keys
        t("menu", () -> Menu.menu("m"));
        t("menu.null", () -> Menu.menu(null));
        t("menu.items", () -> Menu.menu("m").withMenuItems(BasicMenuItem.basicMenuItem("a"), BasicMenuItem.basicMenuItem("b")));
        t("menu.items.list", () -> Menu.menu("m").withMenuItems(List.of(BasicMenuItem.basicMenuItem("c"))));
        t("menu.items.twice", () -> Menu.menu("m").withMenuItems(BasicMenuItem.basicMenuItem("a")).withMenuItems(BasicMenuItem.basicMenuItem("b")));
        t("menu.items.null", () -> Menu.menu("m").withMenuItems((MenuItem[]) null));
        t("menu.caption", () -> Menu.menu("m").withCaption("n"));
        t("menu.mutable", () -> { Menu m = Menu.menu("m"); m.withCaption("changed"); return m.caption(); });
        t("item", () -> BasicMenuItem.basicMenuItem("i"));
        t("item.null", () -> BasicMenuItem.basicMenuItem(null));
        t("item.caption", () -> BasicMenuItem.basicMenuItem("i").withCaption("j"));
        t("item.mutable", () -> { BasicMenuItem i = BasicMenuItem.basicMenuItem("i"); i.withCaption("changed"); return i.caption(); });
        t("item.run.none", () -> { BasicMenuItem.basicMenuItem("i").action(); return "ran"; });
        t("item.run", () -> { int[] n = {0}; BasicMenuItem.basicMenuItem("i").withAction(() -> n[0]++).action(); return n[0]; });
        t("item.run.null", () -> { BasicMenuItem.basicMenuItem("i").withAction(null).action(); return "ran"; });
        t("hotkey", () -> HotKey.hotKey("n", "Ctrl+Shift+X"));
        t("hotkey.null", () -> HotKey.hotKey(null, null));
        t("hotkey.bad", () -> HotKey.hotKey("n", "not a key"));
        // selections
        t("sel.bytes", () -> Selection.selection(ByteArray.byteArray("abc")));
        t("sel.offsets", () -> Selection.selection(1, 3));
        t("sel.both", () -> Selection.selection(ByteArray.byteArray("abc"), 0, 2));
        t("sel.inverted", () -> Selection.selection(3, 1));
        t("sel.neg", () -> Selection.selection(-1, 2));
        t("sel.null", () -> Selection.selection(null));
        // scanner configurations and results
        t("crawl", () -> CrawlConfiguration.crawlConfiguration("http://a.test/", "https://b.test/x"));
        t("crawl.none", () -> CrawlConfiguration.crawlConfiguration());
        t("crawl.null", () -> CrawlConfiguration.crawlConfiguration((String[]) null));
        t("crawl.bad", () -> CrawlConfiguration.crawlConfiguration("not a url"));
        t("crawl.nullItem", () -> CrawlConfiguration.crawlConfiguration("http://a.test/", null));
        for (BuiltInAuditConfiguration b : BuiltInAuditConfiguration.values()) t("audit." + b.name(), () -> AuditConfiguration.auditConfiguration(b));
        t("audit.null", () -> AuditConfiguration.auditConfiguration(null));
        t("ares.none", () -> AuditResult.auditResult());
        t("ares.list.empty", () -> AuditResult.auditResult(List.of()));
        t("ares.null.list", () -> AuditResult.auditResult((List<burp.api.montoya.scanner.audit.issues.AuditIssue>) null));
        t("ares.null.array", () -> AuditResult.auditResult((burp.api.montoya.scanner.audit.issues.AuditIssue[]) null));
        // Collaborator
        t("filter.id", () -> InteractionFilter.interactionIdFilter("abc"));
        t("filter.id.null", () -> InteractionFilter.interactionIdFilter(null));
        t("filter.payload", () -> InteractionFilter.interactionPayloadFilter("xyz"));
        t("filter.payload.null", () -> InteractionFilter.interactionPayloadFilter(null));
        // SecretKey needs Burp's Collaborator runtime, absent headless: not covered.
        out.add("mc.done");
        return out;
    }
}
