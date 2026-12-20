// Montoya handler action results against Burp 2026.7.1 (#635): runs the
// golden corpus (qa/burp-captures-2026-12-09/montoya-actions/
// ActionsCorpus.java, kept identical below) and logs one "acorpus" line per
// result. Compiled by the ext_host tests.

import burp.api.montoya.core.Annotations;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.handler.*;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.proxy.http.*;
import burp.api.montoya.proxy.websocket.*;
import burp.api.montoya.websocket.*;
import java.util.*;
import java.util.function.Supplier;
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

public class ActionsCorpusExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Actions corpus");
        for (String l : ActionsCorpus.run()) api.logging().logToError("acorpus " + l);
        api.logging().logToError("acorpus end");
    }
}

/** Montoya handler action results corpus (proxy HTTP and WebSocket actions,
 *  HTTP handler actions, WebSocket handler actions): each line is a call and
 *  what the action holds, or the exception it threw. Run against Burp's own
 *  classes and through WebProbe's bridge; the outputs must match. */
final class ActionsCorpus {
    static List<String> out;

    static String first(Object m) {
        if (m == null) return "null";
        String s = m instanceof HttpRequest q ? q.toString() : m instanceof HttpResponse r ? r.toString() : String.valueOf(m);
        int i = s.indexOf("\r\n");
        return i < 0 ? s : s.substring(0, i);
    }

    static String ann(Annotations a) {
        return a == null ? "null" : "ann(" + a.notes() + "|" + a.highlightColor() + ")";
    }

    static Object get(Object o, String m) {
        try {
            for (var x : o.getClass().getMethods()) if (x.getName().equals(m) && x.getParameterCount() == 0) { x.setAccessible(true); return x.invoke(o); }
        } catch (java.lang.reflect.InvocationTargetException e) {
            return "throws " + e.getCause();
        } catch (Exception e) {
            return "throws " + e;
        }
        return "n/a";
    }

    static String show(Object v) {
        if (v == null) return "null";
        StringBuilder b = new StringBuilder();
        for (String m : new String[] { "action", "request", "response", "annotations", "payload" }) {
            Object x = get(v, m);
            if ("n/a".equals(x)) continue;
            b.append(m).append('=');
            if (x instanceof Annotations a) b.append(ann(a));
            else if (x instanceof HttpRequest || x instanceof HttpResponse) b.append(first(x));
            else if (x instanceof ByteArray ba) b.append("BA:").append(ba);
            else b.append(x);
            b.append(' ');
        }
        return b.toString().trim();
    }

    static void t(String name, Supplier<Object> f) {
        String r;
        try {
            r = show(f.get());
        } catch (Throwable e) {
            r = e.getClass().getName() + ": " + e.getMessage();
        }
        out.add("ac." + name + " = " + r);
    }

    public static List<String> run() {
        out = new ArrayList<>();
        HttpRequest q = HttpRequest.httpRequest(HttpService.httpService("e.test", 80, false), "GET /q HTTP/1.1\r\nHost: e.test\r\n\r\n");
        HttpResponse s = HttpResponse.httpResponse("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        Annotations a = Annotations.annotations("note", HighlightColor.RED);
        // proxy request received
        t("prr.continue", () -> ProxyRequestReceivedAction.continueWith(q));
        t("prr.continue.ann", () -> ProxyRequestReceivedAction.continueWith(q, a));
        t("prr.intercept", () -> ProxyRequestReceivedAction.intercept(q));
        t("prr.intercept.ann", () -> ProxyRequestReceivedAction.intercept(q, a));
        t("prr.dni", () -> ProxyRequestReceivedAction.doNotIntercept(q));
        t("prr.dni.ann", () -> ProxyRequestReceivedAction.doNotIntercept(q, a));
        t("prr.drop", () -> ProxyRequestReceivedAction.drop());
        t("prr.full", () -> ProxyRequestReceivedAction.proxyRequestReceivedAction(q, a, burp.api.montoya.proxy.MessageReceivedAction.DROP));
        t("prr.nullReq", () -> ProxyRequestReceivedAction.continueWith(null));
        t("prr.nullAnn", () -> ProxyRequestReceivedAction.continueWith(q, null));
        t("prr.full.nulls", () -> ProxyRequestReceivedAction.proxyRequestReceivedAction(null, null, null));
        // proxy request to be sent
        t("pts.continue", () -> ProxyRequestToBeSentAction.continueWith(q));
        t("pts.continue.ann", () -> ProxyRequestToBeSentAction.continueWith(q, a));
        t("pts.drop", () -> ProxyRequestToBeSentAction.drop());
        // proxy response received / to be returned
        t("prs.continue", () -> ProxyResponseReceivedAction.continueWith(s));
        t("prs.continue.ann", () -> ProxyResponseReceivedAction.continueWith(s, a));
        t("prs.intercept", () -> ProxyResponseReceivedAction.intercept(s));
        t("prs.dni", () -> ProxyResponseReceivedAction.doNotIntercept(s));
        t("prs.drop", () -> ProxyResponseReceivedAction.drop());
        t("prs.nullResp", () -> ProxyResponseReceivedAction.continueWith(null));
        t("prt.continue", () -> ProxyResponseToBeSentAction.continueWith(s));
        t("prt.continue.ann", () -> ProxyResponseToBeSentAction.continueWith(s, a));
        t("prt.drop", () -> ProxyResponseToBeSentAction.drop());
        t("prt.full", () -> ProxyResponseToBeSentAction.proxyResponseToReturnAction(s, a, burp.api.montoya.proxy.MessageToBeSentAction.DROP));
        // http handler
        t("rtb.continue", () -> RequestToBeSentAction.continueWith(q));
        t("rtb.continue.ann", () -> RequestToBeSentAction.continueWith(q, a));
        t("rtb.drop", () -> RequestToBeSentAction.drop());
        t("rtb.drop.ann", () -> RequestToBeSentAction.drop(a));
        t("rtb.spoof", () -> RequestToBeSentAction.spoof(s));
        t("rtb.spoof.ann", () -> RequestToBeSentAction.spoof(s, a));
        t("rtb.nullReq", () -> RequestToBeSentAction.continueWith(null));
        t("rtb.nullAnn", () -> RequestToBeSentAction.continueWith(q, null));
        t("rr.continue", () -> ResponseReceivedAction.continueWith(s));
        t("rr.continue.ann", () -> ResponseReceivedAction.continueWith(s, a));
        t("rr.nullResp", () -> ResponseReceivedAction.continueWith(null));
        // proxy websocket
        t("pwt.continue", () -> TextMessageReceivedAction.continueWith("hi"));
        t("pwt.intercept", () -> TextMessageReceivedAction.intercept("hi"));
        t("pwt.dni", () -> TextMessageReceivedAction.doNotIntercept("hi"));
        t("pwt.drop", () -> TextMessageReceivedAction.drop());
        t("pwt.null", () -> TextMessageReceivedAction.continueWith((String) null));
        t("pwts.continue", () -> TextMessageToBeSentAction.continueWith("hi"));
        t("pwts.drop", () -> TextMessageToBeSentAction.drop());
        t("pwb.continue", () -> BinaryMessageReceivedAction.continueWith(ByteArray.byteArray("b")));
        t("pwb.intercept", () -> BinaryMessageReceivedAction.intercept(ByteArray.byteArray("b")));
        t("pwb.drop", () -> BinaryMessageReceivedAction.drop());
        t("pwbs.continue", () -> BinaryMessageToBeSentAction.continueWith(ByteArray.byteArray("b")));
        t("pwbs.drop", () -> BinaryMessageToBeSentAction.drop());
        // websocket handler
        t("wt.continue", () -> TextMessageAction.continueWith("hi"));
        t("wt.drop", () -> TextMessageAction.drop());
        t("wt.full", () -> TextMessageAction.textMessageAction("x", MessageAction.DROP));
        t("wt.full.nulls", () -> TextMessageAction.textMessageAction(null, null));
        t("wb.continue", () -> BinaryMessageAction.continueWith(ByteArray.byteArray("b")));
        t("wb.drop", () -> BinaryMessageAction.drop());
        t("wb.full", () -> BinaryMessageAction.binaryMessageAction(ByteArray.byteArray("y"), MessageAction.CONTINUE));
        t("wb.null", () -> BinaryMessageAction.continueWith((ByteArray) null));
        out.add("ac.done");
        return out;
    }
}
