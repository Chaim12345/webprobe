// Montoya message editors against Burp 2026.7.1 (#635): runs the golden
// corpus (qa/burp-captures-2026-12-09/montoya-editors/EditorCorpus.java,
// kept identical below but for the class name) and logs it as one
// "edcorpus" message. Compiled by the ext_host tests.
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.ui.Selection;
import burp.api.montoya.ui.editor.*;
import java.awt.Component;
import java.awt.Container;
import java.util.*;
import java.util.function.Supplier;
import javax.swing.SwingUtilities;
import javax.swing.text.JTextComponent;

public class EditorCorpusExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Editor corpus");
        new Thread(() -> {
            List<String> lines;
            try { lines = EditorCorpusRun.run(api); }
            catch (Throwable e) { lines = List.of("FAILED " + e); }
            // One message, lines joined by U+001E: the host keeps only an
            // extension's last 200 output lines.
            api.logging().logToError("edcorpus " + String.join("\u001e", lines));
            api.logging().logToError("edcorpus end");
        }, "editor-corpus").start();
    }
}

/** Montoya message editor corpus (#635): the editors an extension creates
 *  with userInterface().createRawEditor / createHttpRequestEditor /
 *  createHttpResponseEditor / createWebSocketMessageEditor: contents round
 *  trips, the modified flag, caret and selection, options, null arguments,
 *  and the Swing component tree they hand out. Needs a live MontoyaApi with
 *  a UI. Run inside Burp and through WebProbe's bridge; the outputs must
 *  match line for line. */
class EditorCorpusRun {
    static List<String> out;

    static void t(String name, Supplier<Object> f) {
        String r;
        try { Object v = f.get(); r = v == null ? "null" : String.valueOf(v); }
        catch (Throwable e) { r = e.getClass().getName() + ": " + e.getMessage(); }
        out.add("ed." + name + " = " + r.replace("\r", "\\r").replace("\n", "\\n"));
    }

    static void edt(Runnable r) {
        try { SwingUtilities.invokeAndWait(r); } catch (Exception e) { throw new RuntimeException(e); }
    }

    static void settle() {
        edt(() -> {});
        try { Thread.sleep(300); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
        edt(() -> {});
    }

    /** The editor's text area, by Burp's name for it ("syntaxTextArea"). */
    static JTextComponent text(Component c) {
        if (c instanceof JTextComponent t && "syntaxTextArea".equals(c.getName())) return t;
        if (c instanceof Container k) for (Component x : k.getComponents()) { JTextComponent t = text(x); if (t != null) return t; }
        return null;
    }

    /** What extensions look up by name (InQL, #606): a text area named
     *  "syntaxTextArea" inside a component named "messageEditor". The rest
     *  of Burp's tree (tabs, toggles, the GraphQL tab) is built lazily and
     *  depends on timing, so it is not compared. */
    static String names(Component c) {
        List<String> l = new ArrayList<>();
        walk(c, 0, l);
        boolean editor = false, area = false;
        int at = -1;
        for (String s : l) {
            int d = Integer.parseInt(s.substring(0, s.indexOf(':')));
            String n = s.substring(s.indexOf(':') + 1);
            if (n.equals("messageEditor")) { editor = true; at = d; }
            if (n.equals("syntaxTextArea") && editor && d > at) area = true;
        }
        return "messageEditor=" + editor + " syntaxTextArea=" + area;
    }

    static void walk(Component c, int d, List<String> l) {
        if (c.getName() != null) l.add(d + ":" + c.getName());
        if (c instanceof Container k) for (Component x : k.getComponents()) walk(x, d + 1, l);
    }

    /** The component an editor hands out: a JComponent, and its name. */
    static String root(Component c) {
        return "jcomponent=" + (c instanceof javax.swing.JComponent) + " name=" + c.getName();
    }

    static String sel(Optional<Selection> s) {
        if (s == null) return "null";
        if (s.isEmpty()) return "empty";
        Selection x = s.get();
        return x.offsets().startIndexInclusive() + "-" + x.offsets().endIndexExclusive() + " " + x.contents();
    }

    static final String REQ = "POST /p?a=1 HTTP/1.1\r\nHost: 127.0.0.1:18781\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 3\r\n\r\nx=1";
    static final String RESP = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 5\r\n\r\nhello";

    public static List<String> run(MontoyaApi api) {
        out = new ArrayList<>();
        var ui = api.userInterface();
        HttpService svc = HttpService.httpService("127.0.0.1", 18781, false);
        HttpRequest req = HttpRequest.httpRequest(svc, REQ);
        HttpResponse resp = HttpResponse.httpResponse(RESP);

        // Null and empty option arguments.
        t("raw.nullOptions", () -> ui.createRawEditor((EditorOptions[]) null) != null);
        t("raw.nullOption", () -> ui.createRawEditor((EditorOptions) null) != null);

        // Request editor.
        HttpRequestEditor q = ui.createHttpRequestEditor();
        settle();
        t("req.fresh.modified", q::isModified);
        t("req.fresh.caret", q::caretPosition);
        t("req.fresh.selection", () -> sel(q.selection()));
        t("req.fresh.names", () -> names(q.uiComponent()));
        t("req.fresh.root", () -> root(q.uiComponent()));
        q.setRequest(req);
        settle();
        t("req.set.modified", q::isModified);
        t("req.set.request", () -> q.getRequest().toString());
        t("req.set.service", () -> String.valueOf(q.getRequest().httpService()));
        t("req.set.caret", q::caretPosition);
        t("req.set.same", () -> q.getRequest().toByteArray().equals(req.toByteArray()));
        t("req.set.editable", () -> text(q.uiComponent()).isEditable());
        t("req.set.text", () -> text(q.uiComponent()).getText());
        // A user edit, made through the text component.
        edt(() -> { JTextComponent tc = text(q.uiComponent()); tc.setCaretPosition(tc.getDocument().getLength()); tc.replaceSelection("&y=2"); });
        settle();
        t("req.typed.modified", q::isModified);
        t("req.typed.request", () -> q.getRequest().toString());
        t("req.typed.caret", q::caretPosition);
        // Selection made in the text component.
        edt(() -> { JTextComponent tc = text(q.uiComponent()); tc.select(0, 4); });
        settle();
        t("req.selected", () -> sel(q.selection()));
        t("req.setCaret.5", () -> { q.setCaretPosition(5); settle(); return q.caretPosition(); });
        t("req.setCaret.minus1", () -> { q.setCaretPosition(-1); settle(); return q.caretPosition(); });
        t("req.setCaret.huge", () -> { q.setCaretPosition(100000); settle(); return q.caretPosition(); });
        t("req.setSearch", () -> { q.setSearchExpression("Host"); settle(); return "ok"; });
        t("req.setSearch.null", () -> { q.setSearchExpression(null); settle(); return "ok"; });
        t("req.reset.modified", () -> { q.setRequest(req); settle(); return q.isModified(); });
        t("req.setNull", () -> { q.setRequest(null); settle(); return q.getRequest() == null ? "null" : "[" + q.getRequest() + "]"; });
        t("req.setNull.modified", q::isModified);
        HttpRequest noSvc = HttpRequest.httpRequest("GET / HTTP/1.1\r\nHost: example.test\r\n\r\n");
        t("req.noService", () -> { q.setRequest(noSvc); settle(); return q.getRequest().httpService(); });

        // Read-only request editor.
        HttpRequestEditor ro = ui.createHttpRequestEditor(EditorOptions.READ_ONLY);
        ro.setRequest(req);
        settle();
        t("ro.editable", () -> text(ro.uiComponent()).isEditable());
        t("ro.modified", ro::isModified);
        t("ro.names", () -> names(ro.uiComponent()));
        t("ro.root", () -> root(ro.uiComponent()));

        // Response editor.
        HttpResponseEditor s = ui.createHttpResponseEditor();
        settle();
        t("resp.fresh.modified", s::isModified);
        s.setResponse(resp);
        settle();
        t("resp.set.response", () -> s.getResponse().toString());
        t("resp.set.modified", s::isModified);
        t("resp.set.status", () -> s.getResponse().statusCode());
        t("resp.setNull", () -> { s.setResponse(null); settle(); return s.getResponse() == null ? "null" : "[" + s.getResponse() + "]"; });
        t("resp.names", () -> names(s.uiComponent()));
        t("resp.root", () -> root(s.uiComponent()));

        // Raw editor.
        RawEditor r = ui.createRawEditor();
        settle();
        t("raw.fresh.contents", () -> "[" + r.getContents() + "] len=" + r.getContents().length());
        t("raw.fresh.modified", r::isModified);
        r.setContents(ByteArray.byteArray("abc\r\ndef"));
        settle();
        t("raw.set.contents", () -> r.getContents().toString());
        t("raw.set.modified", r::isModified);
        t("raw.set.caret", r::caretPosition);
        edt(() -> { JTextComponent tc = text(r.uiComponent()); tc.setCaretPosition(0); tc.replaceSelection("X"); });
        settle();
        t("raw.typed.contents", () -> r.getContents().toString());
        t("raw.typed.modified", r::isModified);
        t("raw.setEditable.false", () -> { r.setEditable(false); settle(); return text(r.uiComponent()).isEditable(); });
        t("raw.setEditable.true", () -> { r.setEditable(true); settle(); return text(r.uiComponent()).isEditable(); });
        t("raw.setNull", () -> { r.setContents(null); settle(); return "[" + r.getContents() + "]"; });
        t("raw.binary", () -> { r.setContents(ByteArray.byteArray(new byte[] { 0, 1, (byte) 0xff, 'a' })); settle(); byte[] b = r.getContents().getBytes(); StringBuilder x = new StringBuilder(); for (byte y : b) x.append(y & 0xff).append(' '); return x.toString().trim(); });
        t("raw.names", () -> names(r.uiComponent()));
        t("raw.root", () -> root(r.uiComponent()));

        // WebSocket message editor.
        WebSocketMessageEditor w = ui.createWebSocketMessageEditor();
        settle();
        t("ws.fresh.contents", () -> "[" + w.getContents() + "]");
        w.setContents(ByteArray.byteArray("hi there"));
        settle();
        t("ws.set.contents", () -> w.getContents().toString());
        t("ws.set.modified", w::isModified);
        t("ws.names", () -> names(w.uiComponent()));
        t("ws.root", () -> root(w.uiComponent()));

        out.add("ed.done = ok");
        return out;
    }
}
