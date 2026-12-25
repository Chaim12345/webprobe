// Ui.java: MontoyaApi.userInterface(). The extension's Swing components live
// in this JVM: its suite tabs (and the editors it provides) are shown in one
// window per extension, titled "<name> - WebProbe", a JTabbedPane when there
// are several. WebProbe cannot embed Swing in its own (egui) window; its
// Extensions tab lists the tabs and opens this window. Context-menu items
// are flattened into labels WebProbe shows in its own menus; choosing one
// runs the item's action here. Without a display (headless) nothing is
// shown, registration still succeeds, and WebProbe says why.

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.core.Range;
import burp.api.montoya.core.ToolSource;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.ui.Selection;
import burp.api.montoya.ui.Theme;
import burp.api.montoya.ui.UserInterface;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import burp.api.montoya.ui.contextmenu.InvocationType;
import burp.api.montoya.ui.contextmenu.MessageEditorHttpRequestResponse;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.hotkey.HotKey;
import burp.api.montoya.ui.hotkey.HotKeyContext;
import burp.api.montoya.ui.hotkey.HotKeyEvent;
import burp.api.montoya.ui.hotkey.HotKeyHandler;
import burp.api.montoya.ui.editor.extension.EditorCreationContext;
import burp.api.montoya.ui.editor.extension.EditorMode;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedEditor;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedHttpRequestEditor;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedWebSocketMessageEditor;
import burp.api.montoya.ui.editor.extension.HttpRequestEditorProvider;
import burp.api.montoya.ui.editor.extension.HttpResponseEditorProvider;
import burp.api.montoya.ui.editor.extension.WebSocketMessageEditorProvider;

import java.awt.AWTEvent;
import java.awt.Color;
import java.awt.Component;
import java.awt.Font;
import java.awt.GraphicsEnvironment;
import java.awt.KeyboardFocusManager;
import java.awt.MouseInfo;
import java.awt.Point;
import java.awt.Toolkit;
import java.awt.Window;
import java.awt.event.ActionEvent;
import java.awt.event.ActionListener;
import java.awt.event.KeyEvent;
import java.awt.event.MouseEvent;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import javax.swing.AbstractButton;
import javax.swing.JPanel;
import javax.swing.JFrame;
import javax.swing.JMenu;
import javax.swing.JScrollPane;
import javax.swing.JTabbedPane;
import javax.swing.JTextArea;
import javax.swing.SwingUtilities;
import javax.swing.WindowConstants;

final class Ui {
    private Ui() {}

    static final boolean HEADLESS = GraphicsEnvironment.isHeadless();
    /** Loaded at WebProbe start: the window opens on demand only. */
    static boolean startup;

    /** A tab of the extension's window. Tabs are told apart by identity, not
     *  by title: two suite tabs may share a caption, and removing one must not
     *  take the other (Burp allows it). */
    static final class Tab {
        final String title;
        final Component component;
        /** Suite tabs always get their own entry; editor and settings tabs
         *  replace the tab of the same title. */
        final boolean suite;
        /** The editor provider this tab was made for (null for suite and
         *  settings tabs): deregistering a provider removes its own tabs only,
         *  even when another provider shares the same component. */
        final Object owner;
        /** For an owned tab: whether the owner is a WebSocket editor provider. */
        final boolean ws;

        Tab(String title, Component component, boolean suite) { this(title, component, suite, null, false); }

        Tab(String title, Component component, boolean suite, Object owner, boolean ws) {
            this.title = title;
            this.component = component;
            this.suite = suite;
            this.owner = owner;
            this.ws = ws;
        }
    }

    /** Suite tabs and editor tabs, in registration order. */
    static final List<Tab> TABS = java.util.Collections.synchronizedList(new ArrayList<>());
    static final List<ContextMenuItemsProvider> MENUS = new CopyOnWriteArrayList<>();
    static final List<HttpRequestEditorProvider> REQUEST_EDITORS = new CopyOnWriteArrayList<>();
    static final List<HttpResponseEditorProvider> RESPONSE_EDITORS = new CopyOnWriteArrayList<>();
    static final List<WebSocketMessageEditorProvider> WS_EDITORS = new CopyOnWriteArrayList<>();
    static JFrame frame;
    static JTabbedPane pane;

    static void onEdt(Runnable r) {
        if (SwingUtilities.isEventDispatchThread()) { r.run(); return; }
        try { SwingUtilities.invokeAndWait(r); } catch (Exception e) { throw new RuntimeException(e.getCause() != null ? e.getCause() : e); }
    }

    static String title() {
        return (Bridge.name.isEmpty() ? "Extension" : Bridge.name) + " - WebProbe";
    }

    /** What WebProbe's Extensions tab shows about this extension's UI. */
    static void pushState() {
        // Snapshot and send under one lock: two threads pushing at once must not
        // let the older snapshot reach the host last and show a stale count.
        synchronized (PUSH) { pushStateLocked(); }
    }

    private static final Object PUSH = new Object();

    private static void pushStateLocked() {
        StringBuilder s = new StringBuilder("{\"type\":\"ui\",\"tabs\":[");
        int k = 0;
        for (String t : tabTitles()) s.append(k++ > 0 ? "," : "").append(Wire.Json.esc(t));
        s.append("],\"headless\":").append(HEADLESS)
         .append(",\"visible\":").append(frame != null && frame.isVisible())
         .append(",\"menus\":").append(MENUS.size())
         .append(",\"requestEditors\":").append(REQUEST_EDITORS.size())
         .append(",\"responseEditors\":").append(RESPONSE_EDITORS.size())
         .append(",\"wsEditors\":").append(WS_EDITORS.size())
         .append(",\"madeEditors\":").append(madeCount())
         .append(",\"activeChecks\":").append(Engine.activeCount())
         .append(",\"passiveChecks\":").append(Engine.passiveCount())
         .append(",\"wsHandlers\":").append(Engine.wsCount());
        s.append(",\"hotkeys\":[");
        synchronized (HOTKEYS) {
            int h = 0;
            for (Map.Entry<String, HotKeyReg> e : HOTKEYS.entrySet()) {
                HotKeyReg r = e.getValue();
                s.append(h++ > 0 ? "," : "").append("{\"id\":").append(Wire.Json.esc(e.getKey()))
                 .append(",\"context\":").append(Wire.Json.esc(r.context))
                 .append(",\"name\":").append(Wire.Json.esc(r.name))
                 .append(",\"keys\":").append(Wire.Json.esc(r.keys)).append('}');
            }
        }
        s.append(']');
        for (String key : new String[] { "generators", "processors", "sessionActions" }) {
            s.append(",\"").append(key).append("\":[");
            int j = 0;
            List<?> l = key.equals("generators") ? Engine.GENERATORS : key.equals("processors") ? Engine.PROCESSORS : Engine.SESSION_ACTIONS;
            for (String n : Engine.names(l)) s.append(j++ > 0 ? "," : "").append(Wire.Json.esc(n));
            s.append(']');
        }
        s.append('}');
        Wire.send(s.toString());
    }

    private static int madeCount() {
        synchronized (MADE) { return MADE.size() + WS_MADE.size(); }
    }

    /** Rebuilding the tabs: selection changes are ours, not the extension's. */
    private static boolean rebuilding;

    /** Add (or replace) a tab of the extension's window. Tabs always sit in
     *  a JTabbedPane, as Burp's suite tabs do (extensions walk up to it to
     *  select their tab; selecting one brings the window up, like Burp
     *  switching to the tab). */
    static Tab addTab(String title, Component c) {
        return add(new Tab(title, c, false), true);
    }

    /** One settings panel per extension (Burp's Zeed). */
    static boolean settingsPanelRegistered;

    /** A holder that asks for its content the first time it is shown. */
    static javax.swing.JPanel lazy(java.util.function.Supplier<? extends Component> content) {
        javax.swing.JPanel holder = new javax.swing.JPanel(new java.awt.BorderLayout());
        holder.addHierarchyListener(new java.awt.event.HierarchyListener() {
            @Override public void hierarchyChanged(java.awt.event.HierarchyEvent e) {
                if ((e.getChangeFlags() & java.awt.event.HierarchyEvent.SHOWING_CHANGED) == 0 || !holder.isShowing()) return;
                holder.removeHierarchyListener(this);
                holder.add(content.get(), java.awt.BorderLayout.CENTER);
                holder.revalidate();
            }
        });
        return holder;
    }

    /** An editor tab: the one tab of `owner`, the provider that made the editor. */
    static void addEditorTab(String title, Component c, Object owner, boolean ws, boolean select) {
        Tab now = editorTab(owner, ws);
        if (select || now == null || !now.title.equals(title)) add(new Tab(title, c, false, owner, ws), select || owner == reselect);
    }

    private static Tab editorTab(Object owner, boolean ws) {
        synchronized (TABS) { return TABS.stream().filter(t -> t.owner == owner && t.ws == ws).findFirst().orElse(null); }
    }

    /** The provider whose tab was selected when it was taken out: it comes back so. */
    private static Object reselect;

    /** On the EDT: the editor has nothing to do with the message shown now. */
    private static void hideEditorTab(Object owner, boolean ws) {
        Tab t = editorTab(owner, ws);
        if (t == null) return;
        if (pane != null && pane.getSelectedComponent() == t.component) reselect = owner;
        removeTab(t);
    }

    /** Add a suite tab: it never replaces another tab, whatever its caption. */
    static Tab addSuiteTab(String title, Component c) {
        return add(new Tab(title, c, true), true);
    }

    private static Tab add(Tab t, boolean select) {
        synchronized (TABS) {
            int at = -1;
            if (!t.suite) {
                for (int i = 0; i < TABS.size(); i++) {
                    Tab o = TABS.get(i);
                    if (!o.suite && o.owner == t.owner && o.ws == t.ws && (t.owner != null || o.title.equals(t.title))) { at = i; break; }
                }
            }
            if (at >= 0) TABS.set(at, t);
            else TABS.add(t);
        }
        if (!HEADLESS) {
            try {
                onEdt(() -> rebuildPane(select ? t : null));
            } catch (RuntimeException | Error e) {
                // A failed add must not leave a tab the extension cannot remove.
                // The tab it replaced is not restored: that add may itself have
                // failed, and an editor or settings tab is added again with the
                // next message.
                TABS.remove(t);
                throw e;
            }
        }
        return t;
    }

    /** Take a tab out of the extension's window, also when it is already built. */
    static void removeTab(Tab t) {
        TABS.remove(t);
        if (!HEADLESS && frame != null) onEdt(() -> rebuildPane(null));
        pushState();
    }

    /** The tab titles now, in order (a copy: the list is changed from several threads). */
    static List<String> tabTitles() {
        List<String> titles = new ArrayList<>();
        synchronized (TABS) { for (Tab t : TABS) titles.add(t.title); }
        return titles;
    }

    /** On the EDT: the pane shows the tabs now registered; `select` is
     *  selected, or without one what was selected before. */
    private static void rebuildPane(Tab select) {
        ensureFrame();
        List<Tab> now;
        synchronized (TABS) { now = new ArrayList<>(TABS); }
        Component was = pane.getSelectedComponent();
        rebuilding = true;
        try {
            pane.removeAll();
            for (Tab t : now) pane.addTab(t.title, t.component);
            if (select != null) {
                pane.setSelectedIndex(now.indexOf(select));
                if (select.owner == reselect) reselect = null;
            } else if (pane.indexOfComponent(was) >= 0) pane.setSelectedComponent(was);
        } finally {
            rebuilding = false;
        }
        frame.revalidate();
        frame.repaint();
    }

    /** The extension's window (Burp's suite frame), made on first use. */
    static void ensureFrame() {
        onEdt(() -> {
            if (frame != null) return;
            frame = new JFrame(title());
            frame.setDefaultCloseOperation(WindowConstants.HIDE_ON_CLOSE);
            frame.setSize(1100, 760);
            pane = new JTabbedPane() {
                // An extension selecting its tab (even the one already
                // selected) brings the window up.
                @Override public void setSelectedIndex(int index) {
                    super.setSelectedIndex(index);
                    if (!rebuilding && !frame.isShowing()) SwingUtilities.invokeLater(Ui::show);
                }
            };
            frame.getContentPane().add(pane);
            refreshBar();
        });
    }

    static void show() {
        if (HEADLESS || frame == null) return;
        onEdt(() -> {
            frame.setTitle(title());
            frame.setVisible(true);
            frame.setState(java.awt.Frame.NORMAL);
            frame.toFront();
        });
        pushState();
    }

    static void dispose() {
        if (frame != null) onEdt(() -> frame.dispose());
    }

    // ------------------------------------------------------------ the API object

    static UserInterface userInterface() {
        return Api.obj()
                .on("registerSuiteTab", a -> {
                    Tab tab = addSuiteTab(String.valueOf(a[0]), (Component) a[1]);
                    if (!startup) show();
                    pushState();
                    return Api.registration(() -> removeTab(tab));
                })
                .on("registerContextMenuItemsProvider", a -> {
                    MENUS.add((ContextMenuItemsProvider) a[0]);
                    pushState();
                    return Api.registration(() -> { MENUS.remove(a[0]); pushState(); });
                })
                .on("registerHttpRequestEditorProvider", a -> {
                    REQUEST_EDITORS.add((HttpRequestEditorProvider) a[0]);
                    pushState();
                    return Api.registration(() -> { REQUEST_EDITORS.remove(a[0]); evictEditor(a[0], false); pushState(); });
                })
                .on("registerHttpResponseEditorProvider", a -> {
                    RESPONSE_EDITORS.add((HttpResponseEditorProvider) a[0]);
                    pushState();
                    return Api.registration(() -> { RESPONSE_EDITORS.remove(a[0]); evictEditor(a[0], false); pushState(); });
                })
                // Shown like the HTTP editors: a WebSockets history row's
                // "Open in extension editors" sends its message here.
                .on("registerWebSocketMessageEditorProvider", a -> {
                    WS_EDITORS.add((WebSocketMessageEditorProvider) a[0]);
                    pushState();
                    return Api.registration(() -> { WS_EDITORS.remove(a[0]); evictEditor(a[0], true); pushState(); });
                })
                .on("createRawEditor", a -> TextEditor.create(burp.api.montoya.ui.editor.RawEditor.class, a))
                .on("createHttpRequestEditor", a -> TextEditor.create(burp.api.montoya.ui.editor.HttpRequestEditor.class, a))
                .on("createHttpResponseEditor", a -> TextEditor.create(burp.api.montoya.ui.editor.HttpResponseEditor.class, a))
                .on("createWebSocketMessageEditor", a -> TextEditor.create(burp.api.montoya.ui.editor.WebSocketMessageEditor.class, a))
                // registerHotKeyHandler(HotKey, handler), (context, keys, handler)
                // and (context, HotKey, handler). WebProbe is told of each one
                // and asks for the handler to run when the keys are pressed.
                .on("registerHotKeyHandler", a -> {
                    int at = a[0] instanceof HotKeyContext ? 1 : 0;
                    String context = at == 1 ? ((HotKeyContext) a[0]).name() : "";
                    String name = a[at] instanceof HotKey hk ? String.valueOf(hk.name()) : "";
                    String keys = a[at] instanceof HotKey hk ? String.valueOf(hk.hotkey()) : String.valueOf(a[at]);
                    HotKeyHandler handler = (HotKeyHandler) a[at + 1];
                    String id;
                    synchronized (HOTKEYS) {
                        id = String.valueOf(++hotKeySeq);
                        HOTKEYS.put(id, new HotKeyReg(context, name, keys, handler));
                    }
                    pushState();
                    return Api.registration(() -> {
                        synchronized (HOTKEYS) { HOTKEYS.remove(id); }
                        pushState();
                    });
                })
                .on("applyThemeToComponent", a -> null)
                .on("currentTheme", a -> "DARK".equals(Wire.call("ui.theme", null)) ? Theme.DARK : Theme.LIGHT)
                .on("currentEditorFont", a -> new Font(Font.MONOSPACED, Font.PLAIN, 13))
                .on("currentDisplayFont", a -> new Font(Font.SANS_SERIF, Font.PLAIN, 13))
                .on("swingUtils", a -> swingUtils())
                .on("menuBar", a -> menuBar())
                // Burp's Settings dialog: the panel is a tab of the extension's window.
                .on("registerSettingsPanel", a -> {
                    // Burp's Zeed: one settings panel per extension.
                    if (settingsPanelRegistered) throw new IllegalStateException("Can only register a single settings panel.");
                    settingsPanelRegistered = true;
                    String label = "Settings";
                    burp.api.montoya.ui.settings.SettingsPanel panel = (burp.api.montoya.ui.settings.SettingsPanel) a[0];
                    if (a[0] instanceof Settings.Panel sp) {
                        sp.attach(Bridge.name.isEmpty() ? "extension" : Bridge.name);
                        if (sp.title != null && !sp.title.isEmpty()) label = sp.title;
                    }
                    // Burp builds the panel (and stores its defaults) only when
                    // it is first shown, so the tab holds it until then.
                    Tab tab = addTab(label, lazy(panel::uiComponent));
                    pushState();
                    return Api.registration(() -> removeTab(tab));
                })
                .on("openSettingsWindow", a -> { show(); return null; })
                .as(UserInterface.class);
    }

    // ------------------------------------------------------------ menu bar

    /** Menus the extension added to "Burp's" menu bar: shown on its window. */
    static final List<javax.swing.JMenu> BAR_MENUS = new CopyOnWriteArrayList<>();

    static burp.api.montoya.ui.menu.MenuBar menuBar() {
        return Api.obj().on("registerMenu", a -> {
            javax.swing.JMenu m = a[0] instanceof javax.swing.JMenu j ? j : swingMenu((burp.api.montoya.ui.menu.Menu) a[0]);
            BAR_MENUS.add(m);
            refreshBar();
            return Api.registration(() -> { BAR_MENUS.remove(m); refreshBar(); });
        }).as(burp.api.montoya.ui.menu.MenuBar.class);
    }

    static javax.swing.JMenu swingMenu(burp.api.montoya.ui.menu.Menu menu) {
        javax.swing.JMenu m = new javax.swing.JMenu(menu.caption());
        for (burp.api.montoya.ui.menu.MenuItem it : menu.menuItems()) {
            javax.swing.JMenuItem j = new javax.swing.JMenuItem(it.caption());
            if (it instanceof burp.api.montoya.ui.menu.BasicMenuItem b) j.addActionListener(e -> b.action());
            m.add(j);
        }
        return m;
    }

    static void refreshBar() {
        if (HEADLESS || frame == null) return;
        onEdt(() -> {
            javax.swing.JMenuBar bar = new javax.swing.JMenuBar();
            for (javax.swing.JMenu m : BAR_MENUS) bar.add(m);
            // Always set, even with no extension menus: Burp's suite frame
            // always has a menu bar, and BApps such as Sharpener read it
            // through suiteFrame().getJMenuBar() and fail on null (#627).
            frame.setJMenuBar(bar);
            frame.revalidate();
        });
    }

    /** Menu.menu(caption) and BasicMenuItem.basicMenuItem(caption). */
    static burp.api.montoya.ui.menu.Menu menu(String caption, List<burp.api.montoya.ui.menu.MenuItem> items) {
        Api.Obj o = Api.obj();
        o.on("caption", a -> caption).on("menuItems", a -> items)
         .on("withCaption", a -> menu((String) a[0], items))
         .on("withMenuItems", a -> {
             // Burp copies the items with Arrays.asList / the list given: null throws.
             if (a[0] == null) throw new NullPointerException();
             List<burp.api.montoya.ui.menu.MenuItem> l = new ArrayList<>();
             for (Object x : Messages.many(a)) l.add((burp.api.montoya.ui.menu.MenuItem) x);
             return menu(caption, l);
         });
        return o.as(burp.api.montoya.ui.menu.Menu.class);
    }

    static burp.api.montoya.ui.menu.BasicMenuItem basicMenuItem(String caption, Runnable action) {
        return Api.obj().on("caption", a -> caption)
                .on("action", a -> { if (action != null) action.run(); return null; })
                .on("withAction", a -> basicMenuItem(caption, (Runnable) a[0]))
                .on("withCaption", a -> basicMenuItem((String) a[0], action))
                .as(burp.api.montoya.ui.menu.BasicMenuItem.class);
    }

    static burp.api.montoya.ui.swing.SwingUtils swingUtils() {
        return Api.obj()
                .on("suiteFrame", a -> {
                    if (HEADLESS) throw new java.awt.HeadlessException("no display: WebProbe runs this extension headless");
                    ensureFrame();
                    return frame;
                })
                .on("windowForComponent", a -> SwingUtilities.getWindowAncestor((Component) a[0]))
                .on("colorForHighLight", a -> colour((HighlightColor) a[0]))
                .as(burp.api.montoya.ui.swing.SwingUtils.class);
    }

    /** Burp's light-theme row colours (WebProbe's table uses the same). */
    static Color colour(HighlightColor c) {
        switch (c) {
            case RED: return new Color(0xff, 0x64, 0x64);
            case ORANGE: return new Color(0xff, 0xc8, 0x64);
            case YELLOW: return new Color(0xff, 0xff, 0x64);
            case GREEN: return new Color(0x64, 0xff, 0x64);
            case CYAN: return new Color(0x64, 0xff, 0xff);
            case BLUE: return new Color(0x64, 0x64, 0xff);
            case PINK: return new Color(0xff, 0xc8, 0xc8);
            case MAGENTA: return new Color(0xff, 0x64, 0xff);
            case GRAY: return new Color(0xb4, 0xb4, 0xb4);
            default: return null;
        }
    }

    // ------------------------------------------------------------ hotkeys

    /** One registered hotkey. `context` is a HotKeyContext name, or empty
     *  when the extension named none. */
    record HotKeyReg(String context, String name, String keys, HotKeyHandler handler) {}
    static final Map<String, HotKeyReg> HOTKEYS = new LinkedHashMap<>();
    static int hotKeySeq = 0;

    /** WebProbe saw a registered hotkey pressed: run its handler with the
     *  message it was pressed on; reply with any message the handler set. */
    static String hotkey(int id, Map<String, Object> m) {
        edited = new byte[2][];
        HotKeyReg r;
        synchronized (HOTKEYS) { r = HOTKEYS.get(Wire.str(m, "hotkey", "")); }
        boolean ok = r != null;
        if (ok) {
            try {
                HotKeyEvent ev = eventObject(m).as(HotKeyEvent.class);
                HotKeyHandler handler = r.handler();
                onEdt(() -> handler.handle(ev));
            } catch (Throwable t) {
                Logs.error("[bridge] hotkey handler failed: " + Logs.trace(t));
                ok = false;
            }
        }
        return ran(id, ok);
    }

    // ------------------------------------------------------------ context menus

    /** Items of the last menu, by id, for menu-invoke. */
    static final Map<String, AbstractButton> ITEMS = new LinkedHashMap<>();
    /** The editor message of the last menu (setRequest / setResponse land here). */
    static byte[][] edited = new byte[2][];

    /** The reply after a menu item or a hotkey ran, with any message it set. */
    private static String ran(int id, boolean ok) {
        StringBuilder s = new StringBuilder("{\"id\":" + id + ",\"ok\":" + ok);
        if (edited[0] != null) s.append(",\"request\":").append(Wire.Json.esc(Wire.b64(edited[0])));
        if (edited[1] != null) s.append(",\"response\":").append(Wire.Json.esc(Wire.b64(edited[1])));
        return s.append('}').toString();
    }

    /** WebProbe asks for menu items: the providers' items, flattened to
     *  "Submenu > Item" labels. */
    static String menu(int id, Map<String, Object> m) {
        ITEMS.clear();
        edited = new byte[2][];
        boolean ws = Wire.str(m, "invocation", "").startsWith(WS_HISTORY);
        ContextMenuEvent ev = ws ? null : event(m);
        burp.api.montoya.ui.contextmenu.WebSocketContextMenuEvent wsEv = ws ? wsEvent(m) : null;
        List<String[]> out = new ArrayList<>();
        for (ContextMenuItemsProvider p : MENUS) {
            List<Component> items;
            try {
                List<List<Component>> got = new ArrayList<>();
                onEdt(() -> got.add(ws ? p.provideMenuItems(wsEv) : p.provideMenuItems(ev)));
                items = got.get(0);
            } catch (Throwable t) {
                Logs.error("[bridge] context menu provider failed: " + Logs.trace(t));
                continue;
            }
            if (items != null) for (Component c : items) flatten(c, "", out);
        }
        StringBuilder s = new StringBuilder("{\"id\":" + id + ",\"items\":[");
        for (int i = 0; i < out.size(); i++) {
            s.append(i > 0 ? "," : "").append("{\"id\":").append(Wire.Json.esc(out.get(i)[0])).append(",\"label\":").append(Wire.Json.esc(out.get(i)[1])).append('}');
        }
        return s.append("]}").toString();
    }

    /** Invocation prefix WebProbe sends for a WebSockets history row:
     *  "WEBSOCKET_HISTORY:client" or ":server" (the message's direction).
     *  The message's request is the upgrade request, its response the
     *  message payload. */
    static final String WS_HISTORY = "WEBSOCKET_HISTORY";

    static burp.api.montoya.ui.contextmenu.WebSocketMessage wsMessage(Map<String, Object> m, burp.api.montoya.websocket.Direction direction) {
        HttpRequest upgrade = pair(m).request();
        ByteArray payload = Messages.bytes(Wire.unb64(Wire.str(m, "response", "")));
        // One annotations object per message, so notes set on it can be read back.
        var notes = Messages.annotations(m);
        return Api.obj()
                .on("annotations", a -> notes)
                .on("direction", a -> direction)
                .on("payload", a -> payload)
                .on("upgradeRequest", a -> upgrade)
                .as(burp.api.montoya.ui.contextmenu.WebSocketMessage.class);
    }

    /** Whether `p` is still registered in `list` (by identity: one object may
     *  be registered more than once, or as several kinds of provider). */
    static boolean holds(List<?> list, Object p) {
        for (Object o : list) if (o == p) return true;
        return false;
    }

    /** An editor provider registration was withdrawn: once the provider has no
     *  registration of that kind left, drop the editor made for it and its
     *  tabs, so no stale instance stays referenced or is offered after the
     *  extension is gone (#994). A provider still registered (a second
     *  registration, or the other kind: HTTP and WebSocket editors are kept
     *  apart) keeps its editor, and only tabs the provider owns are removed. */
    static void evictEditor(Object provider, boolean ws) {
        onEdt(() -> {
            boolean gone = ws ? !holds(WS_EDITORS, provider)
                    : !holds(REQUEST_EDITORS, provider) && !holds(RESPONSE_EDITORS, provider);
            if (!gone) return;
            boolean tabs;
            synchronized (MADE) {
                if (ws) WS_MADE.remove(provider); else MADE.remove(provider);
            }
            if (!ws) CURRENT.remove(provider);
            synchronized (TABS) { tabs = TABS.removeIf(t -> !t.suite && t.owner == provider && t.ws == ws); }
            if (tabs && !HEADLESS && frame != null) rebuildPane(null);
        });
    }

    @SuppressWarnings("unchecked")
    static burp.api.montoya.ui.contextmenu.WebSocketContextMenuEvent wsEvent(Map<String, Object> m) {
        List<burp.api.montoya.ui.contextmenu.WebSocketMessage> selected = new ArrayList<>();
        boolean toServer = Wire.str(m, "invocation", "").endsWith(":client");
        var direction = toServer ? burp.api.montoya.websocket.Direction.CLIENT_TO_SERVER : burp.api.montoya.websocket.Direction.SERVER_TO_CLIENT;
        if (m.get("messages") instanceof List<?> l) {
            for (Object o : l) selected.add(wsMessage((Map<String, Object>) o, direction));
        }
        ToolSource tool = Messages.tool(Wire.str(m, "tool", "Proxy"));
        return Api.obj()
                .on("messageEditorWebSocket", a -> Optional.empty())
                .on("selectedWebSocketMessages", a -> selected)
                .on("toolType", a -> tool.toolType())
                .on("isFromTool", a -> tool.isFromTool((burp.api.montoya.core.ToolType[]) Messages.many(a).toArray(new burp.api.montoya.core.ToolType[0])))
                .on("inputEvent", a -> { throw Api.unsupported("WebSocketContextMenuEvent", "inputEvent"); })
                .as(burp.api.montoya.ui.contextmenu.WebSocketContextMenuEvent.class);
    }

    private static void flatten(Component c, String prefix, List<String[]> out) {
        if (c instanceof JMenu menu) {
            String p = prefix + menu.getText() + " > ";
            for (Component k : menu.getMenuComponents()) flatten(k, p, out);
        } else if (c instanceof AbstractButton b) {
            String id = String.valueOf(ITEMS.size() + 1);
            ITEMS.put(id, b);
            out.add(new String[] { id, prefix + b.getText() });
        }
    }

    /** Run one item's action; reply with any message the action set. */
    static String invoke(int id, String item) {
        edited = new byte[2][];
        AbstractButton b = ITEMS.get(item);
        boolean ok = b != null;
        if (ok) {
            try {
                onEdt(() -> {
                    ActionEvent e = new ActionEvent(b, ActionEvent.ACTION_PERFORMED, b.getActionCommand());
                    for (ActionListener l : b.getActionListeners()) l.actionPerformed(e);
                });
            } catch (Throwable t) {
                Logs.error("[bridge] context menu action failed: " + Logs.trace(t));
                ok = false;
            }
        }
        return ran(id, ok);
    }

    @SuppressWarnings("unchecked")
    static HttpRequestResponse pair(Map<String, Object> m) {
        Messages.Svc svc = new Messages.Svc(Wire.str(m, "host", ""), (int) Wire.num(m.get("port")), Boolean.TRUE.equals(m.get("secure")));
        HttpRequest req = (HttpRequest) Messages.request(Wire.unb64(Wire.str(m, "request", "")), svc, null, HttpRequest.class);
        Object r = m.get("response");
        HttpResponse resp = r instanceof String s && !s.isEmpty() ? (HttpResponse) Messages.response(Wire.unb64(s), null, HttpResponse.class) : null;
        return Messages.requestResponse(req, resp, Messages.annotations(m));
    }

    @SuppressWarnings("unchecked")
    static ContextMenuEvent event(Map<String, Object> m) {
        List<burp.api.montoya.scanner.audit.issues.AuditIssue> issues = new ArrayList<>();
        if (m.get("issues") instanceof List<?> l) for (Object o : l) issues.add(Engine.readIssue((Map<String, Object>) o));
        return eventObject(m).on("selectedIssues", a -> issues).as(ContextMenuEvent.class);
    }

    /** What ContextMenuEvent and HotKeyEvent share: the messages, the
     *  editor, the tool and where it happened. */
    @SuppressWarnings("unchecked")
    static Api.Obj eventObject(Map<String, Object> m) {
        List<HttpRequestResponse> selected = new ArrayList<>();
        Object msgs = m.get("messages");
        if (msgs instanceof List<?> l) for (Object o : l) selected.add(pair((Map<String, Object>) o));
        InvocationType type;
        try { type = InvocationType.valueOf(Wire.str(m, "invocation", "PROXY_HISTORY")); } catch (Exception e) { type = InvocationType.PROXY_HISTORY; }
        InvocationType invocation = type;
        ToolSource tool = Messages.tool(Wire.str(m, "tool", "Proxy"));
        Optional<MessageEditorHttpRequestResponse> editor = Optional.empty();
        if (m.get("editor") instanceof Map<?, ?> em && !selected.isEmpty()) {
            editor = Optional.of(editorMessage((Map<String, Object>) em, selected.get(0)));
        }
        Optional<MessageEditorHttpRequestResponse> ed = editor;
        return Api.obj()
                .on("messageEditorRequestResponse", a -> ed)
                .on("selectedRequestResponses", a -> ed.isPresent() ? List.of() : selected)
                .on("invocationType", a -> invocation)
                .on("isFrom", a -> { for (Object x : Messages.many(a)) if (x == invocation) return true; return false; })
                .on("toolType", a -> tool.toolType())
                .on("isFromTool", a -> tool.isFromTool((burp.api.montoya.core.ToolType[]) Messages.many(a).toArray(new burp.api.montoya.core.ToolType[0])))
                .on("inputEvent", a -> { throw Api.unsupported("ContextMenuEvent", "inputEvent"); });
    }

    static MessageEditorHttpRequestResponse editorMessage(Map<String, Object> em, HttpRequestResponse rr) {
        String context = Wire.str(em, "context", "REQUEST");
        int start = (int) Wire.num(em.get("start")), end = (int) Wire.num(em.get("end")), caret = (int) Wire.num(em.get("caret"));
        Optional<Range> sel = end > start ? Optional.of(range(start, end)) : Optional.empty();
        return Api.obj()
                .on("selectionContext", a -> MessageEditorHttpRequestResponse.SelectionContext.valueOf(context))
                .on("selectionOffsets", a -> sel)
                .on("caretPosition", a -> caret)
                .on("requestResponse", a -> rr)
                .on("setRequest", a -> { edited[0] = Messages.rawOf(a[0]); return null; })
                .on("setResponse", a -> { edited[1] = Messages.rawOf(a[0]); return null; })
                .as(MessageEditorHttpRequestResponse.class);
    }

    static Range range(int start, int end) {
        return new RangeV(start, end);
    }

    /** burp.Zx4t: a value, printed as "[start, end]". */
    record RangeV(int start, int end) implements Range {
        @Override public int startIndexInclusive() { return start; }
        @Override public int endIndexExclusive() { return end; }
        @Override public boolean contains(int i) { return start <= i && i < end; }
        @Override public String toString() { return "[" + start + ", " + end + "]"; }
    }

    /** burp.Zg9_: a record over its range. */
    record MarkerV(Range range) implements burp.api.montoya.core.Marker {
        @Override public String toString() { return "Marker{range=" + range + "}"; }
    }

    // ------------------------------------------------------------ extension-provided editors

    /** One editor per provider, made on first use and kept. */
    static final Map<Object, ExtensionProvidedEditor> MADE = java.util.Collections.synchronizedMap(new LinkedHashMap<>());
    static final Map<Object, ExtensionProvidedWebSocketMessageEditor> WS_MADE = java.util.Collections.synchronizedMap(new LinkedHashMap<>());

    /** The editors that have the message shown now, and what they got. On the EDT. */
    private static final Map<Object, ExtensionProvidedEditor> CURRENT = new LinkedHashMap<>();
    private static HttpRequestResponse current;
    /** The message as it was handed over, before any editor changed it. */
    private static HttpRequestResponse given;
    /** The providers whose editor had a key or a click since it was asked, and
     *  where the pointer was then. */
    private static final java.util.Set<Object> TOUCHED = new java.util.HashSet<>();
    private static Point pointer;

    /** WebProbe sends its selected message to the extension's editors: each
     *  enabled one gets it and has a tab in the window. With "show" the window
     *  comes up, with the tab of that title (any, when it is empty). A row of
     *  the WebSockets history goes to the WebSocket editors alone. */
    static String editors(int id, Map<String, Object> m) {
        String tool = Wire.str(m, "tool", "Repeater"), show = m.get("show") instanceof String t ? t : null;
        boolean ws = tool.startsWith(WS_HISTORY);
        var message = ws ? wsMessage(m, tool.endsWith(":client") ? burp.api.montoya.websocket.Direction.CLIENT_TO_SERVER : burp.api.montoya.websocket.Direction.SERVER_TO_CLIENT) : null;
        HttpRequestResponse rr = ws ? null : pair(m);
        EditorCreationContext ctx = Api.obj()
                .on("toolSource", a -> Messages.tool(ws ? "Proxy" : tool))
                .on("editorMode", a -> EditorMode.DEFAULT)
                .as(EditorCreationContext.class);
        List<Object> providers = new ArrayList<>(ws ? WS_EDITORS : REQUEST_EDITORS);
        if (!ws && rr.response() != null) providers.addAll(RESPONSE_EDITORS);
        if (!ws) onEdt(() -> {
            for (Object p : RESPONSE_EDITORS) if (!providers.contains(p)) hideEditorTab(p, false);
            CURRENT.clear();
            current = given = rr;
            if (pointer == null) Toolkit.getDefaultToolkit().addAWTEventListener(Ui::touch, AWTEvent.KEY_EVENT_MASK | AWTEvent.MOUSE_EVENT_MASK);
            pointer = new Point();
            TOUCHED.clear();
        });
        StringBuilder s = new StringBuilder("{\"id\":" + id + ",\"editors\":[");
        for (Object p : providers) {
            try {
                onEdt(() -> {
                    // Deregistered since the snapshot was taken: make nothing.
                    if (ws ? !holds(WS_EDITORS, p) : !holds(REQUEST_EDITORS, p) && !holds(RESPONSE_EDITORS, p)) return;
                    var wsEd = ws ? WS_MADE.computeIfAbsent(p, x -> ((WebSocketMessageEditorProvider) x).provideMessageEditor(ctx)) : null;
                    var ed = ws ? null : MADE.computeIfAbsent(p, x -> x instanceof HttpRequestEditorProvider q ? q.provideHttpRequestEditor(ctx)
                            : ((HttpResponseEditorProvider) x).provideHttpResponseEditor(ctx));
                    boolean enabled = ws ? wsEd.isEnabledFor(message) : ed.isEnabledFor(rr), request = !ws && p instanceof HttpRequestEditorProvider;
                    // "Editor: " keeps an editor apart from a suite tab of the same name.
                    String caption = ws ? wsEd.caption() : ed.caption(), title = "Editor: " + caption + (ws || request ? "" : " (response)");
                    if (enabled && ws) wsEd.setMessage(message);
                    else if (enabled) { ed.setRequestResponse(rr); CURRENT.put(p, ed); }
                    if (enabled) addEditorTab(title, ws ? wsEd.uiComponent() : ed.uiComponent(), p, ws, show != null && (show.isEmpty() || show.equals(title)));
                    else hideEditorTab(p, ws);
                    s.append(s.charAt(s.length() - 1) == '[' ? "" : ",").append("{\"caption\":").append(Wire.Json.esc(caption)).append(",\"title\":").append(Wire.Json.esc(title))
                     .append(",\"enabled\":").append(enabled).append(",\"request\":").append(request).append('}');
                });
            } catch (Throwable t) {
                Logs.error("[bridge] editor provider failed: " + Logs.trace(t));
            }
        }
        if (show != null) show();
        pushState();
        return s.append("]}").toString();
    }

    /** A dialog of an editor counts as the editor: it is on show behind it. */
    private static void touch(AWTEvent e) {
        if (e.getID() != KeyEvent.KEY_PRESSED && e.getID() != MouseEvent.MOUSE_PRESSED) return;
        if (!HEADLESS) pointer = MouseInfo.getPointerInfo().getLocation();
        synchronized (TABS) {
            for (Tab t : TABS)
                if (t.owner != null && (t.component.isShowing() || SwingUtilities.isDescendingFrom((Component) e.getSource(), t.component))) TOUCHED.add(t.owner);
        }
    }

    /** Whether the user went from this extension's windows since they touched
     *  an editor: to a window of WebProbe, or there with the pointer. */
    private static boolean left() {
        if (KeyboardFocusManager.getCurrentKeyboardFocusManager().getActiveWindow() == null) return true;
        Point at = MouseInfo.getPointerInfo().getLocation();
        for (Window w : Window.getWindows()) if (w.isShowing() && w.getBounds().contains(at)) return false;
        return !at.equals(pointer);
    }

    /** The request as an editor changed it, once the user is done there, or
     *  `now`. The other request editors get it too, as if it had been selected.
     *  An editor is asked once, and only when it was touched: for some, to be
     *  asked is to change the request (JWT4B adds its log headers, #2028). */
    static String edited(int id, boolean now) {
        byte[][] got = new byte[1][];
        onEdt(() -> {
            if (TOUCHED.isEmpty() || !now && !left()) return;
            for (Object p : new ArrayList<>(TOUCHED)) {
                TOUCHED.remove(p);
                try {
                    // One that is not modified any more had its edit taken back.
                    if (!(CURRENT.get(p) instanceof ExtensionProvidedHttpRequestEditor r) || !r.isModified() && current == given) continue;
                    HttpRequest q = r.getRequest();
                    byte[] raw = q == null ? null : Messages.rawOf(q);
                    if (raw == null || java.util.Arrays.equals(raw, Messages.rawOf(current.request()))) continue;
                    got[0] = raw;
                    current = Messages.requestResponse(q, current.response(), current.annotations());
                    for (ExtensionProvidedEditor o : CURRENT.values())
                        if (o != r && o instanceof ExtensionProvidedHttpRequestEditor && o.isEnabledFor(current)) o.setRequestResponse(current);
                } catch (Throwable t) {
                    CURRENT.remove(p);
                    Logs.error("[bridge] an editor failed: " + Logs.trace(t));
                }
            }
        });
        return "{\"id\":" + id + (got[0] == null ? "" : ",\"request\":" + Wire.Json.esc(Wire.b64(got[0]))) + "}";
    }

    // ------------------------------------------------------------ editors WebProbe creates for extensions

    /** Text-area editors (createRawEditor / createHttpRequestEditor /
     *  ...): what extensions embed in their own panels. They behave as
     *  Burp 2026.7.1's do (golden qa/burp-captures-2026-12-09/montoya-editors/):
     *  null options throw, setting a message leaves the editor unmodified, a
     *  user's edit marks it modified, the caret is clamped to the text,
     *  setRequest(null) empties it (getRequest() is then null), a request
     *  keeps its own service (none when it has none), and setContents(null)
     *  empties it. */
    static final class TextEditor {
        static Object create(Class<?> iface, Object[] a) {
            // Burp's messages (List.of over the varargs array).
            if (a.length == 1 && a[0] == null)
                throw new NullPointerException("Cannot read the array length because \"elements\" is null");
            boolean readOnly = false;
            for (Object o : Messages.many(a)) {
                if (o == null) throw new NullPointerException();
                if (o == EditorOptions.READ_ONLY) readOnly = true;
            }
            JTextArea area = new JTextArea();
            area.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 13));
            area.setEditable(!readOnly);
            JScrollPane scroll = new JScrollPane(area);
            // Burp's names: the text area is "syntaxTextArea" inside a
            // "messageEditor"; an HTTP or WebSocket editor's own component is
            // the "messageAnalyser" around it, a raw editor's is unnamed.
            // Extensions look the text area up by name: InQL's initialize()
            // fails without it (#606).
            area.setName("syntaxTextArea");
            scroll.setName("messageEditor");
            JPanel ui = new JPanel(new java.awt.BorderLayout());
            ui.add(scroll, java.awt.BorderLayout.CENTER);
            if (iface != burp.api.montoya.ui.editor.RawEditor.class) ui.setName("messageAnalyser");
            String[] original = { "" };
            Messages.Svc[] svc = { null };
            Api.Obj o = Api.obj()
                    .on("uiComponent", x -> ui)
                    .on("isModified", x -> !area.getText().equals(original[0]))
                    .on("caretPosition", x -> area.getCaretPosition())
                    .on("setCaretPosition", x -> {
                        int at = ((Number) x[0]).intValue();
                        onEdt(() -> area.setCaretPosition(Math.max(0, Math.min(at, area.getDocument().getLength()))));
                        return null;
                    })
                    .on("setSearchExpression", x -> null)
                    .on("setEditable", x -> { area.setEditable((Boolean) x[0]); return null; })
                    .on("selection", x -> {
                        int s = area.getSelectionStart(), e = area.getSelectionEnd();
                        if (e <= s) return Optional.empty();
                        byte[] b = area.getSelectedText().getBytes(Messages.L1);
                        return Optional.of(selection(Messages.bytes(b), s, e));
                    })
                    .on("getContents", x -> Messages.bytes(area.getText().getBytes(Messages.L1)))
                    .on("setContents", x -> {
                        burp.api.montoya.core.ByteArray b = (burp.api.montoya.core.ByteArray) x[0];
                        set(area, original, b == null ? "" : new String(b.getBytes(), Messages.L1));
                        return null;
                    })
                    .on("getRequest", x -> area.getText().isEmpty() ? null
                            : Messages.request(area.getText().getBytes(Messages.L1), svc[0], null, HttpRequest.class))
                    .on("setRequest", x -> {
                        HttpRequest q = (HttpRequest) x[0];
                        svc[0] = q == null || q.httpService() == null ? null : Messages.svcOf(q.httpService());
                        set(area, original, q == null ? "" : new String(Messages.rawOf(q), Messages.L1));
                        return null;
                    })
                    .on("getResponse", x -> Messages.response(area.getText().getBytes(Messages.L1), null, HttpResponse.class))
                    .on("setResponse", x -> { set(area, original, x[0] == null ? "" : new String(Messages.rawOf(x[0]), Messages.L1)); return null; });
            return o.as(iface);
        }

        private static void set(JTextArea area, String[] original, String text) {
            onEdt(() -> { area.setText(text); area.setCaretPosition(0); });
            original[0] = text;
        }
    }

    static Selection selection(burp.api.montoya.core.ByteArray contents, int start, int end) {
        Range r = range(start, end);
        return (Selection) Factory.value(Api.obj().on("contents", a -> contents).on("offsets", a -> r), Selection.class,
                "Selection{selectionContents=" + contents + ", startIndexInclusive=" + start + ", endIndexExclusive=" + end + "}", contents, start, end);
    }
}
