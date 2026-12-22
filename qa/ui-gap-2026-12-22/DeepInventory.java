import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.requests.HttpRequest;
import java.awt.*;
import java.awt.event.InputEvent;
import java.awt.event.KeyEvent;
import javax.swing.*;
import javax.swing.event.MenuEvent;
import javax.swing.event.MenuListener;
import javax.swing.table.*;
import javax.swing.text.JTextComponent;
import javax.swing.tree.TreePath;
import java.nio.file.*;
import java.util.*;
import java.util.List;

/** A deep text inventory of Burp's UI for the WebProbe gap review (2026-12-22):
 *  the menu bar, every main tab and its nested sub-tabs, context menus of
 *  tables, trees and editors, the Settings pages and a few dialogs. Text only,
 *  no class names. Purpose-built, not a BApp. */
public class DeepInventory implements BurpExtension {
    static final Path OUT = Path.of("/var/tmp/deepinv/burp-out.txt");
    static final List<String> out = Collections.synchronizedList(new ArrayList<>());
    static Robot robot;
    static Frame frame;

    static String name(Component c) { return c instanceof JComponent j ? j.getName() : null; }
    static String clean(String s) { return s == null ? "" : s.replaceAll("<[^>]+>", " ").replaceAll("&nbsp;", " ").replaceAll("\\s+", " ").trim(); }
    static void edt(Runnable r) { try { SwingUtilities.invokeAndWait(r); } catch (Exception e) { out.add("  !edt " + e); } }
    static void nap(int ms) { try { Thread.sleep(ms); } catch (InterruptedException e) { } }
    static void flush() { try { Files.writeString(OUT, String.join("\n", out) + "\n"); } catch (Exception e) { } }

    /** Lines for one showing subtree; stops at nested tabbed panes, which are returned in tabs. */
    static void walk(Component c, List<String> lines, Set<String> seen, List<JTabbedPane> tabs, List<Component> popTargets, boolean top) {
        if (c == null || !c.isShowing()) return;
        String line = null;
        if (c instanceof JTabbedPane t && !"burpTabBar".equals(name(c))) {
            StringBuilder b = new StringBuilder("tabs: ");
            for (int i = 0; i < t.getTabCount(); i++) b.append(i == t.getSelectedIndex() ? "*" : "").append(clean(t.getTitleAt(i))).append(" | ");
            line = b.toString();
            add(lines, seen, line); tabs.add(t); return;
        }
        else if (c instanceof JCheckBox b) line = "check: " + clean(b.getText()) + (b.isSelected() ? " [x]" : " [ ]") + tip(b);
        else if (c instanceof JRadioButton b) line = "radio: " + clean(b.getText()) + (b.isSelected() ? " (o)" : " ( )") + tip(b);
        else if (c instanceof JToggleButton b && (!clean(b.getText()).isEmpty() || b.getToolTipText() != null)) line = "toggle: " + clean(b.getText()) + (b.isSelected() ? " [on]" : " [off]") + tip(b);
        else if (c instanceof AbstractButton b && !(c instanceof JMenuItem) && (!clean(b.getText()).isEmpty() || b.getToolTipText() != null)) line = "button: " + clean(b.getText()) + tip(b) + (b.isEnabled() ? "" : " (disabled)");
        else if (c instanceof JLabel l && !clean(l.getText()).isEmpty()) line = "label: " + clean(l.getText()) + (l.getToolTipText() != null ? " (tip: " + clean(l.getToolTipText()) + ")" : "");
        else if (c instanceof JTable t) {
            StringBuilder b = new StringBuilder("table: ");
            TableColumnModel m = t.getColumnModel();
            for (int i = 0; i < m.getColumnCount(); i++) b.append(clean(String.valueOf(m.getColumn(i).getHeaderValue()))).append(" | ");
            b.append("(rows: ").append(Math.min(t.getRowCount(), 999)).append(")");
            line = b.toString();
            popTargets.add(t);
        }
        else if (c instanceof JTree t) { line = "tree: " + t.getRowCount() + " rows"; popTargets.add(t); }
        else if (c instanceof JList<?> l) {
            StringBuilder b = new StringBuilder("list: ");
            ListModel<?> m = l.getModel();
            for (int i = 0; i < Math.min(m.getSize(), 40); i++) b.append(clean(String.valueOf(m.getElementAt(i)))).append(" | ");
            line = b.toString();
        }
        else if (c instanceof JComboBox<?> cb) {
            StringBuilder b = new StringBuilder("combo: ");
            for (int i = 0; i < Math.min(cb.getItemCount(), 60); i++) { Object o = cb.getItemAt(i); b.append(o == cb.getSelectedItem() ? "*" : "").append(clean(String.valueOf(o))).append(" | "); }
            line = b.toString() + tip(cb);
        }
        else if (c instanceof JSpinner s) line = "spinner: " + s.getValue() + tip(s);
        else if (c instanceof JSlider s) line = "slider: " + s.getValue() + tip(s);
        else if (c instanceof JTextField f) { line = "field: " + (name(f) != null ? name(f) : "") + (f.getText() != null && !f.getText().isBlank() && f.getText().length() < 80 ? " = " + clean(f.getText()) : "") + tip(f); }
        else if (c instanceof JTextComponent tc) {
            String s = clean(tc.getText());
            if (!tc.isEditable() && !s.isEmpty() && s.length() < 400) line = "text: " + s;
            else if (tc.isEditable()) { line = "editor" + (name(tc) != null ? ": " + name(tc) : ""); popTargets.add(tc); }
        }
        add(lines, seen, line);
        if (c instanceof Container k) for (Component ch : k.getComponents()) walk(ch, lines, seen, tabs, popTargets, false);
    }
    static String tip(JComponent c) { return c.getToolTipText() != null && !clean(c.getToolTipText()).isEmpty() ? " (tip: " + clean(c.getToolTipText()) + ")" : ""; }
    static void add(List<String> lines, Set<String> seen, String line) { if (line != null) { line = line.trim(); if (line.length() > 500) line = line.substring(0, 500) + "..."; if (seen.add(line)) lines.add("  " + line); } }

    static void menuLines(MenuElement e, String path, List<String> lines, int depth) {
        if (depth > 6) return;
        Component c = e.getComponent();
        String here = path;
        if (c instanceof JMenu m) {
            here = path.isEmpty() ? clean(m.getText()) : path + " > " + clean(m.getText());
            if (!path.isEmpty() || depth > 0) lines.add("  menu: " + here + " >" + (m.isEnabled() ? "" : " (disabled)"));
            try { for (MenuListener l : m.getMenuListeners()) l.menuSelected(new MenuEvent(m)); } catch (Throwable t) { }
            for (Component ch : m.getMenuComponents()) if (ch instanceof MenuElement me) menuLines(me, here, lines, depth + 1); else if (ch instanceof JSeparator) lines.add("  menu: " + here + " > ----");
            return;
        }
        if (c instanceof JMenuItem i) {
            String t = clean(i.getText());
            KeyStroke ks = i.getAccelerator();
            String kind = i instanceof JCheckBoxMenuItem cb ? (cb.isSelected() ? " [x]" : " [ ]") : i instanceof JRadioButtonMenuItem rb ? (rb.isSelected() ? " (o)" : " ( )") : "";
            if (!t.isEmpty()) lines.add("  menu: " + (path.isEmpty() ? "" : path + " > ") + t + kind + (ks != null ? " {" + ks.toString().replace("pressed ", "") + "}" : "") + (i.isEnabled() ? "" : " (disabled)"));
            return;
        }
        if (c instanceof JPopupMenu p) { for (Component ch : p.getComponents()) if (ch instanceof MenuElement me) menuLines(me, path, lines, depth + 1); else if (ch instanceof JSeparator) lines.add("  menu: " + (path.isEmpty() ? "" : path + " > ") + "----"); return; }
        for (MenuElement ch : e.getSubElements()) menuLines(ch, here, lines, depth + 1);
    }

    /** Lines of whatever popup is open: a JPopupMenu, or a custom popup window that opened since 'before'. */
    static void popupLines(Set<Window> before, List<String> lines) {
        JPopupMenu p = showingPopup();
        if (p != null) { menuLines(p, "", lines, 0); if (!lines.isEmpty()) return; }
        for (Window w : Window.getWindows()) if (w.isShowing() && w != frame && !before.contains(w) && !(w instanceof Dialog) && !(w instanceof Frame)) generic(w, lines, new LinkedHashSet<>(), 0);
    }
    static void generic(Component c, List<String> lines, Set<String> seen, int depth) {
        if (c == null || depth > 12) return;
        if (c instanceof JMenu || c instanceof JPopupMenu) { List<String> l = new ArrayList<>(); menuLines((MenuElement) c, "", l, c instanceof JMenu ? 1 : 0); for (String s : l) if (seen.add(s)) lines.add(s); return; }
        String t = null; boolean sub = false;
        if (c instanceof JMenuItem i) { t = clean(i.getText()); KeyStroke ks = i.getAccelerator(); if (ks != null) t += " {" + ks.toString().replace("pressed ", "") + "}"; if (!i.isEnabled()) t += " (disabled)"; }
        else if (c instanceof AbstractButton b) { t = clean(b.getText()); if (!b.isEnabled() && !t.isEmpty()) t += " (disabled)"; }
        else if (c instanceof JLabel l) t = clean(l.getText());
        if (t != null && !t.isEmpty() && seen.add(t)) lines.add("  menu: " + t);
        if (c instanceof Container k) for (Component ch : k.getComponents()) generic(ch, lines, seen, depth + 1);
    }

    static JPopupMenu showingPopup() {
        MenuElement[] p = MenuSelectionManager.defaultManager().getSelectedPath();
        if (p.length > 0 && p[0] instanceof JPopupMenu pm && pm.isShowing()) return pm;
        for (Window w : Window.getWindows()) { JPopupMenu f = findPopup(w); if (f != null) return f; }
        return null;
    }
    static JPopupMenu findPopup(Component c) {
        if (c instanceof JPopupMenu p && p.isShowing()) return p;
        if (c instanceof Container k) for (Component ch : k.getComponents()) { JPopupMenu r = findPopup(ch); if (r != null) return r; }
        return null;
    }

    /** Right-click a target with the real mouse and record the menu that opens. */
    static void popup(Component target, String label) {
        final Point[] at = new Point[1];
        edt(() -> {
            try {
                if (!target.isShowing()) return;
                Point o = target.getLocationOnScreen();
                if (target instanceof JTable t) {
                    if (t.getRowCount() == 0) return;
                    int col = Math.min(1, t.getColumnCount() - 1);
                    for (int i = 0; i < t.getColumnCount(); i++) if (t.getColumnClass(i) != Boolean.class) { col = i; break; }
                    Rectangle r = t.getCellRect(0, col, true);
                    Rectangle vis = t.getVisibleRect();
                    if (!vis.intersects(r)) return;
                    at[0] = new Point(o.x + r.x + Math.min(r.width / 2, 30), o.y + r.y + r.height / 2);
                } else if (target instanceof JTree t) {
                    if (t.getRowCount() == 0) return;
                    Rectangle r = t.getRowBounds(0);
                    at[0] = new Point(o.x + r.x + Math.min(r.width / 2, 20), o.y + r.y + r.height / 2);
                } else {
                    at[0] = new Point(o.x + Math.min(target.getWidth() / 2, 60), o.y + Math.min(target.getHeight() / 2, 30));
                }
            } catch (Throwable e) { out.add("  !popup " + label + ": " + e); }
        });
        if (at[0] == null) { if (target instanceof JTable t && t.getRowCount() > 0) out.add("  (no point for " + label + ")"); return; }
        Rectangle scr = new Rectangle(Toolkit.getDefaultToolkit().getScreenSize());
        if (!scr.contains(at[0])) return;
        robot.mouseMove(at[0].x, at[0].y); nap(300);
        final Set<Window> before = new HashSet<>();
        edt(() -> before.addAll(showingWindows()));
        robot.mousePress(InputEvent.BUTTON3_DOWN_MASK); nap(100); robot.mouseRelease(InputEvent.BUTTON3_DOWN_MASK); nap(1500);
        List<String> lines = new ArrayList<>();
        edt(() -> popupLines(before, lines));
        // Submenus of a custom popup open on hover: visit each item once.
        if (!lines.isEmpty()) hoverSubmenus(before, lines);
        if (!lines.isEmpty()) { out.add("  context menu on " + label + ":"); for (String l : lines) out.add("  " + l); }
        else if (target instanceof JTable || target instanceof JTree) out.add("  (no context menu on " + label + " at " + at[0].x + "," + at[0].y + ")");
        edt(() -> MenuSelectionManager.defaultManager().clearSelectedPath());
        robot.keyPress(KeyEvent.VK_ESCAPE); robot.keyRelease(KeyEvent.VK_ESCAPE); nap(250);
    }

    /** Hover every row of an open custom popup; a row that opens another popup window is a submenu. */
    static void hoverSubmenus(Set<Window> before, List<String> lines) {
        final List<Component> rows = new ArrayList<>(); final Window[] pop = new Window[1];
        edt(() -> { for (Window w : Window.getWindows()) if (w.isShowing() && w != frame && !before.contains(w) && !(w instanceof Dialog) && !(w instanceof Frame)) { pop[0] = w; collectRows(w, rows); break; } });
        if (pop[0] == null || rows.isEmpty() || rows.size() > 60) return;
        Set<Window> withPopup = new HashSet<>(before); withPopup.add(pop[0]);
        List<String> extra = new ArrayList<>();
        for (Component row : rows) {
            final Point[] at = new Point[1]; final String[] label = new String[1];
            edt(() -> { try { if (!row.isShowing()) return; Point o = row.getLocationOnScreen(); at[0] = new Point(o.x + Math.min(row.getWidth() / 2, 80), o.y + row.getHeight() / 2); label[0] = row instanceof AbstractButton b ? clean(b.getText()) : row instanceof JLabel l ? clean(l.getText()) : ""; } catch (Throwable e) { } });
            if (at[0] == null || label[0] == null || label[0].isEmpty()) continue;
            robot.mouseMove(at[0].x, at[0].y); nap(650);
            List<String> sub = new ArrayList<>();
            edt(() -> { for (Window w : Window.getWindows()) if (w.isShowing() && w != frame && !withPopup.contains(w) && !(w instanceof Dialog) && !(w instanceof Frame)) generic(w, sub, new LinkedHashSet<>(), 0); });
            for (String s : sub) extra.add("  menu: " + label[0] + " > " + s.replaceFirst("^\s*menu: ", ""));
        }
        lines.addAll(extra);
    }
    static void collectRows(Component c, List<Component> rows) {
        if ((c instanceof AbstractButton b && !clean(b.getText()).isEmpty()) || (c instanceof JLabel l && !clean(l.getText()).isEmpty() && !(c.getParent() instanceof AbstractButton))) { rows.add(c); return; }
        if (c instanceof Container k) for (Component ch : k.getComponents()) collectRows(ch, rows);
    }

    static String describe(Component c) {
        if (c instanceof JTable t) { StringBuilder b = new StringBuilder("table ["); TableColumnModel m = t.getColumnModel(); for (int i = 0; i < Math.min(4, m.getColumnCount()); i++) b.append(clean(String.valueOf(m.getColumn(i).getHeaderValue()))).append(i < 3 ? ", " : ""); return b + "...]"; }
        if (c instanceof JTree) return "tree";
        return "editor" + (name(c) != null ? " " + name(c) : "");
    }

    /** One section: its controls, its context menus, then each nested tab in turn. */
    static void explore(Component root, String path, int depth, boolean popups) {
        List<String> lines = new ArrayList<>(); List<JTabbedPane> tabs = new ArrayList<>(); List<Component> targets = new ArrayList<>();
        edt(() -> walk(root, lines, new LinkedHashSet<>(), tabs, targets, true));
        out.add("## " + path);
        out.addAll(lines);
        if (popups) {
            int tables = 0, editors = 0, trees = 0;
            for (Component t : targets) {
                if (t instanceof JTable && tables++ < 3) popup(t, describe(t));
                else if (t instanceof JTree && trees++ < 2) popup(t, describe(t));
                else if (t instanceof JTextComponent && editors++ < 2) popup(t, describe(t));
            }
        }
        flush();
        if (depth >= 4) return;
        for (JTabbedPane tp : tabs) {
            final int[] n = new int[2];
            edt(() -> { n[0] = tp.getTabCount(); n[1] = tp.getSelectedIndex(); });
            if (popups && n[0] > 0) tabStripPopup(tp, path);
            int numeric = 0;
            for (int j = 0; j < Math.min(n[0], 14); j++) {
                final int k = j; final String[] title = new String[1]; final Component[] comp = new Component[1];
                edt(() -> title[0] = clean(tp.getTitleAt(k)));
                if (title[0].matches("\\d+( ×)?") && numeric++ > 0) continue;
                if (title[0].equals("+") || title[0].equals("...") || title[0].isEmpty()) continue;
                edt(() -> { try { if (tp.isEnabledAt(k)) tp.setSelectedIndex(k); } catch (Throwable e) { } });
                nap(900);
                edt(() -> comp[0] = tp.getSelectedIndex() == k ? tp.getComponentAt(k) : null);
                if (comp[0] != null) explore(comp[0], path + " > " + title[0], depth + 1, popups);
            }
            edt(() -> { try { if (n[1] >= 0) tp.setSelectedIndex(n[1]); } catch (Throwable e) { } });
            nap(300);
        }
    }

    /** Right-click the first tab header of a strip (Repeater, Intruder tabs have a menu there). */
    static void tabStripPopup(JTabbedPane tp, String path) {
        final Point[] at = new Point[1]; final String[] title = new String[1];
        edt(() -> { try { if (!tp.isShowing()) return; Rectangle r = tp.getBoundsAt(0); if (r == null) return; Point o = tp.getLocationOnScreen(); at[0] = new Point(o.x + r.x + r.width / 2, o.y + r.y + r.height / 2); title[0] = clean(tp.getTitleAt(0)); } catch (Throwable e) { } });
        if (at[0] == null) return;
        robot.mouseMove(at[0].x, at[0].y); nap(120);
        final Set<Window> before = new HashSet<>();
        edt(() -> before.addAll(showingWindows()));
        robot.mousePress(InputEvent.BUTTON3_DOWN_MASK); nap(100); robot.mouseRelease(InputEvent.BUTTON3_DOWN_MASK); nap(1200);
        List<String> lines = new ArrayList<>();
        edt(() -> popupLines(before, lines));
        if (!lines.isEmpty()) { out.add("  context menu on tab header '" + title[0] + "' (" + path + "):"); for (String l : lines) out.add("  " + l); }
        edt(() -> MenuSelectionManager.defaultManager().clearSelectedPath());
        robot.keyPress(KeyEvent.VK_ESCAPE); robot.keyRelease(KeyEvent.VK_ESCAPE); nap(250);
    }

    static AbstractButton findButton(Component c, String text) {
        if (c instanceof AbstractButton b && c.isShowing() && text.equals(clean(b.getText()))) return b;
        if (c instanceof Container k) for (Component ch : k.getComponents()) { AbstractButton r = findButton(ch, text); if (r != null) return r; }
        return null;
    }
    static <T> T findFirst(Component c, Class<T> cls) {
        if (cls.isInstance(c) && c.isShowing()) return cls.cast(c);
        if (c instanceof Container k) for (Component ch : k.getComponents()) { T r = findFirst(ch, cls); if (r != null) return r; }
        return null;
    }
    static List<Window> otherWindows(Set<Window> before) {
        List<Window> r = new ArrayList<>();
        for (Window w : Window.getWindows()) if (w.isShowing() && w != frame && !before.contains(w) && (w instanceof JDialog || w instanceof JFrame)) r.add(w);
        return r;
    }
    static Set<Window> showingWindows() { Set<Window> s = new HashSet<>(); for (Window w : Window.getWindows()) if (w.isShowing()) s.add(w); return s; }

    /** Press a button, record the window that opens (its nav list or tree page by page), close it. */
    static JMenuItem findMenuItem(MenuElement e, String text) {
        if (e.getComponent() instanceof JMenuItem i && !(i instanceof JMenu) && text.equals(clean(i.getText()))) return i;
        if (e.getComponent() instanceof JMenu m) { for (Component ch : m.getMenuComponents()) if (ch instanceof MenuElement me) { JMenuItem r = findMenuItem(me, text); if (r != null) return r; } return null; }
        for (MenuElement ch : e.getSubElements()) { JMenuItem r = findMenuItem(ch, text); if (r != null) return r; }
        return null;
    }

    static void dialog(Component scope, String buttonText, String path) {
        final AbstractButton[] b = new AbstractButton[1];
        edt(() -> { b[0] = findButton(scope, buttonText); if (b[0] == null && frame instanceof JFrame jf && jf.getJMenuBar() != null) b[0] = findMenuItem(jf.getJMenuBar(), buttonText); });
        if (b[0] == null || !b[0].isEnabled()) { out.add("## " + path + " (button not found or disabled)"); return; }
        Set<Window> before = showingWindows();
        SwingUtilities.invokeLater(() -> b[0].doClick());
        List<Window> opened = new ArrayList<>();
        for (int t = 0; t < 6 && opened.isEmpty(); t++) { nap(1500); edt(() -> opened.addAll(otherWindows(before))); }
        for (Window w : opened) {
            final String[] title = new String[1];
            edt(() -> title[0] = w instanceof Dialog d ? d.getTitle() : w instanceof Frame f ? f.getTitle() : "");
            window(w, path + " [" + clean(title[0]) + "]");
            SwingUtilities.invokeLater(w::dispose);
            nap(600);
        }
        if (opened.isEmpty()) out.add("## " + path + " (no window opened)");
        flush();
    }

    static void window(Window w, String path) {
        final JTree[] tree = new JTree[1]; final JList<?>[] list = new JList<?>[1];
        edt(() -> { tree[0] = findFirst(w, JTree.class); list[0] = findFirst(w, JList.class); });
        if (tree[0] != null) {
            final int[] rows = new int[1];
            edt(() -> { for (int i = 0; i < tree[0].getRowCount(); i++) tree[0].expandRow(i); rows[0] = tree[0].getRowCount(); });
            for (int r = 0; r < Math.min(rows[0], 120); r++) {
                final int k = r; final String[] p = new String[1];
                edt(() -> { TreePath tp = tree[0].getPathForRow(k); StringBuilder sb = new StringBuilder(); if (tp != null) for (Object o : tp.getPath()) { String s = clean(String.valueOf(o)); if (!s.isEmpty()) sb.append(sb.length() > 0 ? " > " : "").append(s); } p[0] = sb.toString(); tree[0].setSelectionRow(k); });
                nap(700);
                explore(w, path + " > " + p[0], 3, false);
            }
        } else if (list[0] != null) {
            final int[] rows = new int[1];
            edt(() -> rows[0] = list[0].getModel().getSize());
            if (rows[0] > 0 && rows[0] <= 12) {
                for (int r = 0; r < rows[0]; r++) {
                    final int k = r; final String[] p = new String[1];
                    edt(() -> { p[0] = clean(String.valueOf(list[0].getModel().getElementAt(k))); list[0].setSelectedIndex(k); });
                    nap(700);
                    explore(w, path + " > " + p[0], 2, false);
                }
            } else explore(w, path, 2, false);
        } else {
            explore(w, path, 2, false);
            // A wizard: walk each step behind "Next".
            for (int step = 2; step <= 7; step++) {
                final AbstractButton[] next = new AbstractButton[1];
                edt(() -> next[0] = findButton(w, "Next"));
                if (next[0] == null || !next[0].isEnabled() || !w.isShowing()) break;
                SwingUtilities.invokeLater(() -> next[0].doClick());
                nap(1200);
                explore(w, path + " > step " + step, 2, false);
            }
        }
    }

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("DeepInventory");
        new Thread(() -> {
            try {
                for (int i = 0; i < 90 && !Files.exists(Path.of("/var/tmp/deepinv/seeded")); i++) nap(1000);
                nap(3000);
                robot = new Robot();
                frame = api.userInterface().swingUtils().suiteFrame();
                out.add("version = " + api.burpSuite().version().toString().replaceAll("-\\d+$", ""));
                edt(() -> { frame.setExtendedState(Frame.NORMAL); frame.setBounds(0, 0, 1900, 1040); frame.toFront(); });
                nap(1500);
                // Resume task execution so the site map fills from the proxy.
                edt(() -> { AbstractButton r = findButton(frame, "Resume"); if (r != null) r.doClick(); });
                // Give every tool something to show.
                try {
                    for (int i = 0; i < 60 && api.proxy().history().isEmpty(); i++) nap(1000);
                    var hist = api.proxy().history();
                    out.add("proxy history rows = " + hist.size());
                    if (!hist.isEmpty()) {
                        var rr = hist.get(0);
                        HttpRequest req = rr.finalRequest();
                        api.repeater().sendToRepeater(req, "inv");
                        api.intruder().sendToIntruder(req);
                        api.comparer().sendToComparer(req.toByteArray());
                        if (rr.originalResponse() != null) api.comparer().sendToComparer(rr.originalResponse().toByteArray());
                        api.decoder().sendToDecoder(req.toByteArray());
                        api.organizer().sendToOrganizer(req);
                        api.scope().includeInScope(req.url());
                        for (var h : hist) { try { api.siteMap().add(burp.api.montoya.http.message.HttpRequestResponse.httpRequestResponse(h.finalRequest(), h.originalResponse())); } catch (Throwable e) { } }
                    }
                } catch (Throwable e) { out.add("!seed " + e); }
                nap(2500);

                // 1. Menu bar.
                out.add("# MENU BAR");
                edt(() -> { JMenuBar mb = frame instanceof JFrame jf ? jf.getJMenuBar() : null; if (mb == null) mb = findFirst(frame, JMenuBar.class); List<String> lines = new ArrayList<>(); if (mb != null) for (int i = 0; i < mb.getMenuCount(); i++) { JMenu m = mb.getMenu(i); if (m != null) { lines.add("  menu: " + clean(m.getText()) + " >"); menuLines(m, "", lines, 0); } } out.addAll(lines); });
                flush();

                // 2. Main tabs.
                final JTabbedPane[] bar = new JTabbedPane[1];
                edt(() -> bar[0] = find(frame));
                final int[] n = new int[1];
                edt(() -> n[0] = bar[0].getTabCount());
                out.add("# TOP BAR");
                edt(() -> { List<String> lines = new ArrayList<>(); for (Component c : top(frame, bar[0])) walk(c, lines, new LinkedHashSet<>(), new ArrayList<>(), new ArrayList<>(), true); out.addAll(lines); });
                for (int i = 0; i < n[0]; i++) {
                    final int k = i; final String[] title = new String[1]; final Component[] comp = new Component[1];
                    edt(() -> { bar[0].setSelectedIndex(k); title[0] = clean(bar[0].getTitleAt(k)); });
                    nap(2500);
                    edt(() -> comp[0] = bar[0].getComponentAt(k));
                    out.add("# TAB " + title[0]);
                    explore(comp[0], title[0], 0, true);
                    if (title[0].equals("Dashboard")) { dialog(comp[0], "New scan", "Dashboard > New scan"); dialog(comp[0], "New live task", "Dashboard > New live task"); }
                }

                // 3. Settings.
                out.add("# SETTINGS");
                edt(() -> bar[0].setSelectedIndex(0));
                nap(800);
                dialog(frame, "Settings", "Settings");
            } catch (Throwable e) { out.add("FAILED " + e); for (StackTraceElement s : e.getStackTrace()) out.add("   at " + s); }
            out.add("inv.done = ok");
            flush();
        }, "deep-inventory").start();
    }

    /** Showing components outside the tab bar's content (the top strip: Settings, search). */
    static List<Component> top(Component f, JTabbedPane bar) {
        List<Component> r = new ArrayList<>();
        Container p = bar.getParent();
        while (p != null && !(p instanceof JRootPane)) { for (Component c : p.getComponents()) if (c != bar && !SwingUtilities.isDescendingFrom(bar, c)) r.add(c); p = p.getParent(); }
        return r;
    }
    static JTabbedPane find(Component c) {
        if (c instanceof JTabbedPane t && "burpTabBar".equals(name(c))) return t;
        if (c instanceof Container k) for (Component ch : k.getComponents()) { JTabbedPane r = find(ch); if (r != null) return r; }
        return null;
    }
}
