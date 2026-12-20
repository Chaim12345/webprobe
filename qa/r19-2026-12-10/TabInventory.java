import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import java.awt.*;
import javax.swing.*;
import javax.swing.table.*;
import java.nio.file.*;
import java.util.*;

/** #1306: a text inventory of every main tab (sub-tabs, labels, buttons,
 *  check boxes, table columns), with no class names, so two Burp builds
 *  can be diffed. Purpose-built, not a BApp. */
public class TabInventory implements BurpExtension {
    static String name(Component c) { return c instanceof JComponent j ? j.getName() : null; }
    static void walk(Component c, java.util.List<String> out, Set<String> seen) {
        if (!c.isShowing()) return;
        String line = null;
        if (c instanceof JTabbedPane t && !"burpTabBar".equals(name(c))) { StringBuilder b = new StringBuilder("tabs: "); for (int i = 0; i < t.getTabCount(); i++) b.append(i == t.getSelectedIndex() ? "*" : "").append(t.getTitleAt(i)).append(" | "); line = b.toString(); }
        else if (c instanceof JCheckBox b) line = "check: " + b.getText() + (b.isSelected() ? " [x]" : " [ ]");
        else if (c instanceof JRadioButton b) line = "radio: " + b.getText() + (b.isSelected() ? " (o)" : " ( )");
        else if (c instanceof AbstractButton b && ((b.getText() != null && !b.getText().isBlank()) || b.getToolTipText() != null)) line = "button: " + (b.getText() == null || b.getText().isBlank() ? "" : b.getText().trim()) + (b.getToolTipText() != null ? " (tip: " + b.getToolTipText() + ")" : "");
        else if (c instanceof JLabel l && l.getText() != null && !l.getText().isBlank()) line = "label: " + l.getText().trim();
        else if (c instanceof JTable t) { StringBuilder b = new StringBuilder("table: "); TableColumnModel m = t.getColumnModel(); for (int i = 0; i < m.getColumnCount(); i++) b.append(m.getColumn(i).getHeaderValue()).append(" | "); line = b.toString(); }
        else if (c instanceof JTextField f && name(f) != null) line = "field: " + name(f);
        else if (c instanceof JComboBox<?> cb && cb.getSelectedItem() != null) line = "combo: " + cb.getSelectedItem();
        if (line != null) { line = line.replaceAll("<[^>]+>", "").replaceAll("\\s+", " ").trim(); if (seen.add(line)) out.add("  " + line); }
        if (c instanceof Container k) for (Component ch : k.getComponents()) walk(ch, out, seen);
    }
    @Override
    public void initialize(MontoyaApi api) {
        new Thread(() -> {
            java.util.List<String> out = new ArrayList<>();
            try {
                Thread.sleep(10000);
                Frame f = api.userInterface().swingUtils().suiteFrame();
                out.add("version = " + api.burpSuite().version().toString().replaceAll("-\\d+$", ""));
                final JTabbedPane[] bar = new JTabbedPane[1];
                SwingUtilities.invokeAndWait(() -> bar[0] = find(f));
                int n = bar[0].getTabCount();
                for (int i = 0; i < n; i++) {
                    final int k = i;
                    SwingUtilities.invokeAndWait(() -> bar[0].setSelectedIndex(k));
                    Thread.sleep(2500);
                    SwingUtilities.invokeAndWait(() -> {
                        out.add("== " + bar[0].getTitleAt(k));
                        walk(bar[0].getComponentAt(k), out, new LinkedHashSet<>());
                    });
                }
            } catch (Throwable e) { out.add("FAILED " + e); }
            out.add("inv.done = ok");
            try { Files.writeString(Path.of("/var/tmp/tabinv/burp-out.txt"), String.join("\n", out) + "\n"); } catch (Exception e) { }
        }, "tab-inventory").start();
    }
    static JTabbedPane find(Component c) {
        if (c instanceof JTabbedPane t && "burpTabBar".equals(name(c))) return t;
        if (c instanceof Container k) for (Component ch : k.getComponents()) { JTabbedPane r = find(ch); if (r != null) return r; }
        return null;
    }
}
