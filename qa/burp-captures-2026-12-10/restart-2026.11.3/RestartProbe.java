import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.burpsuite.ShutdownOptions;
import java.awt.*;
import javax.swing.*;
import java.nio.file.*;
import java.util.*;
import java.util.function.Predicate;

/** #1313: does a saved project reopen with a paused task paused and the
 *  same main tab selected? Phase 1 (no marker) resumes task execution,
 *  pauses task 2, selects Repeater and shuts Burp down; phase 2 reads the
 *  state back. A purpose-built probe, not a BApp. */
public class RestartProbe implements BurpExtension {
    static final Path MARK = Path.of("/var/tmp/restart1313/phase1.done");
    static java.util.List<Component> find(Component c, Predicate<Component> p, java.util.List<Component> acc) {
        if (p.test(c)) acc.add(c);
        if (c instanceof Container k) for (Component ch : k.getComponents()) find(ch, p, acc);
        return acc;
    }
    static Component one(Component root, Predicate<Component> p) { var l = find(root, p, new ArrayList<>()); return l.isEmpty() ? null : l.get(0); }
    static String name(Component c) { return c instanceof JComponent j ? j.getName() : null; }
    static String tip(Component c) { return c instanceof JComponent j ? j.getToolTipText() : null; }

    static void state(Frame f, java.util.List<String> out, String ph) {
        JTabbedPane bar = (JTabbedPane) one(f, c -> "burpTabBar".equals(name(c)));
        out.add(ph + ".tab = " + (bar == null ? "none" : bar.getTitleAt(bar.getSelectedIndex())));
        Component warn = one(f, c -> "dashboardTasksPausedWarningBar".equals(name(c)));
        out.add(ph + ".execution_paused_bar = " + (warn != null && warn.isShowing()));
        out.add(ph + ".args = " + String.join(" ", java.lang.management.ManagementFactory.getRuntimeMXBean().getInputArguments()).replaceAll("-D\\S*home\\S*", ""));
        Component all = one(f, c -> "dashboardResumeAllTasksButton".equals(name(c)) || "dashboardPauseAllTasksButton".equals(name(c)));
        out.add(ph + ".all_button = " + (all == null ? "none" : name(all) + " tip=" + tip(all)));
        for (Component e : find(f, c -> name(c) != null && name(c).matches("taskListEntry\\d+") && !name(c).contains("Name") && !name(c).contains("Options"), new ArrayList<>())) {
            JLabel lbl = (JLabel) one(e, c -> "taskListEntryNameLabel".equals(name(c)));
            Component pb = one(e, c -> c instanceof AbstractButton && c.isVisible() && ("Pause".equals(tip(c)) || "Resume".equals(tip(c))));
            StringBuilder desc = new StringBuilder();
            Component d = one(e, c -> "dashboardTaskDescriptionLabel".equals(name(c)));
            if (d != null) for (Component l : find(d, c -> c instanceof JLabel, new ArrayList<>())) { String t = ((JLabel) l).getText(); if (t != null && !t.isBlank()) desc.append(t.trim()).append(' '); }
            out.add(ph + "." + name(e) + " = " + (lbl == null ? "?" : lbl.getText()) + " | button=" + (pb == null ? "none" : tip(pb)) + " | " + desc.toString().trim());
        }
    }

    @Override
    public void initialize(MontoyaApi api) {
        new Thread(() -> {
            java.util.List<String> out = new ArrayList<>();
            boolean phase2 = Files.exists(MARK);
            String ph = phase2 ? "rp2" : "rp1";
            try {
                Thread.sleep(10000);
                Frame f = api.userInterface().swingUtils().suiteFrame();
                out.add(ph + ".version = " + api.burpSuite().version());
                SwingUtilities.invokeAndWait(() -> state(f, out, ph + ".start"));
                if (phase2) { Thread.sleep(15000); SwingUtilities.invokeAndWait(() -> state(f, out, ph + ".later")); }
                if (!phase2) {
                    SwingUtilities.invokeAndWait(() -> {
                        Component all = one(f, c -> "dashboardResumeAllTasksButton".equals(name(c)));
                        if (all instanceof AbstractButton b) b.doClick();
                    });
                    Thread.sleep(1500);
                    SwingUtilities.invokeAndWait(() -> {
                        Component e2 = one(f, c -> "taskListEntry2".equals(name(c)));
                        Component pb = e2 == null ? null : one(e2, c -> c instanceof AbstractButton && c.isVisible() && "Pause".equals(tip(c)));
                        if (pb instanceof AbstractButton b) b.doClick();
                    });
                    final Point[] at = new Point[1];
                    SwingUtilities.invokeAndWait(() -> {
                        JTabbedPane bar = (JTabbedPane) one(f, c -> "burpTabBar".equals(name(c)));
                        Rectangle r = bar.getBoundsAt(bar.indexOfTab("Repeater"));
                        Point p = new Point(r.x + r.width / 2, r.y + r.height / 2);
                        SwingUtilities.convertPointToScreen(p, bar);
                        at[0] = p;
                    });
                    Robot robot = new Robot();
                    robot.mouseMove(at[0].x, at[0].y);
                    robot.delay(300);
                    robot.mousePress(java.awt.event.InputEvent.BUTTON1_DOWN_MASK);
                    robot.delay(100);
                    robot.mouseRelease(java.awt.event.InputEvent.BUTTON1_DOWN_MASK);
                    out.add(ph + ".clicked_at = " + at[0].x + "," + at[0].y);
                    Thread.sleep(2000);
                    SwingUtilities.invokeAndWait(() -> state(f, out, ph + ".before_exit"));
                }
            } catch (Throwable e) { out.add("FAILED " + e); }
            out.add(ph + ".done = ok");
            try { Files.writeString(Path.of("/var/tmp/restart1313/burp-out.txt"), String.join("\n", out) + "\n"); if (!phase2) Files.writeString(MARK, "1"); } catch (Exception e) { }
            if (!phase2) { try { Thread.sleep(1500); } catch (InterruptedException e) { } 
                Thread clicker = new Thread(() -> {
                    for (int i = 0; i < 60; i++) {
                        try { Thread.sleep(500); SwingUtilities.invokeAndWait(() -> {
                            for (Window w : Window.getWindows()) if (w.isShowing() && w instanceof Dialog) {
                                Component yes = one(w, c -> c instanceof AbstractButton b && b.getText() != null && b.getText().matches("(?i)yes|ok|exit|close"));
                                if (yes instanceof AbstractButton b) b.doClick();
                            }
                        }); } catch (Exception e) { }
                    }
                });
                clicker.setDaemon(true); clicker.start();
                api.burpSuite().shutdown(); }
        }, "restart-probe").start();
    }
}
