// Settings.java: Montoya's settings panels (SettingsPanelBuilder,
// SettingsPanelSetting, SettingsPanelWithData) as Burp 2026.7 builds them
// (burp.Zria, Zcv3 and its subclasses, Zxu1): the same validation, values
// that read as ""/false/0 until the panel is registered, and storage by the
// panel's persistence: NONE in memory, PROJECT_SETTINGS in the project,
// USER_SETTINGS in a file beside the extension's preferences. Neither is
// visible through extensionData() or preferences(), as in Burp.

import burp.api.montoya.ui.settings.SettingsPanelBuilder;
import burp.api.montoya.ui.settings.SettingsPanelPersistence;
import burp.api.montoya.ui.settings.SettingsPanelSetting;
import burp.api.montoya.ui.settings.SettingsPanelWithData;

import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JSpinner;
import javax.swing.JTextField;
import javax.swing.SpinnerNumberModel;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;

final class Settings {
    private Settings() {}

    enum Type { STRING, INTEGER, BOOLEAN, LIST }

    /** One setting: its optional header, name, type, default and choices. */
    static final class Setting implements SettingsPanelSetting {
        final String header, name;
        final Type type;
        final Object dflt;
        final List<String> options;

        Setting(String header, String name, Type type, Object dflt, List<String> options) {
            if (name == null || name.isEmpty()) throw new IllegalArgumentException("Setting name cannot be null or empty");
            this.header = header;
            this.name = name;
            this.type = type;
            this.dflt = dflt;
            this.options = options;
        }
    }

    static String header(String h) {
        if (h == null || h.isBlank()) throw new IllegalArgumentException("Setting header cannot be null or empty");
        return h;
    }

    // MontoyaObjectFactory's setting factories (burp.Zcv3).
    static SettingsPanelSetting create(String method, Object[] a) {
        switch (method) {
            case "stringSetting":
                if (a.length == 1) return new Setting(null, (String) a[0], Type.STRING, "", null);
                if (a.length == 2) return new Setting(null, (String) a[0], Type.STRING, a[1], null);
                return new Setting(header((String) a[0]), (String) a[1], Type.STRING, a[2], null);
            case "integerSetting":
                if (a.length == 1) return new Setting(null, (String) a[0], Type.INTEGER, 0, null);
                if (a.length == 2 && a[1] instanceof Integer i) return new Setting(null, (String) a[0], Type.INTEGER, i, null);
                if (a.length == 2) return new Setting(header((String) a[0]), (String) a[1], Type.INTEGER, 0, null);
                return new Setting(header((String) a[0]), (String) a[1], Type.INTEGER, a[2], null);
            case "booleanSetting":
                if (a.length == 1) return new Setting(null, (String) a[0], Type.BOOLEAN, false, null);
                if (a.length == 2 && a[1] instanceof Boolean b) return new Setting(null, (String) a[0], Type.BOOLEAN, b, null);
                if (a.length == 2) return new Setting(header((String) a[0]), (String) a[1], Type.BOOLEAN, false, null);
                return new Setting(header((String) a[0]), (String) a[1], Type.BOOLEAN, a[2], null);
            case "listSetting":
                if (a.length == 2 && a[1] instanceof String[] opts) {
                    if (opts.length == 0) throw new IllegalArgumentException("List setting needs at least one option");
                    return list(null, (String) a[0], Arrays.asList(opts), opts[0]);
                }
                if (a.length == 3) return list(null, (String) a[0], (List<?>) a[1], (String) a[2]);
                return list(header((String) a[0]), (String) a[1], (List<?>) a[2], (String) a[3]);
            default:
                throw Api.unsupported("MontoyaObjectFactory", method);
        }
    }

    private static Setting list(String header, String name, List<?> options, String dflt) {
        if (options == null || options.isEmpty()) throw new IllegalArgumentException("List setting needs at least one option");
        List<String> opts = options.stream().map(String::valueOf).toList();
        if (!opts.contains(dflt)) throw new IllegalArgumentException("Default value must be one of the options");
        return new Setting(header, name, Type.LIST, dflt, opts);
    }

    /** SettingsPanelBuilder (burp.Zria). */
    static final class Builder implements SettingsPanelBuilder {
        private final Map<String, Setting> settings = new LinkedHashMap<>();
        private final Set<String> keywords = new HashSet<>();
        private SettingsPanelPersistence persistence = SettingsPanelPersistence.NONE;
        private String title;
        private String description = "";

        @Override public SettingsPanelBuilder withPersistence(SettingsPanelPersistence p) { persistence = p; return this; }
        @Override public SettingsPanelBuilder withTitle(String t) { title = t; return this; }
        @Override public SettingsPanelBuilder withDescription(String d) { description = d; return this; }
        @Override public SettingsPanelBuilder withSetting(SettingsPanelSetting s) {
            if (!(s instanceof Setting st)) throw new IllegalArgumentException("Received invalid SettingsPanelSetting type, use SettingsPanelSetting factory methods");
            if (settings.containsKey(st.name)) throw new IllegalArgumentException("Setting with name %s already present".formatted(st.name));
            settings.put(st.name, st);
            return this;
        }
        @Override public SettingsPanelBuilder withSettings(SettingsPanelSetting... s) { Arrays.stream(s).forEach(this::withSetting); return this; }
        @Override public SettingsPanelBuilder withKeywords(String... k) { keywords.addAll(Arrays.asList(k)); return this; }
        @Override public SettingsPanelBuilder withKeywords(Collection<String> k) { keywords.addAll(k); return this; }
        @Override public SettingsPanelWithData build() { return new Panel(title, description, persistence, List.copyOf(settings.values()), keywords); }
    }

    /** Where a registered panel keeps its values. */
    interface Values {
        Object get(Setting s);
        void set(Setting s, Object v);
    }

    static final class Memory implements Values {
        private final Map<String, Object> m = new ConcurrentHashMap<>();
        @Override public Object get(Setting s) { return m.get(s.name); }
        @Override public void set(Setting s, Object v) { m.put(s.name, v); }
    }

    /** Values in a Persist store, kind by type. */
    static final class Stored implements Values {
        private final java.util.function.Supplier<Persist.Store> store;
        Stored(java.util.function.Supplier<Persist.Store> store) { this.store = store; }
        private static String kind(Setting s) { return s.type == Type.INTEGER ? "Integer" : s.type == Type.BOOLEAN ? "Boolean" : "String"; }
        @Override public Object get(Setting s) { return store.get().get(kind(s), s.name); }
        @Override public void set(Setting s, Object v) { store.get().put(kind(s), s.name, v); }
    }

    /** SettingsPanelWithData (burp.Zxu1). */
    static final class Panel implements SettingsPanelWithData {
        final String title, description;
        final SettingsPanelPersistence persistence;
        final List<Setting> settings;
        final Set<String> keywords;
        private volatile Values values;
        private JComponent ui;

        Panel(String title, String description, SettingsPanelPersistence persistence, List<Setting> settings, Set<String> keywords) {
            this.title = title;
            this.description = description;
            this.persistence = persistence;
            this.settings = settings;
            this.keywords = keywords;
        }

        /** Registration gives the panel its storage (Burp's Zxu1.Zi). */
        void attach(String owner) {
            String key = title == null || title.isEmpty() ? owner : title;
            if (persistence == SettingsPanelPersistence.PROJECT_SETTINGS) values = new Stored(() -> Persist.projectSettings(key));
            else if (persistence == SettingsPanelPersistence.USER_SETTINGS) values = new Stored(() -> Persist.userSettings(key));
            else values = new Memory();
        }

        private Setting setting(String name) {
            for (Setting s : settings) if (s.name.equals(name)) return s;
            return null;
        }

        Object value(Setting s) {
            Values v = values;
            Object o = v == null ? null : v.get(s);
            return o != null ? o : s.dflt;
        }

        @Override public String getString(String name) {
            if (values == null) return "";
            Setting s = setting(name);
            if (s == null || (s.type != Type.STRING && s.type != Type.LIST)) return "";
            Object o = value(s);
            return o == null ? null : String.valueOf(o);
        }

        @Override public boolean getBoolean(String name) {
            if (values == null) return false;
            Setting s = setting(name);
            return s != null && s.type == Type.BOOLEAN && Boolean.TRUE.equals(value(s));
        }

        @Override public int getInteger(String name) {
            if (values == null) return 0;
            Setting s = setting(name);
            return s != null && s.type == Type.INTEGER && value(s) instanceof Number n ? n.intValue() : 0;
        }

        @Override public Set<String> keywords() { return keywords; }

        @Override public synchronized JComponent uiComponent() {
            if (ui == null) ui = build();
            return ui;
        }

        private JComponent build() {
            JPanel p = new JPanel(new GridBagLayout());
            GridBagConstraints c = new GridBagConstraints();
            int row = 0;
            if (title != null && !title.isEmpty()) {
                JLabel t = new JLabel(title);
                t.setFont(t.getFont().deriveFont(Font.BOLD, t.getFont().getSize2D() + 2f));
                c.gridx = 0; c.gridy = row++; c.gridwidth = 3; c.anchor = GridBagConstraints.WEST; c.insets = new Insets(0, 0, 6, 0);
                p.add(t, c);
            }
            if (description != null && !description.isEmpty()) {
                c.gridx = 0; c.gridy = row++; c.gridwidth = 3; c.anchor = GridBagConstraints.WEST; c.insets = new Insets(0, 0, 10, 0);
                p.add(new JLabel(description), c);
            }
            boolean lastHadHeader = false;
            for (Setting s : settings) {
                c.gridx = 0; c.weightx = 0; c.fill = GridBagConstraints.NONE; c.anchor = GridBagConstraints.WEST;
                boolean head = s.header != null;
                if (head) {
                    JLabel h = new JLabel(s.header);
                    h.setFont(h.getFont().deriveFont(Font.BOLD));
                    c.gridwidth = 2; c.gridy = row++; c.insets = new Insets(row > 1 && !lastHadHeader ? 10 : 0, 0, 0, 0);
                    p.add(h, c);
                }
                c.gridwidth = 1; c.gridy = row++; c.insets = head ? new Insets(2, 0, 20, 30) : new Insets(5, 0, 5, 30);
                p.add(new JLabel(s.name + ":"), c);
                c.gridx = 1; c.fill = GridBagConstraints.HORIZONTAL; c.weightx = 1;
                p.add(editor(s), c);
                c.gridx = 2;
                p.add(new JPanel(), c);
                lastHadHeader = head;
            }
            c.gridx = 0; c.gridy = row; c.weighty = 1; c.gridwidth = 3; c.fill = GridBagConstraints.BOTH;
            p.add(new JPanel(), c);
            return p;
        }

        private void store(Setting s, Object v) {
            Values vs = values;
            if (vs != null) vs.set(s, v);
        }

        private JComponent editor(Setting s) {
            Object v = value(s);
            switch (s.type) {
                case BOOLEAN: {
                    JCheckBox b = new JCheckBox();
                    b.setSelected(Boolean.TRUE.equals(v));
                    b.addActionListener(e -> store(s, b.isSelected()));
                    return b;
                }
                case INTEGER: {
                    JSpinner sp = new JSpinner(new SpinnerNumberModel(v instanceof Number n ? n.intValue() : 0, Integer.MIN_VALUE, Integer.MAX_VALUE, 1));
                    sp.addChangeListener(e -> store(s, ((Number) sp.getValue()).intValue()));
                    return sp;
                }
                case LIST: {
                    JComboBox<String> box = new JComboBox<>(s.options.toArray(new String[0]));
                    box.setSelectedItem(v);
                    box.addActionListener(e -> store(s, String.valueOf(box.getSelectedItem())));
                    return box;
                }
                default: {
                    JTextField f = new JTextField(v == null ? "" : String.valueOf(v), 20);
                    f.getDocument().addDocumentListener(new DocumentListener() {
                        @Override public void insertUpdate(DocumentEvent e) { store(s, f.getText()); }
                        @Override public void removeUpdate(DocumentEvent e) { store(s, f.getText()); }
                        @Override public void changedUpdate(DocumentEvent e) { store(s, f.getText()); }
                    });
                    return f;
                }
            }
        }
    }
}
