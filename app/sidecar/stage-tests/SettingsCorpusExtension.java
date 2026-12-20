// Montoya settings panels against Burp 2026.7.1 (#635): runs the golden
// corpus (qa/burp-captures-2026-12-09/montoya-settings/SettingsCorpus.java,
// kept identical below) and logs one "scorpus" line per result. Compiled by
// the ext_host tests.

import burp.api.montoya.ui.settings.*;
import java.util.*;
import java.util.function.Supplier;
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

public class SettingsCorpusExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Settings corpus");
        // One message, lines joined by U+001E: the host keeps only an
        // extension's last 200 output lines and this corpus is longer.
        api.logging().logToError("scorpus " + String.join("\u001e", SettingsCorpus.run(p -> api.userInterface().registerSettingsPanel(p))));
        api.logging().logToError("scorpus end");
    }
}

/** Montoya settings panel corpus (SettingsPanelBuilder, the four setting
 *  factories, the data read back): each line is a call and what it gave, or
 *  the exception it threw. Panels use SettingsPanelPersistence.NONE so
 *  nothing is stored. Run against Burp's own classes and through WebProbe's
 *  bridge; the outputs must match line for line. */
final class SettingsCorpus {
    static List<String> out;

    static void t(String name, Supplier<Object> f) {
        String r;
        try {
            Object v = f.get();
            r = v == null ? "null" : v.getClass().getSimpleName().replaceAll("^(Unmodifiable|Immutable|Set|List)\\w*", "$1") + ":" + v;
        } catch (Throwable e) {
            r = e.getClass().getName() + ": " + e.getMessage();
        }
        out.add("st." + name + " = " + r);
    }

    static SettingsPanelWithData panel(SettingsPanelSetting... s) {
        return SettingsPanelBuilder.settingsPanel().withPersistence(SettingsPanelPersistence.NONE).withTitle("T").withSettings(s).build();
    }

    static List<SettingsPanelSetting> made;

    static void mk(String name, Supplier<SettingsPanelSetting> f) {
        try {
            SettingsPanelSetting s = f.get();
            made.add(s);
            out.add("st.mk." + name + " = " + (s == null ? "null" : "ok"));
        } catch (Throwable e) {
            out.add("st.mk." + name + " = " + e.getClass().getName() + ": " + e.getMessage());
        }
    }

    public static List<String> run() {
        return run(null);
    }

    /** reg registers a panel with Burp (api.userInterface().registerSettingsPanel);
     *  values are only readable once a panel is registered. */
    public static List<String> run(java.util.function.Consumer<SettingsPanelWithData> reg) {
        out = new ArrayList<>();
        made = new ArrayList<>();
        mk("i0", () -> SettingsPanelSetting.integerSetting("i0"));
        mk("i1", () -> SettingsPanelSetting.integerSetting("i1", 7));
        mk("i2", () -> SettingsPanelSetting.integerSetting("i2", "Integer two"));
        mk("i3", () -> SettingsPanelSetting.integerSetting("i3", "Integer three", -3));
        mk("b0", () -> SettingsPanelSetting.booleanSetting("b0"));
        mk("b1", () -> SettingsPanelSetting.booleanSetting("b1", true));
        mk("b2", () -> SettingsPanelSetting.booleanSetting("b2", "Bool two"));
        mk("b3", () -> SettingsPanelSetting.booleanSetting("b3", "Bool three", true));
        mk("s0", () -> SettingsPanelSetting.stringSetting("s0"));
        mk("s1", () -> SettingsPanelSetting.stringSetting("s1", "dflt"));
        mk("s2", () -> SettingsPanelSetting.stringSetting("s2", "String two", "x"));
        mk("l0", () -> SettingsPanelSetting.listSetting("l0", "a", "b", "c"));
        mk("l1", () -> SettingsPanelSetting.listSetting("l1", List.of("a", "b"), "b"));
        mk("l2", () -> SettingsPanelSetting.listSetting("l2", "List two", List.of("x", "y"), "y"));
        mk("l3", () -> SettingsPanelSetting.listSetting("l3", List.of("a", "b"), "zz"));
        mk("le", () -> SettingsPanelSetting.listSetting("le"));
        mk("ln", () -> SettingsPanelSetting.listSetting("ln", (List<String>) null, "a"));
        mk("lnd", () -> SettingsPanelSetting.listSetting("lnd", List.of("a"), null));
        mk("sn", () -> SettingsPanelSetting.stringSetting("sn", (String) null));
        mk("in", () -> SettingsPanelSetting.integerSetting(null, 1));
        mk("dup1", () -> SettingsPanelSetting.integerSetting("d", 1));
        mk("dup2", () -> SettingsPanelSetting.stringSetting("d", "s"));
        SettingsPanelWithData p;
        try {
            p = panel(made.toArray(new SettingsPanelSetting[0]));
            out.add("st.build = ok");
        } catch (Throwable e) {
            out.add("st.build = " + e.getClass().getName() + ": " + e.getMessage());
            List<SettingsPanelSetting> keep = new ArrayList<>(made.subList(0, Math.min(15, made.size())));
            p = panel(keep.toArray(new SettingsPanelSetting[0]));
        }
        final SettingsPanelWithData pp = p;
        if (false) panel(
                SettingsPanelSetting.integerSetting("i0"),
                SettingsPanelSetting.integerSetting("i1", 7),
                SettingsPanelSetting.integerSetting("i2", "Integer two"),
                SettingsPanelSetting.integerSetting("i3", "Integer three", -3),
                SettingsPanelSetting.booleanSetting("b0"),
                SettingsPanelSetting.booleanSetting("b1", true),
                SettingsPanelSetting.booleanSetting("b2", "Bool two"),
                SettingsPanelSetting.booleanSetting("b3", "Bool three", true),
                SettingsPanelSetting.stringSetting("s0"),
                SettingsPanelSetting.stringSetting("s1", "dflt"),
                SettingsPanelSetting.stringSetting("s2", "String two", "x"),
                SettingsPanelSetting.listSetting("l0", "a", "b", "c"),
                SettingsPanelSetting.listSetting("l1", List.of("a", "b"), "b"),
                SettingsPanelSetting.listSetting("l2", "List two", List.of("x", "y"), "y"),
                SettingsPanelSetting.listSetting("l3", List.of("a", "b"), "zz"));
        for (String k : new String[] { "i0", "i1", "i2", "i3", "b0", "b1", "b2", "b3", "s0", "s1", "s2", "l0", "l1", "l2", "l3", "le", "ln", "lnd", "sn", "d", "missing" }) {
            t("get." + k + ".int", () -> pp.getInteger(k));
            t("get." + k + ".bool", () -> pp.getBoolean(k));
            t("get." + k + ".str", () -> pp.getString(k));
        }
        if (reg != null) {
            try {
                reg.accept(pp);
                out.add("st.register = ok");
            } catch (Throwable e) {
                out.add("st.register = " + e.getClass().getName() + ": " + e.getMessage());
            }
            for (String k : new String[] { "i0", "i1", "i2", "i3", "b0", "b1", "b2", "b3", "s0", "s1", "s2", "l0", "l1", "l2", "sn", "Integer two", "Integer three", "Bool two", "Bool three", "String two", "List two", "missing" }) {
                t("reg." + k + ".int", () -> pp.getInteger(k));
                t("reg." + k + ".bool", () -> pp.getBoolean(k));
                t("reg." + k + ".str", () -> pp.getString(k));
            }
            t("reg.null", () -> pp.getString(null));
            t("ui", () -> pp.uiComponent() != null);
            for (String k : new String[] { "i0", "i1", "i2", "i3", "b0", "b1", "b2", "b3", "s0", "s1", "s2", "l0", "l1", "l2", "sn", "Integer two", "Integer three", "Bool two", "Bool three", "String two", "List two", "missing" }) {
                t("ui." + k + ".int", () -> pp.getInteger(k));
                t("ui." + k + ".bool", () -> pp.getBoolean(k));
                t("ui." + k + ".str", () -> pp.getString(k));
            }
            t("ui.same", () -> pp.uiComponent() == pp.uiComponent());
            t("reg.again", () -> { reg.accept(pp); return "ok"; });
        }
        t("get.null", () -> pp.getString(null));
        t("get.nullInt", () -> pp.getInteger(null));
        t("keywords.none", () -> pp.keywords());
        t("keywords.var", () -> SettingsPanelBuilder.settingsPanel().withPersistence(SettingsPanelPersistence.NONE).withKeywords("b", "a", "b").build().keywords());
        t("keywords.coll", () -> SettingsPanelBuilder.settingsPanel().withPersistence(SettingsPanelPersistence.NONE).withKeywords(List.of("z", "y")).withKeywords("x").build().keywords());
        t("keywords.null", () -> SettingsPanelBuilder.settingsPanel().withPersistence(SettingsPanelPersistence.NONE).withKeywords((String[]) null).build().keywords());
        t("nullSetting", () -> panel((SettingsPanelSetting) null));
        t("nullSettings", () -> SettingsPanelBuilder.settingsPanel().withPersistence(SettingsPanelPersistence.NONE).withSettings((SettingsPanelSetting[]) null).build());
        t("noPersistence", () -> SettingsPanelBuilder.settingsPanel().withTitle("T").build() != null);
        t("nullPersistence", () -> SettingsPanelBuilder.settingsPanel().withPersistence(null).build() != null);
        t("nullTitle", () -> SettingsPanelBuilder.settingsPanel().withPersistence(SettingsPanelPersistence.NONE).withTitle(null).build() != null);
        t("persist.values", () -> Arrays.toString(SettingsPanelPersistence.values()));
        out.add("st.done");
        return out;
    }
}
