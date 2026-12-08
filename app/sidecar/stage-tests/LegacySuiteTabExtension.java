// Legacy IBurpExtenderCallbacks.addSuiteTab (#656): an extension of the old
// API adds an ITab, and it shows as a suite tab (the Montoya tab strip).
// Removing it takes it out again. Dual entry, compiled against the
// user-supplied Burp jar; no legacy interface source is committed.

import burp.IBurpExtender;
import burp.IBurpExtenderCallbacks;
import burp.ITab;
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

import java.awt.Component;
import javax.swing.JPanel;

public class LegacySuiteTabExtension implements BurpExtension, IBurpExtender {
    @Override
    public void registerExtenderCallbacks(IBurpExtenderCallbacks cb) {
        cb.setExtensionName("Legacy suite tab");
        final int[] captionCalls = { 0 };
        ITab keep = new ITab() {
            final JPanel panel = new JPanel();
            public String getTabCaption() { captionCalls[0]++; return "Legacy keep"; }
            public Component getUiComponent() { return panel; }
        };
        ITab gone = new ITab() {
            final JPanel panel = new JPanel();
            public String getTabCaption() { return "Legacy gone"; }
            public Component getUiComponent() { return panel; }
        };
        // Two distinct tabs that share a caption and compare equal are two
        // registrations; removing one leaves the other.
        ITab dupA = new EqualTab("Legacy dup");
        ITab dupB = new EqualTab("Legacy dup");
        cb.addSuiteTab(keep);
        cb.addSuiteTab(keep);
        cb.addSuiteTab(gone);
        cb.removeSuiteTab(gone);
        cb.addSuiteTab(dupA);
        cb.addSuiteTab(dupB);
        cb.removeSuiteTab(dupA);
        cb.printOutput("tabs added");
        // The same ITab added twice is registered once (its caption is asked once).
        cb.printOutput("keep caption calls " + captionCalls[0]);
    }

    @Override
    public void initialize(MontoyaApi api) {}

    /** Equal to every other EqualTab, whatever the caption. */
    static final class EqualTab implements ITab {
        private final String caption;
        private final JPanel panel = new JPanel();

        EqualTab(String caption) { this.caption = caption; }

        public String getTabCaption() { return caption; }
        public Component getUiComponent() { return panel; }
        @Override public boolean equals(Object o) { return o instanceof EqualTab; }
        @Override public int hashCode() { return 1; }
    }
}