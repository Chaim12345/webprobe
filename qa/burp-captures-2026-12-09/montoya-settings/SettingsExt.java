import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

public class SettingsExt implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Settings corpus");
        javax.swing.SwingUtilities.invokeLater(() -> {
            StringBuilder b = new StringBuilder();
            for (String l : SettingsCorpus.run(p -> api.userInterface().registerSettingsPanel(p))) b.append(l).append('\n');
            try { java.nio.file.Files.writeString(java.nio.file.Path.of("/var/tmp/stp/burp-out.txt"), b.toString()); }
            catch (Exception e) { api.logging().logToError(e.toString()); }
        });
    }
}
