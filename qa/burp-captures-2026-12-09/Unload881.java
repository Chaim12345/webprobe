import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import java.nio.file.Files;
import java.nio.file.Path;

/** #881 probe: does Burp call ExtensionUnloadingHandler when Burp itself exits? */
public class Unload881 implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("unload881");
        try { Files.writeString(Path.of("/var/tmp/m881/loaded.txt"), "loaded " + System.currentTimeMillis()); } catch (Exception e) { }
        api.extension().registerUnloadingHandler(() -> {
            try { Files.writeString(Path.of("/var/tmp/m881/unloaded.txt"), "unloaded " + System.currentTimeMillis()); } catch (Exception e) { }
        });
    }
}
