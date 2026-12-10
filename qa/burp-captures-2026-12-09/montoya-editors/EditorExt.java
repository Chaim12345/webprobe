import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

public class EditorExt implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Editor corpus");
        new Thread(() -> {
            StringBuilder b = new StringBuilder();
            try { for (String l : EditorCorpus.run(api)) b.append(l).append('\n'); }
            catch (Throwable e) { b.append("FAILED ").append(e).append('\n'); }
            try { java.nio.file.Files.writeString(java.nio.file.Path.of("/var/tmp/edc/burp-out.txt"), b.toString()); }
            catch (Exception e) { api.logging().logToError(e.toString()); }
        }, "editor-corpus").start();
    }
}
