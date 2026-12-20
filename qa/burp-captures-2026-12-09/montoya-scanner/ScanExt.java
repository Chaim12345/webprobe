import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

public class ScanExt implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Scan corpus");
        new Thread(() -> {
            StringBuilder b = new StringBuilder();
            try { for (String l : ScanCorpus.run(api)) b.append(l).append('\n'); }
            catch (Throwable e) { b.append("FAILED ").append(e).append('\n'); }
            try { java.nio.file.Files.writeString(java.nio.file.Path.of("/var/tmp/scn/burp-out.txt"), b.toString()); }
            catch (Exception e) { api.logging().logToError(e.toString()); }
        }, "scan-corpus").start();
    }
}
