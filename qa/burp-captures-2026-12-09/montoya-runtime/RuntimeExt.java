import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

public class RuntimeExt implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Runtime corpus");
        new Thread(() -> {
            StringBuilder b = new StringBuilder();
            try { for (String l : RuntimeCorpus.run(api)) b.append(l).append('\n'); }
            catch (Throwable e) { b.append("FAILED ").append(e).append('\n'); }
            try { java.nio.file.Files.writeString(java.nio.file.Path.of("/var/tmp/rtc/burp-out.txt"), b.toString()); }
            catch (Exception e) { api.logging().logToError(e.toString()); }
        }, "runtime-corpus").start();
    }
}
