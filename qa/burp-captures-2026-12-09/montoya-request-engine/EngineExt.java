import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

public class EngineExt implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        try { java.nio.file.Files.writeString(java.nio.file.Path.of("/var/tmp/rqe/loaded.txt"), "loaded"); } catch (Exception e) { }
        api.extension().setName("Engine corpus");
        new Thread(() -> {
            // Burp 2026.7.1 is still launching when initialize() returns; a
            // request engine created then fails Burp's own start-up.
            try { Thread.sleep(15000); } catch (InterruptedException e) { return; }
            StringBuilder b = new StringBuilder();
            try { for (String l : EngineCorpus.run(api)) b.append(l).append('\n'); }
            catch (Throwable e) { b.append("FAILED ").append(e).append('\n'); }
            try { java.nio.file.Files.writeString(java.nio.file.Path.of("/var/tmp/rqe/burp-out.txt"), b.toString()); }
            catch (Exception e) { api.logging().logToError(e.toString()); }
        }, "engine-corpus").start();
    }
}
