
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import java.nio.file.*;

/** Polls a folder for command files: <name>.cmd holds "exportUser", "exportProject", "importProject <file>", "importUser <file>". */
public class Helper implements BurpExtension {
    public void initialize(MontoyaApi api) {
        api.extension().setName("parity helper");
        Path io = Path.of(System.getProperty("parity.io"));
        Thread t = new Thread(() -> {
            while (true) {
                try (var s = Files.newDirectoryStream(io, "*.cmd")) {
                    for (Path p : s) {
                        String[] c = Files.readString(p).trim().split(" ", 2);
                        String out = "ok";
                        try {
                            switch (c[0]) {
                                case "exportUser" -> out = api.burpSuite().exportUserOptionsAsJson();
                                case "exportProject" -> out = api.burpSuite().exportProjectOptionsAsJson();
                                case "importProject" -> api.burpSuite().importProjectOptionsFromJson(Files.readString(Path.of(c[1])));
                                case "importUser" -> api.burpSuite().importUserOptionsFromJson(Files.readString(Path.of(c[1])));
                                case "version" -> out = api.burpSuite().version().toString();
                                default -> out = "unknown";
                            }
                        } catch (Throwable e) { out = "ERR " + e; }
                        Files.writeString(Path.of(p + ".out"), out);
                        Files.delete(p);
                    }
                    Thread.sleep(500);
                } catch (Exception e) { api.logging().logToError(e.toString()); return; }
            }
        });
        t.setDaemon(true);
        t.start();
        api.extension().registerUnloadingHandler(t::interrupt);
    }
}
