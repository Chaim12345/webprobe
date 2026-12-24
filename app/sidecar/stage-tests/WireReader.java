// Runs the bridge's reader (Wire.java) on its own, without an extension or
// Burp's API: each call below is one step of the test in ext_host.rs, which
// plays WebProbe, and says how it ended.

public final class WireReader {
    public static void main(String[] args) throws Exception {
        Thread watch = new Thread(() -> {
            try { Thread.sleep(20_000); } catch (InterruptedException e) { return; }
            System.err.println("a call still waits after 20 s");
            Runtime.getRuntime().halt(4);
        });
        watch.setDaemon(true);
        watch.start();
        Wire.start();
        for (String step : new String[] {"unreadable", "answered", "closed", "late"}) {
            String end;
            try {
                end = "result " + Wire.call(step, null);
            } catch (IllegalStateException e) {
                end = "failed " + e.getMessage();
            }
            Wire.event(step, end);
        }
        String[] error = {null};
        Wire.sendRequest(new byte[0], "a.test", 80, false, error);
        Wire.event("late send", error[0]);
        Wire.event("wait", Wire.waitMs(null) + " " + Wire.waitMs(300_000L) + " " + Wire.waitMs(-5L) + " " + Wire.waitMs(Long.MAX_VALUE));
        Wire.event("queued", String.valueOf(Wire.INBOX.stream().map(m -> m.get("type")).toList()));
    }
}

/** Stands in for the bridge's Logs, which needs Burp's API. */
final class Logs {
    static final java.io.PrintStream OUT = System.err;
    static void captureSink() {}
    static void error(String s) { System.err.println(s); }
}

/** Stand-ins for what the reader hands messages to; none comes here. */
final class EngineRun {
    static void frame(String type, java.util.Map<String, Object> msg) {}
}

final class WsSocket {
    static void frame(String type, java.util.Map<String, Object> msg) {}
}

final class MontoyaBridge {
    static Object lane(String type) { return null; }
    static void dispatch(String type, java.util.Map<String, Object> msg) {}
}
