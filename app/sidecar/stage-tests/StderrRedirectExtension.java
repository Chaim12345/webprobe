// Regression for the log-sink feedback loop: extensions (legacy ones in
// particular) point System.err and System.out at the stream the API hands
// out. The bridge's own log sink must not write into that stream, or one
// printed line recurses until the JVM runs out of memory. No Burp legacy
// interface is needed, so this runs in CI.

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

public class StderrRedirectExtension implements BurpExtension {
    // The static initializer runs before the bridge's first log call (the
    // ServiceLoader constructs extensions first). Swapping System.err here
    // must not change where the bridge's own log lines go.
    static {
        System.setErr(new java.io.PrintStream(java.io.OutputStream.nullOutputStream()));
    }

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Stderr Redirect");
        api.logging().logToError("sink survived a swapped System.err");
        // #1002: plain System.out (before any redirect) is standard output.
        System.out.println("plain stdout line");
        System.setErr(api.logging().error());
        System.setOut(api.logging().output());
        System.err.println("redirected stderr line");
        System.out.println("redirected stdout line");
        api.logging().logToOutput("redirect survived");
    }
}
