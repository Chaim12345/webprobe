// Montoya shellUtils() against Burp 2026.7.1 (#635): runs the golden corpus
// (qa/burp-captures-2026-12-09/montoya-shell/ShellCorpus.java, kept identical
// below) and logs one "scorpus" line per result. Compiled by the ext_host
// tests.

import burp.api.montoya.utilities.shell.*;
import java.time.Duration;
import java.util.*;
import java.util.function.Supplier;
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

public class ShellCorpusExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Shell corpus");
        for (String l : ShellCorpus.run(api.utilities().shellUtils())) api.logging().logToError("scorpus " + l);
        api.logging().logToError("scorpus end");
    }
}

/** Montoya shellUtils corpus: each line is a call and what it gave, or the
 *  exception it threw. Run against Burp's ShellUtilsImpl (burp.Zibs) and
 *  through WebProbe's bridge; the two outputs must match line for line. */
final class ShellCorpus {
    static List<String> out;

    static void show(String name, Supplier<Object> f) {
        String r;
        try {
            Object v = f.get();
            r = v == null ? "null" : "\"" + String.valueOf(v).replace("\\", "\\\\").replace("\n", "\\n").replace("\r", "\\r") + "\"";
        } catch (Throwable t) {
            r = t.getClass().getName() + ": " + t.getMessage() + (t.getCause() == null ? "" : " | cause " + t.getCause().getClass().getName()
                    // The JDK's own spawn-failure text differs between JVMs; Burp only wraps it.
                    + (t.getCause() instanceof java.io.IOException ? "" : ": " + t.getCause().getMessage()));
        }
        out.add("sh." + name + " = " + r);
    }

    static ExecuteOptions o() { return ExecuteOptions.executeOptions(); }

    public static List<String> run(ShellUtils su) {
        out = new ArrayList<>();
        show("echo", () -> su.execute("echo", "hi"));
        show("echo.trim", () -> su.execute("printf", "  a b  \n\n"));
        show("utf8", () -> su.execute("printf", "\u00e9\u4e2d"));
        show("args.spaces", () -> su.execute("printf", "%s|", "a b", "", "c"));
        show("empty", () -> su.execute());
        show("null.array", () -> su.execute((String[]) null));
        show("null.arg", () -> su.execute("echo", null));
        show("exit3", () -> su.execute("sh", "-c", "echo before; exit 3"));
        show("exit3.allow", () -> su.execute(o().withExitCodeBehavior(ExitCodeBehavior.ALLOW_NON_ZERO), "sh", "-c", "echo before; exit 3"));
        show("stderr.discard", () -> su.execute("sh", "-c", "echo out; echo err 1>&2"));
        show("stderr.merge", () -> su.execute(o().withStderrBehavior(StderrBehavior.MERGE), "sh", "-c", "echo out; echo err 1>&2; echo out2"));
        show("stderr.exit", () -> su.execute("sh", "-c", "echo err 1>&2; exit 1"));
        show("nosuch", () -> su.execute("wp-no-such-command-x"));
        show("timeout.fail", () -> su.execute(o().withTimeout(1), "sleep", "3"));
        show("timeout.fail.dur", () -> su.execute(o().withTimeout(Duration.ofMillis(300)), "sleep", "3"));
        show("timeout.allow", () -> su.execute(o().withTimeout(1).withTimeoutBehavior(TimeoutBehavior.ALLOW_TIMEOUT), "sh", "-c", "echo part; sleep 3; echo never"));
        show("timeout.zero", () -> su.execute(o().withTimeout(0), "sh", "-c", "sleep 1; echo late"));
        show("env", () -> su.execute(o().withEnvironmentVariable("WP_SHELL_V", "v1"), "sh", "-c", "echo $WP_SHELL_V"));
        show("env.twice", () -> su.execute(o().withEnvironmentVariable("WP_SHELL_V", "v1").withEnvironmentVariable("WP_SHELL_V", "v2"), "sh", "-c", "echo $WP_SHELL_V"));
        show("env.empty.value", () -> su.execute(o().withEnvironmentVariable("WP_SHELL_V", ""), "sh", "-c", "echo [$WP_SHELL_V]"));
        show("env.null.key", () -> o().withEnvironmentVariable(null, "x"));
        show("env.empty.key", () -> o().withEnvironmentVariable("", "x"));
        show("env.null.value", () -> o().withEnvironmentVariable("K", null));
        show("env.eq.key", () -> su.execute(o().withEnvironmentVariable("A=B", "x"), "sh", "-c", "echo ok"));
        show("timeout.neg", () -> o().withTimeout(-1));
        show("timeout.neg.dur", () -> o().withTimeout(Duration.ofSeconds(-1)));
        show("timeout.null", () -> o().withTimeout((Duration) null));
        show("tb.null", () -> o().withTimeoutBehavior(null));
        show("sb.null", () -> o().withStderrBehavior(null));
        show("eb.null", () -> o().withExitCodeBehavior(null));
        show("opts.null", () -> su.execute((ExecuteOptions) null, "echo", "x"));
        show("d.basic", () -> su.dangerouslyExecute("echo   a   b"));
        show("d.strip", () -> su.dangerouslyExecute("  echo x  "));
        show("d.quotes", () -> su.dangerouslyExecute("echo 'a b'"));
        show("d.tab", () -> su.dangerouslyExecute("echo\ta"));
        show("d.empty", () -> su.dangerouslyExecute(""));
        show("d.blank", () -> su.dangerouslyExecute("   "));
        show("d.null", () -> su.dangerouslyExecute(null));
        show("d.pipe", () -> su.dangerouslyExecute("echo a | cat"));
        show("d.opts", () -> su.dangerouslyExecute(o().withExitCodeBehavior(ExitCodeBehavior.ALLOW_NON_ZERO), "false"));
        show("d.opts.null", () -> su.dangerouslyExecute(null, "echo x"));
        show("opts.eq", () -> o().equals(o()));
        out.add("sh.done");
        return out;
    }
}
