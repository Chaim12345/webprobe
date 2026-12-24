// Shell.java: MontoyaApi.utilities().shellUtils() and ExecuteOptions, as
// Burp 2026.7.1's ShellUtilsImpl (burp.Zibs) and ExecuteOptions (burp.Zipx)
// behave: checked against a 43-call corpus run headless against Burp
// (qa/burp-captures-2026-12-09/montoya-shell/, #635). The command runs in the
// extension's own JVM, as it does in Burp.

import burp.api.montoya.utilities.shell.ExecuteOptions;
import burp.api.montoya.utilities.shell.ExitCodeBehavior;
import burp.api.montoya.utilities.shell.ProcessExecutionException;
import burp.api.montoya.utilities.shell.ShellUtils;
import burp.api.montoya.utilities.shell.StderrBehavior;
import burp.api.montoya.utilities.shell.TimeoutBehavior;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

final class Shell {
    private Shell() {}

    /** ExecuteOptions: immutable, compared by value. Defaults: 10 s, fail on
     *  timeout, stderr discarded, fail on a non-zero exit code. */
    record Opts(Duration timeout, TimeoutBehavior timeoutBehavior, StderrBehavior stderrBehavior,
                ExitCodeBehavior exitCodeBehavior, Map<String, String> environment) implements ExecuteOptions {
        static final Opts DEFAULT = new Opts(Duration.ofSeconds(10L), TimeoutBehavior.FAIL_ON_TIMEOUT,
                StderrBehavior.DISCARD, ExitCodeBehavior.FAIL_ON_NON_ZERO, Collections.emptyMap());

        @Override
        public ExecuteOptions withTimeout(Duration d) {
            if (d == null) throw new IllegalArgumentException("Timeout must not be null");
            if (d.isNegative()) throw new IllegalArgumentException("Timeout must not be negative");
            return new Opts(d, timeoutBehavior, stderrBehavior, exitCodeBehavior, environment);
        }

        @Override
        public ExecuteOptions withTimeout(int seconds) {
            if (seconds < 0) throw new IllegalArgumentException("Timeout must not be negative");
            return withTimeout(Duration.ofSeconds(seconds));
        }

        @Override
        public ExecuteOptions withTimeoutBehavior(TimeoutBehavior b) {
            if (b == null) throw new IllegalArgumentException("Behavior must not be null");
            return new Opts(timeout, b, stderrBehavior, exitCodeBehavior, environment);
        }

        @Override
        public ExecuteOptions withStderrBehavior(StderrBehavior b) {
            if (b == null) throw new IllegalArgumentException("Behavior must not be null");
            return new Opts(timeout, timeoutBehavior, b, exitCodeBehavior, environment);
        }

        @Override
        public ExecuteOptions withExitCodeBehavior(ExitCodeBehavior b) {
            if (b == null) throw new IllegalArgumentException("Behavior must not be null");
            return new Opts(timeout, timeoutBehavior, stderrBehavior, b, environment);
        }

        @Override
        public ExecuteOptions withEnvironmentVariable(String name, String value) {
            if (name == null || name.isEmpty()) throw new IllegalArgumentException("Name must not be null or empty");
            if (value == null) throw new IllegalArgumentException("Value must not be null");
            Map<String, String> env = new LinkedHashMap<>(environment);
            env.put(name, value);
            return new Opts(timeout, timeoutBehavior, stderrBehavior, exitCodeBehavior, Collections.unmodifiableMap(env));
        }
    }

    static ShellUtils utils() {
        return new Utils();
    }

    static final class Utils implements ShellUtils {
        @Override
        public String dangerouslyExecute(String command) {
            return dangerouslyExecute(Opts.DEFAULT, command);
        }

        /** The command line split on runs of whitespace; no shell, so quotes
         *  and pipes are passed as words. */
        @Override
        public String dangerouslyExecute(ExecuteOptions options, String command) {
            if (command == null || command.isBlank()) throw new IllegalArgumentException("Command must not be null or empty");
            return execute(options, command.strip().split("\\s+"));
        }

        @Override
        public String execute(String... command) {
            return execute(Opts.DEFAULT, command);
        }

        @Override
        public String execute(ExecuteOptions options, String... command) {
            if (!(options instanceof Opts o)) throw new IllegalArgumentException("Invalid ExecuteOptions");
            if (command == null || command.length == 0) throw new IllegalArgumentException("Command must not be null or empty");
            ProcessBuilder pb = new ProcessBuilder(command);
            if (o.stderrBehavior() == StderrBehavior.MERGE) pb.redirectErrorStream(true);
            else pb.redirectError(ProcessBuilder.Redirect.DISCARD);
            // A name the platform refuses throws here, unwrapped, as in Burp.
            pb.environment().putAll(o.environment());
            String line = String.join(" ", command);
            try {
                Process p = pb.start();
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                Thread reader = new Thread(() -> {
                    try (InputStream in = p.getInputStream()) {
                        in.transferTo(out);
                    } catch (Exception ignored) {
                        // the process went away; what was read is kept
                    }
                }, "webprobe-shell-output");
                reader.setDaemon(true);
                reader.start();
                Duration t = o.timeout();
                boolean done;
                // Duration.isPositive() is Java 18; the bridge must compile on 17.
                if (!t.isZero() && !t.isNegative()) {
                    done = p.waitFor(t.toMillis(), TimeUnit.MILLISECONDS);
                } else {
                    p.waitFor();
                    done = true;
                }
                if (!done) {
                    if (o.timeoutBehavior() == TimeoutBehavior.FAIL_ON_TIMEOUT) {
                        p.destroyForcibly();
                        throw new ProcessExecutionException("Process '" + line + "' timed out after " + t);
                    }
                    // ALLOW_TIMEOUT: what the process wrote so far; it is left running, as in Burp.
                    return out.toString(StandardCharsets.UTF_8).trim();
                }
                reader.join();
                int code = p.exitValue();
                if (code != 0 && o.exitCodeBehavior() == ExitCodeBehavior.FAIL_ON_NON_ZERO) {
                    throw new ProcessExecutionException("Process '" + line + "' returned exit code " + code);
                }
                return out.toString(StandardCharsets.UTF_8).trim();
            } catch (ProcessExecutionException e) {
                throw e;
            } catch (Exception e) {
                throw new ProcessExecutionException("Process '" + line + "' execution failed", e);
            }
        }
    }
}
