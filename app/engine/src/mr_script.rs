//! #1191: Script-mode match and replace rules.
//!
//! A Script-mode rule is a Java Bambda that gets `requestResponse` (a
//! `ProxyHttpRequestResponse`) and `utilities`, and returns the edited
//! `HttpRequest` (request list) or `HttpResponse` (response list), as in
//! Burp. It runs where extensions run: the script is wrapped in a small
//! Montoya extension, compiled once per source, and loaded in its own
//! sidecar. The extension registers a payload processor, the one batch call
//! the sidecar already has, and the rule engine calls it synchronously at
//! the rule's place in the list, with the messages base64-encoded so binary
//! bodies come back intact.
//!
//! A script runs only when its source is in the user's trusted list
//! ([`trust`]), kept in WebProbe's data directory, never in a project: a
//! project file from someone else cannot run code on this machine.

use crate::ext_host::{JavaSidecar, LoadedExtension, SidecarOptions};
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use webprobe_analysis::rules::MessageContext;
use webprobe_support::util::{b64_decode, b64_encode};

const CLASS: &str = "WebProbeMatchReplaceScript";
const PROCESSOR: &str = "webprobe-match-replace-script";

/// Largest script accepted, as for Bambdas.
pub const MAX_SOURCE: usize = 128 * 1024;

/// Why a script could not be compiled or started.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ScriptError {
    #[error("the script is longer than 128 KiB")]
    TooLarge,
    #[error("{0}")]
    Tools(String),
    #[error("{0}")]
    Io(String),
    /// The Java compiler's messages.
    #[error("{0}")]
    Compile(String),
    #[error("{0}")]
    Start(String),
}

impl ScriptError {
    /// The kind of failure, without the text of the error.
    fn cause(&self) -> &'static str {
        match self {
            Self::TooLarge => "the script is longer than 128 KiB",
            Self::Tools(_) => "no JDK or Montoya API",
            Self::Io(_) => "a file or the Java compiler could not be used",
            Self::Compile(_) => "the script does not compile",
            Self::Start(_) => "the compiled script did not load",
        }
    }
}

/// The SHA-256 of a script's source, as the trusted list stores it.
pub fn fingerprint(source: &str) -> String {
    webprobe_codec::decoder_ops::hash_bytes_hex(
        webprobe_codec::decoder_ops::Op::Sha256,
        source.as_bytes().to_vec(),
    )
    .unwrap_or_default()
}

fn trust_file() -> PathBuf {
    webprobe_support::paths::Lookup::process()
        .data_dir()
        .join("match-replace-scripts-trusted.json")
}

fn trusted_set() -> &'static Mutex<Option<BTreeSet<String>>> {
    static SET: OnceLock<Mutex<Option<BTreeSet<String>>>> = OnceLock::new();
    SET.get_or_init(|| Mutex::new(None))
}

fn with_trusted<T>(f: impl FnOnce(&mut BTreeSet<String>) -> T) -> T {
    let mut guard = trusted_set().lock().unwrap_or_else(|p| p.into_inner());
    let set = guard.get_or_insert_with(|| {
        std::fs::read_to_string(trust_file())
            .ok()
            .and_then(|t| serde_json::from_str::<BTreeSet<String>>(&t).ok())
            .unwrap_or_default()
    });
    f(set)
}

/// True when the user has trusted this exact source on this machine.
pub fn is_trusted(source: &str) -> bool {
    let fp = fingerprint(source);
    with_trusted(|s| s.contains(&fp))
}

/// Trust `source` for this process only, without touching the user's list.
#[cfg(test)]
fn trust_for_test(source: &str) {
    let fp = fingerprint(source);
    with_trusted(|s| {
        s.insert(fp);
    });
}

/// Record that the user trusts `source` (the rule dialog's "I trust this
/// Java code" box). Editing the source makes it untrusted again.
pub fn trust(source: &str) -> Result<(), ScriptError> {
    let fp = fingerprint(source);
    with_trusted(|s| {
        s.insert(fp);
        let path = trust_file();
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| ScriptError::Io(e.to_string()))?;
        }
        let text = serde_json::to_string_pretty(&*s).map_err(|e| ScriptError::Io(e.to_string()))?;
        std::fs::write(&path, text).map_err(|e| ScriptError::Io(format!("{}: {e}", path.display())))
    })
}

/// The Montoya extension that runs `source` as a match and replace script.
pub fn extension_source(source: &str) -> String {
    format!(
        r#"import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.intruder.PayloadData;
import burp.api.montoya.intruder.PayloadProcessingResult;
import burp.api.montoya.intruder.PayloadProcessor;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import burp.api.montoya.utilities.Utilities;
import java.lang.reflect.Proxy;
import java.util.Base64;

public final class {CLASS} implements BurpExtension {{
    private static MontoyaApi API;

    static MontoyaApi api() {{
        return API;
    }}

    static Object script(ProxyHttpRequestResponse requestResponse, Utilities utilities) throws Exception {{
{source}
    }}

    static ProxyHttpRequestResponse exchange(HttpRequest request, HttpResponse response) {{
        return (ProxyHttpRequestResponse) Proxy.newProxyInstance(
            {CLASS}.class.getClassLoader(),
            new Class<?>[] {{ ProxyHttpRequestResponse.class }},
            (proxy, method, args) -> {{
                switch (method.getName()) {{
                    case "request": case "finalRequest": return request;
                    case "response": case "originalResponse": return response;
                    case "hasResponse": return response != null;
                    case "httpService": return request.httpService();
                    case "url": return request.url();
                    case "method": return request.method();
                    case "path": return request.path();
                    case "host": return request.httpService().host();
                    case "port": return request.httpService().port();
                    case "secure": return request.httpService().secure();
                    case "httpServiceString": return request.httpService().toString();
                    case "requestHttpVersion": return request.httpVersion();
                    case "requestBody": return request.bodyToString();
                    case "toString": return "match and replace script exchange";
                    case "hashCode": return System.identityHashCode(proxy);
                    case "equals": return proxy == args[0];
                    default: throw new UnsupportedOperationException(method.getName() + " is not available in a match and replace script");
                }}
            }});
    }}

    @Override
    public void initialize(MontoyaApi api) {{
        API = api;
        api.extension().setName("Match and replace script");
        api.intruder().registerPayloadProcessor(new PayloadProcessor() {{
            @Override
            public String displayName() {{ return "{PROCESSOR}"; }}

            @Override
            public PayloadProcessingResult processPayload(PayloadData data) {{
                // side, request, response (base64), host, port, secure.
                String[] f = data.currentPayload().toString().split("\n", -1);
                try {{
                    boolean responseSide = "response".equals(f[0]);
                    Base64.Decoder d = Base64.getDecoder();
                    HttpService service = HttpService.httpService(f[3], Integer.parseInt(f[4]), "true".equals(f[5]));
                    HttpRequest request = HttpRequest.httpRequest(service, ByteArray.byteArray(d.decode(f[1])));
                    HttpResponse response = f[2].isEmpty() ? null : HttpResponse.httpResponse(ByteArray.byteArray(d.decode(f[2])));
                    Object out = script(exchange(request, response), api.utilities());
                    byte[] bytes;
                    if (responseSide && out instanceof HttpResponse r) bytes = r.toByteArray().getBytes();
                    else if (!responseSide && out instanceof HttpRequest r) bytes = r.toByteArray().getBytes();
                    else return PayloadProcessingResult.usePayload(ByteArray.byteArray(""));
                    return PayloadProcessingResult.usePayload(ByteArray.byteArray(Base64.getEncoder().encodeToString(bytes)));
                }} catch (Exception failure) {{
                    api.logging().logToError("Match and replace script failed: " + failure);
                    return PayloadProcessingResult.usePayload(ByteArray.byteArray(""));
                }}
            }}
        }});
    }}
}}
"#
    )
}

/// Compile `source` into `out` as a loadable extension directory.
pub fn build(java: &Path, api: &Path, source: &str, out: &Path) -> Result<(), ScriptError> {
    if source.len() > MAX_SOURCE {
        return Err(ScriptError::TooLarge);
    }
    let io = |e: std::io::Error| ScriptError::Io(format!("{}: {e}", out.display()));
    std::fs::create_dir_all(out.join("META-INF/services")).map_err(io)?;
    let file = out.join(format!("{CLASS}.java"));
    std::fs::write(&file, extension_source(source)).map_err(io)?;
    let done = std::process::Command::new(java)
        .args([
            "-Xmx256m",
            "-m",
            "jdk.compiler/com.sun.tools.javac.Main",
            "-proc:none",
            "-nowarn",
            "-encoding",
            "UTF-8",
            "-cp",
        ])
        .arg(api)
        .arg("-d")
        .arg(out)
        .arg(&file)
        .output()
        .map_err(|e| ScriptError::Io(format!("could not start the Java compiler: {e}")))?;
    if !done.status.success() {
        return Err(ScriptError::Compile(
            String::from_utf8_lossy(&done.stderr).trim().to_string(),
        ));
    }
    std::fs::write(
        out.join("META-INF/services/burp.api.montoya.BurpExtension"),
        format!("{CLASS}\n"),
    )
    .map_err(io)
}

/// Compile `source` without loading it: the rule dialog's check, which
/// runs no code.
pub fn compile_check(source: &str) -> Result<(), ScriptError> {
    let java =
        webprobe_support::jdk::java_fetching().map_err(|e| ScriptError::Tools(e.to_string()))?;
    let api = webprobe_support::maven::montoya_jar_fetching()
        .map_err(|e| ScriptError::Tools(e.to_string()))?;
    let dir = std::env::temp_dir().join(format!(
        "webprobe-mr-script-check-{}-{}",
        std::process::id(),
        &fingerprint(source)[..16]
    ));
    let result = build(&java, &api, source, &dir);
    let _ = std::fs::remove_dir_all(&dir);
    result
}

fn build_dir(source: &str) -> PathBuf {
    let fp = fingerprint(source);
    webprobe_support::paths::Lookup::process()
        .data_dir()
        .join("match-replace-scripts")
        .join(&fp[..fp.len().min(24)])
}

/// What starting one script came to; empty while it is being started.
type Start<T> = Arc<OnceLock<Result<T, ScriptError>>>;

/// What starting each script came to, by source fingerprint. A failure is
/// kept as well, so a script that cannot start is not compiled again for
/// every message (#1859), until [`Starts::retry`].
struct Starts<T>(Mutex<HashMap<String, Start<T>>>);

impl<T: Clone> Starts<T> {
    fn new() -> Self {
        Self(Mutex::new(HashMap::new()))
    }

    fn by_source(&self) -> MutexGuard<'_, HashMap<String, Start<T>>> {
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The outcome for `source`, from `start` on first use. Messages that
    /// arrive meanwhile wait for that one start.
    fn get_or_start(
        &self,
        source: &str,
        start: impl FnOnce() -> Result<T, ScriptError>,
    ) -> Result<T, ScriptError> {
        let slot = self
            .by_source()
            .entry(fingerprint(source))
            .or_default()
            .clone();
        slot.get_or_init(start).clone()
    }

    fn failure(&self, source: &str) -> Option<ScriptError> {
        let slot = self.by_source().get(&fingerprint(source))?.clone();
        slot.get()?.as_ref().err().cloned()
    }

    /// Forget a failure; a running script, or one being started, is kept.
    fn retry(&self, source: &str) {
        let mut slots = self.by_source();
        let fp = fingerprint(source);
        if slots
            .get(&fp)
            .is_some_and(|slot| matches!(slot.get(), Some(Err(_))))
        {
            slots.remove(&fp);
        }
    }
}

/// The scripts of this process.
fn scripts() -> &'static Starts<Arc<LoadedExtension>> {
    static SCRIPTS: OnceLock<Starts<Arc<LoadedExtension>>> = OnceLock::new();
    SCRIPTS.get_or_init(Starts::new)
}

/// Why `source` did not start, if a message has reached it and it failed.
/// It is not tried again until its text changes or [`retry`].
pub fn failure(source: &str) -> Option<ScriptError> {
    scripts().failure(source)
}

/// Start `source` again at the next message, if it failed to start.
pub fn retry(source: &str) {
    scripts().retry(source);
}

/// Compile `source` and start it in its own sidecar.
fn start(source: &str) -> Result<Arc<LoadedExtension>, ScriptError> {
    let java =
        webprobe_support::jdk::java_fetching().map_err(|e| ScriptError::Tools(e.to_string()))?;
    let api = webprobe_support::maven::montoya_jar_fetching()
        .map_err(|e| ScriptError::Tools(e.to_string()))?;
    let dir = build_dir(source);
    if !dir
        .join("META-INF/services/burp.api.montoya.BurpExtension")
        .is_file()
    {
        build(&java, &api, source, &dir)?;
    }
    let sidecar = JavaSidecar::spawn_opts(
        &dir.to_string_lossy(),
        None,
        SidecarOptions::for_this_session(),
    )
    .map_err(|e| ScriptError::Start(e.to_string()))?;
    Ok(Arc::new(LoadedExtension::new(sidecar)))
}

/// The loaded extension for `source`, compiled and started on first use.
fn extension_for(source: &str) -> Result<Arc<LoadedExtension>, ScriptError> {
    scripts().get_or_start(source, || {
        start(source).inspect_err(|e| {
            // Once per failed start. The error itself may quote the script,
            // so it goes to the rule list, not to this channel.
            use webprobe_support::diagnostics::{Field, Level, emit};
            emit(
                Level::Warn,
                "match_replace.script.not_started",
                "A match and replace script did not start; messages pass it unchanged until its text changes or it is retried",
                &[Field::Label("cause", e.cause())],
            );
        })
    })
}

/// The service a message without context goes to: its Host header.
fn service_of(request: &[u8]) -> (String, u16, bool) {
    let parts = webprobe_support::util::parse_http(request);
    let host = webprobe_support::util::get_header(&parts.headers, "Host").unwrap_or_default();
    match host.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() => (h.to_string(), p.parse().unwrap_or(80), false),
        _ => (host, 80, false),
    }
}

/// Run `source` on `message`, once trusted. `None` leaves the message as it
/// is: untrusted, no JDK, a compile or start failure (kept: [`failure`]), an
/// exception, or a null or wrongly typed result (the sidecar logs the
/// failure).
pub fn run(
    source: &str,
    message: &[u8],
    response: bool,
    ctx: Option<&MessageContext>,
) -> Option<Vec<u8>> {
    if !is_trusted(source) {
        return None;
    }
    let request = if response {
        ctx.and_then(|c| c.request)?
    } else {
        message
    };
    let (host, port, secure) = match ctx {
        Some(c) => (c.host.to_string(), c.port, c.secure),
        None => service_of(request),
    };
    let payload = format!(
        "{}\n{}\n{}\n{host}\n{port}\n{secure}",
        if response { "response" } else { "request" },
        b64_encode(request),
        if response {
            b64_encode(message)
        } else {
            String::new()
        },
    );
    let ext = extension_for(source).ok()?;
    let out = ext.hooks.process_payloads(PROCESSOR, &[payload], "").ok()?;
    let encoded = out.into_iter().next().filter(|s| !s.is_empty())?;
    b64_decode(&encoded).ok()
}

/// Register [`run`] as the rule engine's script runner (once per process).
pub fn install() {
    webprobe_analysis::rules::register_script_runner(run);
}

#[cfg(test)]
mod tests {
    use super::*;
    use webprobe_analysis::rules::{CompiledMrRules, MrRule, MrScope};

    fn java_ready() -> bool {
        let ok = webprobe_support::paths::java().is_ok()
            && webprobe_support::paths::montoya_jar().is_ok();
        if !ok && std::env::var_os("WEBPROBE_REQUIRE_JAVA").is_some() {
            panic!("WEBPROBE_REQUIRE_JAVA is set but no JDK or Montoya jar was found");
        }
        ok
    }

    fn script_rule(scope: MrScope, source: &str) -> MrRule {
        MrRule {
            script: Some(source.into()),
            ..MrRule::new(scope)
        }
    }

    /// #1191: a trusted request script and a response script edit the
    /// message at their place among Settings-mode rules; an untrusted
    /// script changes nothing.
    #[test]
    fn script_rules_run_in_order_once_trusted() {
        if !java_ready() {
            eprintln!("skipping: no JDK or Montoya jar");
            return;
        }
        install();
        let add_header = "return requestResponse.request().withAddedHeader(\"X-Script\", requestResponse.request().headerValue(\"X-Before\") + \"-\" + requestResponse.host());";
        trust_for_test(add_header);
        let before = MrRule {
            match_: String::new(),
            replacement: "X-Before: one".into(),
            ..MrRule::new(MrScope::RequestHeader)
        };
        let rules = CompiledMrRules::new(vec![
            before,
            script_rule(MrScope::RequestHeader, add_header),
        ]);
        let request = b"GET /a HTTP/1.1\r\nHost: shop.test\r\n\r\n";
        let ctx = MessageContext {
            host: "shop.test",
            port: 443,
            secure: true,
            request: None,
        };
        let out = String::from_utf8(rules.apply_in(request, &ctx)).unwrap();
        assert!(out.contains("X-Script: one-shop.test"), "{out}");
        let response_script = "if (requestResponse.request().path().equals(\"/a\")) return requestResponse.response().withBody(\"edited\"); return requestResponse.response();";
        trust_for_test(response_script);
        let rules = CompiledMrRules::new(vec![script_rule(MrScope::ResponseBody, response_script)]);
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        let ctx = MessageContext {
            request: Some(request),
            ..ctx
        };
        let out = String::from_utf8(rules.apply_in(response, &ctx)).unwrap();
        assert!(
            out.ends_with("edited") && out.contains("Content-Length: 6"),
            "{out}"
        );
        // Not trusted: never compiled or run.
        let untrusted = "return requestResponse.request().withAddedHeader(\"X-No\", \"1\");";
        let rules = CompiledMrRules::new(vec![script_rule(MrScope::RequestHeader, untrusted)]);
        assert_eq!(
            rules.apply_in(
                request,
                &MessageContext {
                    request: None,
                    ..ctx
                }
            ),
            request.to_vec()
        );
        // A script that throws leaves the message as it was.
        let throws = "throw new IllegalStateException(\"boom\");";
        trust_for_test(throws);
        let rules = CompiledMrRules::new(vec![script_rule(MrScope::RequestHeader, throws)]);
        assert_eq!(
            rules.apply_in(
                request,
                &MessageContext {
                    request: None,
                    ..ctx
                }
            ),
            request.to_vec()
        );
    }

    /// #1859: messages that arrive together or later share one failed
    /// start; another text is started; after a retry the script can work.
    #[test]
    fn a_failed_start_is_kept_until_the_text_changes_or_a_retry() {
        let starts = Starts::new();
        let count = std::sync::atomic::AtomicUsize::new(0);
        let start = |source: &str, result: Result<u8, ScriptError>| {
            starts.get_or_start(source, || {
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                result
            })
        };
        let started = || count.load(std::sync::atomic::Ordering::SeqCst);
        let broken = ScriptError::Compile("';' expected".into());
        assert_eq!(starts.failure("a"), None);
        let together = std::sync::Barrier::new(8);
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    together.wait();
                    assert_eq!(start("a", Err(broken.clone())), Err(broken.clone()));
                });
            }
        });
        assert_eq!(start("a", Ok(1)), Err(broken.clone()));
        assert_eq!(started(), 1);
        assert_eq!(starts.failure("a"), Some(broken.clone()));
        // The edited script is another script.
        assert_eq!(start("a;", Ok(2)), Ok(2));
        assert_eq!(started(), 2);
        assert_eq!(starts.failure("a;"), None);
        // A retry starts the failed one again, and leaves the running one.
        starts.retry("a");
        starts.retry("a;");
        assert_eq!(starts.failure("a"), None);
        assert_eq!(start("a", Ok(3)), Ok(3));
        assert_eq!(start("a;", Ok(4)), Ok(2));
        assert_eq!(started(), 3);
    }

    /// #1859, through the rule engine with a stand-in for `java` that counts
    /// its runs and fails: the compiler runs once for many messages. In a
    /// child process, for its environment; no JDK is needed or fetched.
    #[cfg(unix)]
    #[test]
    fn a_script_that_does_not_compile_is_compiled_once() {
        use std::os::unix::fs::PermissionsExt as _;
        const CHILD: &str = "WEBPROBE_TEST_MR_SCRIPT_RUNS";
        if let Some(runs) = std::env::var_os(CHILD) {
            compiles_once(Path::new(&runs));
            return;
        }
        let dir = std::env::temp_dir().join(format!("webprobe-mr-1859-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (java, api, runs) = (dir.join("java"), dir.join("api.jar"), dir.join("runs"));
        std::fs::write(
            &java,
            format!("#!/bin/sh\necho run >> \"${CHILD}\"\necho 'error: nope' >&2\nexit 1\n"),
        )
        .unwrap();
        std::fs::set_permissions(&java, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(&api, b"").unwrap();
        std::fs::write(&runs, b"").unwrap();
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "mr_script::tests::a_script_that_does_not_compile_is_compiled_once",
                "--nocapture",
            ])
            .env(CHILD, &runs)
            .env("WEBPROBE_JAVA", &java)
            .env("WEBPROBE_BURP_JAR", &api)
            .env("WEBPROBE_DATA_DIR", &dir)
            .env_remove("WEBPROBE_FETCH_JAVA")
            .output()
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && text.contains("1 passed"),
            "{text}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[cfg(unix)]
    fn compiles_once(runs: &Path) {
        install();
        let request = b"GET /a HTTP/1.1\r\nHost: shop.test\r\n\r\n";
        let ctx = MessageContext {
            host: "shop.test",
            port: 443,
            secure: true,
            request: None,
        };
        let messages = |source: &str| {
            trust_for_test(source);
            let rules = CompiledMrRules::new(vec![script_rule(MrScope::RequestHeader, source)]);
            for _ in 0..5 {
                assert_eq!(rules.apply_in(request, &ctx), request.to_vec());
            }
            std::fs::read_to_string(runs).unwrap().lines().count()
        };
        assert_eq!(messages("return nope(;"), 1);
        assert_eq!(
            failure("return nope(;"),
            Some(ScriptError::Compile("error: nope".into()))
        );
        assert_eq!(messages("return nope();"), 2, "the edited script is tried");
        assert_eq!(messages("return nope(;"), 2, "the first failure is kept");
        retry("return nope(;");
        assert_eq!(failure("return nope(;"), None);
        assert_eq!(messages("return nope(;"), 3, "tried once after a retry");
    }

    #[test]
    fn a_script_that_does_not_compile_reports_the_compiler() {
        if !java_ready() {
            return;
        }
        match compile_check("return nope(;") {
            Err(ScriptError::Compile(msg)) => assert!(msg.contains("error"), "{msg}"),
            other => panic!("{other:?}"),
        }
        assert_eq!(compile_check("return requestResponse.request();"), Ok(()));
    }
}
