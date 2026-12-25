//! F-21 slice 2a: the engine state behind the Montoya `ai()` bridge.
//!
//! The sidecar's `ai()` (next slice) turns `ai().isEnabled()` and the four
//! `ai().prompt().execute(..)` overloads into the `ai.enabled` and
//! `ai.prompt` host ops; this module holds what those ops need:
//!
//! - the session's AI endpoint, model and key (env-sourced like the AI
//!   tab, never persisted to a project), and
//! - the per-extension, per-session consent: the first prompt of an
//!   extension asks through the consent hook the app installs (slice 2c);
//!   the answer is remembered for the session only. Headless (no hook)
//!   allows when configured, so scripted runs keep working.
//!
//! The state is a process global (the BAMBDA_IMPORTER pattern): the ADR
//! 0002 gate forbids a new `Shared` field and the module cycle it would
//! close (net -> ext_ai -> net), and there is exactly one AI connection
//! per running WebProbe.

use std::collections::HashSet;
use std::sync::OnceLock;

use webprobe_support::sync::Mutex;

use crate::ai::{self, AiMessage, AiOptions};
use crate::net::Shared;

/// What the bridge's execute overloads raise when AI cannot serve them;
/// the sidecar turns this exact text into Montoya's PromptException.
pub const AI_UNAVAILABLE: &str = "AI is not available in WebProbe";

/// The most prompt content one `execute` call may send (F-21 decision:
/// exact payloads only, capped; batch triage stays behind the app's own
/// count-and-hosts confirmation).
pub const MAX_PROMPT_BYTES: usize = 64 * 1024;

/// The AI connection the host prompts through: endpoint, model and key,
/// session-only (never written to a project).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExtAiConfig {
    pub endpoint: String,
    pub model: String,
    pub key: String,
}

/// Why the bridge refused or failed a prompt. The Display text is what
/// the sidecar turns into Montoya's PromptException, so the wording is
/// the contract (AiUnavailableExtension pins the unavailable text).
#[derive(Debug, thiserror::Error)]
pub enum ExtAiError {
    /// No usable endpoint is configured (AI_UNAVAILABLE's text).
    #[error("AI is not available in WebProbe")]
    Unavailable,
    /// The prompt content is over the per-call cap.
    #[error(
        "The prompt is {bytes} bytes; WebProbe sends at most {max} bytes of extension prompt content per call"
    )]
    TooLarge { bytes: usize, max: usize },
    /// The user said no to this extension's AI use.
    #[error("The user did not allow {0} to use WebProbe AI")]
    Refused(String),
    /// The configured endpoint did not answer a good reply.
    #[error(transparent)]
    Transport(#[from] ai::AiError),
}

/// The app's consent question, given the extension's id.
pub type ConsentHook = Box<dyn Fn(&str) -> bool + Send + Sync>;

pub struct ExtAi {
    config: Mutex<ExtAiConfig>,
    /// Extensions whose AI use the user allowed this session.
    consented: Mutex<HashSet<String>>,
    /// The app's consent question. `None` is the headless posture: allow
    /// when configured.
    consent_hook: Mutex<Option<ConsentHook>>,
}

impl Default for ExtAi {
    fn default() -> Self {
        Self {
            config: Mutex::new(ExtAiConfig {
                endpoint: std::env::var("WEBPROBE_AI_ENDPOINT").unwrap_or_default(),
                model: std::env::var("WEBPROBE_AI_MODEL").unwrap_or_else(|_| "default".into()),
                key: std::env::var("WEBPROBE_AI_KEY").unwrap_or_default(),
            }),
            consented: Mutex::new(HashSet::new()),
            consent_hook: Mutex::new(None),
        }
    }
}

static EXT_AI: OnceLock<ExtAi> = OnceLock::new();

/// #1351: the bridge's AI config is one per process, and the engine's
/// tests run in one process. A test that changes it holds this for writing
/// (and puts the default back when it ends); a test that needs the default,
/// unconfigured state (Montoya `ai().isEnabled()` false) holds it for
/// reading, so the two never overlap.
#[cfg(any(test, feature = "test-support"))]
static TEST_CONFIG: std::sync::RwLock<()> = std::sync::RwLock::new(());

/// Hold while a test relies on the AI config being the default.
#[cfg(any(test, feature = "test-support"))]
pub fn test_default_config() -> std::sync::RwLockReadGuard<'static, ()> {
    TEST_CONFIG
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Hold while a test changes the AI config; the default is put back when
/// the returned guard drops, so a failing test does not leave it changed.
#[cfg(test)]
pub(crate) fn test_config_change() -> TestConfigChange {
    TestConfigChange(Some(
        TEST_CONFIG
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    ))
}

#[cfg(test)]
pub(crate) struct TestConfigChange(Option<std::sync::RwLockWriteGuard<'static, ()>>);

#[cfg(test)]
impl Drop for TestConfigChange {
    fn drop(&mut self) {
        ext_ai().set_config(ExtAiConfig::default());
        self.0.take();
    }
}

/// The bridge's session state, env-configured on first use (the AI tab
/// reads the same WEBPROBE_AI_* variables).
pub fn ext_ai() -> &'static ExtAi {
    EXT_AI.get_or_init(ExtAi::default)
}

impl ExtAi {
    /// Montoya `ai().isEnabled()`: a usable endpoint is configured.
    pub fn configured(&self) -> bool {
        let c = self.config.lock();
        c.endpoint.starts_with("http://") || c.endpoint.starts_with("https://")
    }

    /// The current connection settings (endpoint, model, key). The
    /// agent worker snapshots them at claim; the key never reaches the
    /// journal.
    pub fn config(&self) -> ExtAiConfig {
        self.config.lock().clone()
    }

    /// Point the bridge at the AI connection the app uses (the AI tab's
    /// session settings); session-only, never persisted.
    pub fn set_config(&self, config: ExtAiConfig) {
        *self.config.lock() = config;
    }

    /// Install the app's consent question (slice 2c). Replacing it clears
    /// nothing: consent already given stays given for the session.
    pub fn set_consent_hook(&self, hook: ConsentHook) {
        *self.consent_hook.lock() = Some(hook);
    }

    /// One blocking Montoya prompt completion for `extension`. Consent is
    /// per extension per session: the first prompt asks, later ones do
    /// not.
    pub fn prompt(
        &self,
        shared: &Shared,
        extension: &str,
        messages: &[AiMessage],
        options: AiOptions,
    ) -> Result<String, ExtAiError> {
        let config = self.config.lock().clone();
        if !config.endpoint.starts_with("http://") && !config.endpoint.starts_with("https://") {
            return Err(ExtAiError::Unavailable);
        }
        let bytes: usize = messages.iter().map(|m| m.content.len()).sum();
        if bytes > MAX_PROMPT_BYTES {
            return Err(ExtAiError::TooLarge {
                bytes,
                max: MAX_PROMPT_BYTES,
            });
        }
        if !self.consented.lock().contains(extension) {
            let allowed = match &*self.consent_hook.lock() {
                Some(ask) => ask(extension),
                // Headless: no one to ask; configured is consent enough.
                None => true,
            };
            if !allowed {
                return Err(ExtAiError::Refused(extension.to_string()));
            }
            self.consented.lock().insert(extension.to_string());
        }
        Ok(ai::prompt(
            shared,
            &config.endpoint,
            &config.model,
            &config.key,
            options,
            messages,
        )?)
    }
}
