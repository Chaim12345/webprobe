//! Project settings of the tools that have no home elsewhere: Sequencer live
//! capture, the embedded browser, Collaborator polling, new tasks and the
//! Repeater's default tab group. One value per `Shared`, saved in the project
//! file and in project options JSON (Burp's key names where Burp has one).
//! Everything that reads a project or an options file goes through here, so
//! the desktop and the headless binary act on the same settings.

use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use webprobe_support::sync::Mutex;

use crate::net::Shared;

/// The most live capture threads: each holds a connection to the target.
pub const MAX_CAPTURE_THREADS: usize = 100;
/// The longest throttle between two live capture requests: one hour.
pub const MAX_CAPTURE_THROTTLE_MS: u64 = 3_600_000;
/// The largest length deviation the Sequencer can be told to tolerate.
pub const MAX_LENGTH_DEVIATION: usize = 10_000;

/// The settings. The defaults are Burp's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ToolSettings {
    /// `sequencer.live_capture.num_threads`.
    pub capture_threads: usize,
    /// `sequencer.live_capture.throttle`, milliseconds between requests.
    pub capture_throttle_ms: u64,
    /// `sequencer.live_capture.max_length_deviation`, characters.
    pub max_length_deviation: usize,
    /// `misc.embedded_browser.allow_running_without_sandbox`.
    pub browser_without_sandbox: bool,
    /// `misc.embedded_browser.disable_gpu`.
    pub browser_disable_gpu: bool,
    /// `misc.collaborator_server.poll_over_unencrypted_http`.
    pub collaborator_poll_http: bool,
    /// `misc.collaborator_server.polling_location`: the host asked for
    /// interactions when it is not the payload domain.
    pub collaborator_polling_location: String,
    /// "Don't use Burp Collaborator": `misc.collaborator_server.type`
    /// `none`.
    pub collaborator_off: bool,
    /// New task auto-start: "Pause tasks". WebProbe's own key,
    /// `misc.new_tasks_paused`.
    pub pause_new_tasks: bool,
    /// The Repeater tab group new tabs join; empty for none. WebProbe's own
    /// key, `repeater.default_tab_group`.
    pub default_tab_group: String,
    /// "Expand conversion tags" of the Repeater and of Intruder
    /// (`conversion_tags`). WebProbe's own keys,
    /// `misc.repeater_expand_conversion_tags` and
    /// `misc.intruder_expand_conversion_tags`.
    pub repeater_expand_tags: bool,
    pub intruder_expand_tags: bool,
    /// The same for the replacements of the match and replace rules for
    /// requests, and for the values session rules set:
    /// `misc.match_replace_expand_conversion_tags` and
    /// `misc.session_rules_expand_conversion_tags`.
    pub match_replace_expand_tags: bool,
    pub session_rules_expand_tags: bool,
    /// The conversion tags the user defined from other tags. WebProbe's own
    /// key, `misc.conversion_tags`. They are data, not programs
    /// (`conversion_tag_defs::CustomTag`).
    pub custom_tags: Vec<crate::conversion_tag_defs::CustomTag>,
    /// Keep the interim responses (100 Continue, 103 Early Hints) that came
    /// before a final one, beside it. The opposite of Burp's
    /// `http.status_100_responses.remove_100_continue_responses`.
    pub keep_interim_responses: bool,
}

impl Default for ToolSettings {
    fn default() -> Self {
        Self {
            capture_threads: 5,
            capture_throttle_ms: 0,
            max_length_deviation: 5,
            browser_without_sandbox: false,
            browser_disable_gpu: false,
            collaborator_poll_http: false,
            collaborator_polling_location: String::new(),
            collaborator_off: false,
            pause_new_tasks: false,
            default_tab_group: String::new(),
            repeater_expand_tags: false,
            intruder_expand_tags: false,
            match_replace_expand_tags: false,
            session_rules_expand_tags: false,
            custom_tags: Vec::new(),
            keep_interim_responses: true,
        }
    }
}

impl ToolSettings {
    /// How a Collaborator server is asked for what it saw.
    pub fn collaborator_control(&self) -> webprobe_collab::interactsh::Control {
        webprobe_collab::interactsh::Control {
            plain: self.collaborator_poll_http,
            location: self.collaborator_polling_location.clone(),
        }
    }

    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// The values within their limits: a hand-edited file cannot ask for no
    /// thread or a million of them.
    fn clamped(mut self) -> Self {
        self.capture_threads = self.capture_threads.clamp(1, MAX_CAPTURE_THREADS);
        self.capture_throttle_ms = self.capture_throttle_ms.min(MAX_CAPTURE_THROTTLE_MS);
        self.max_length_deviation = self.max_length_deviation.min(MAX_LENGTH_DEVIATION);
        self
    }
}

/// How the desktop's embedded browser keeps data and logs: user settings,
/// which the desktop puts here before it starts a browser.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BrowserUserOptions {
    /// Keep the profile in `data_folder` instead of a temporary one.
    pub store_data: bool,
    pub data_folder: String,
    /// Write the browser's network log to `log_folder`.
    pub log_communication: bool,
    pub log_folder: String,
}

#[derive(Default)]
struct State {
    settings: Mutex<ToolSettings>,
    browser_user: Mutex<BrowserUserOptions>,
    /// The sandbox switch is process-wide: a `Shared` that never had the
    /// setting on must not turn it off for one that did.
    set_sandbox: AtomicBool,
}

crate::net::tool_slot!(
    /// [`State`] as a tool-state slot of `Shared`.
    StateSlot(State)
);

fn state(shared: &Shared) -> StateSlot {
    shared.tool_state.get_or_insert()
}

/// The settings in force.
pub fn get(shared: &Shared) -> ToolSettings {
    state(shared).settings.lock().clone()
}

/// Read the settings in force without copying them: for what is asked once
/// per request.
pub fn with<T>(shared: &Shared, read: impl FnOnce(&ToolSettings) -> T) -> T {
    read(&state(shared).settings.lock())
}

/// Put `settings` in force.
pub fn set(shared: &Shared, settings: ToolSettings) {
    let settings = settings.clamped();
    let slot = state(shared);
    if settings.browser_without_sandbox {
        slot.set_sandbox.store(true, Ordering::SeqCst);
        webprobe_support::browser_sandbox::set_allowed_off(true);
    } else if slot.set_sandbox.swap(false, Ordering::SeqCst) {
        webprobe_support::browser_sandbox::set_allowed_off(false);
    }
    crate::net::interim::set_keeping(shared, settings.keep_interim_responses);
    *slot.settings.lock() = settings;
}

/// The user's embedded browser options in force.
pub fn browser_user(shared: &Shared) -> BrowserUserOptions {
    state(shared).browser_user.lock().clone()
}

pub fn set_browser_user(shared: &Shared, options: BrowserUserOptions) {
    *state(shared).browser_user.lock() = options;
}

fn section<'a>(root: &'a mut Map<String, Value>, key: &str) -> Option<&'a mut Map<String, Value>> {
    root.entry(key)
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
}

/// Write the settings into an exported project options tree. Call after the
/// Sequencer and Repeater sections are written and before the tree is nested
/// under `project_options`.
pub fn add_options(options: &mut Value, settings: &ToolSettings) {
    let Some(root) = options.as_object_mut() else {
        return;
    };
    if let Some(live) = section(root, "sequencer").and_then(|s| section(s, "live_capture")) {
        live.insert("num_threads".into(), settings.capture_threads.into());
        live.insert("throttle".into(), settings.capture_throttle_ms.into());
        live.insert(
            "max_length_deviation".into(),
            settings.max_length_deviation.into(),
        );
    }
    if let Some(misc) = section(root, "misc") {
        if let Some(browser) = section(misc, "embedded_browser") {
            browser.insert(
                "allow_running_without_sandbox".into(),
                settings.browser_without_sandbox.into(),
            );
            browser.insert("disable_gpu".into(), settings.browser_disable_gpu.into());
        }
        if let Some(collaborator) = section(misc, "collaborator_server") {
            collaborator.insert(
                "poll_over_unencrypted_http".into(),
                settings.collaborator_poll_http.into(),
            );
            collaborator.insert(
                "polling_location".into(),
                settings.collaborator_polling_location.as_str().into(),
            );
            let kind = if settings.collaborator_off {
                "none"
            } else {
                "default"
            };
            collaborator.insert("type".into(), kind.into());
        }
        misc.insert("new_tasks_paused".into(), settings.pause_new_tasks.into());
        misc.insert(
            "repeater_expand_conversion_tags".into(),
            settings.repeater_expand_tags.into(),
        );
        misc.insert(
            "intruder_expand_conversion_tags".into(),
            settings.intruder_expand_tags.into(),
        );
        misc.insert(
            "match_replace_expand_conversion_tags".into(),
            settings.match_replace_expand_tags.into(),
        );
        misc.insert(
            "session_rules_expand_conversion_tags".into(),
            settings.session_rules_expand_tags.into(),
        );
        if !settings.custom_tags.is_empty() {
            misc.insert(
                "conversion_tags".into(),
                serde_json::to_value(&settings.custom_tags).unwrap_or_default(),
            );
        }
    }
    if let Some(interim) =
        section(root, "http").and_then(|http| section(http, "status_100_responses"))
    {
        interim.insert(
            "remove_100_continue_responses".into(),
            (!settings.keep_interim_responses).into(),
        );
        interim.insert("understand_100_continue_responses".into(), true.into());
    }
    if let Some(repeater) = section(root, "repeater") {
        repeater.insert(
            "default_tab_group".into(),
            settings.default_tab_group.clone().into(),
        );
    }
}

/// Take the settings an options tree names (each section at the top level or
/// under `project_options`). Absent keys keep their value; a value of the
/// wrong type or out of range is named in `notes`. True when anything was
/// read.
pub fn apply_options(json: &Value, settings: &mut ToolSettings, notes: &mut Vec<String>) -> bool {
    let find = |path: &str| {
        json.pointer(path)
            .or_else(|| json.pointer(&format!("/project_options{path}")))
    };
    let mut seen = false;
    let mut remove_interim = !settings.keep_interim_responses;
    for (path, slot, min, max) in [
        (
            "/sequencer/live_capture/num_threads",
            &mut settings.capture_threads,
            1,
            MAX_CAPTURE_THREADS,
        ),
        (
            "/sequencer/live_capture/max_length_deviation",
            &mut settings.max_length_deviation,
            0,
            MAX_LENGTH_DEVIATION,
        ),
    ] {
        let Some(value) = find(path) else { continue };
        match value.as_u64().and_then(|v| usize::try_from(v).ok()) {
            Some(v) if (min..=max).contains(&v) => {
                *slot = v;
                seen = true;
            }
            _ => notes.push(format!("{} is out of range; ignored", dotted(path))),
        }
    }
    let path = "/sequencer/live_capture/throttle";
    if let Some(value) = find(path) {
        match value.as_u64() {
            Some(v) if v <= MAX_CAPTURE_THROTTLE_MS => {
                settings.capture_throttle_ms = v;
                seen = true;
            }
            _ => notes.push(format!("{} is out of range; ignored", dotted(path))),
        }
    }
    for (path, slot) in [
        (
            "/misc/embedded_browser/allow_running_without_sandbox",
            &mut settings.browser_without_sandbox,
        ),
        (
            "/misc/embedded_browser/disable_gpu",
            &mut settings.browser_disable_gpu,
        ),
        (
            "/misc/collaborator_server/poll_over_unencrypted_http",
            &mut settings.collaborator_poll_http,
        ),
        ("/misc/new_tasks_paused", &mut settings.pause_new_tasks),
        (
            "/misc/repeater_expand_conversion_tags",
            &mut settings.repeater_expand_tags,
        ),
        (
            "/misc/intruder_expand_conversion_tags",
            &mut settings.intruder_expand_tags,
        ),
        (
            "/misc/match_replace_expand_conversion_tags",
            &mut settings.match_replace_expand_tags,
        ),
        (
            "/misc/session_rules_expand_conversion_tags",
            &mut settings.session_rules_expand_tags,
        ),
        (
            "/http/status_100_responses/remove_100_continue_responses",
            &mut remove_interim,
        ),
    ] {
        let Some(value) = find(path) else { continue };
        match value.as_bool() {
            Some(v) => {
                *slot = v;
                seen = true;
            }
            None => notes.push(format!("{} is not true or false; ignored", dotted(path))),
        }
    }
    settings.keep_interim_responses = !remove_interim;
    let path = "/misc/collaborator_server/polling_location";
    if let Some(value) = find(path) {
        match value.as_str() {
            Some(v) if polling_location_is_usable(v) => {
                settings.collaborator_polling_location = v.trim().to_string();
                seen = true;
            }
            Some(_) => notes.push(format!(
                "{} is not a host or host:port; ignored",
                dotted(path)
            )),
            None => notes.push(format!("{} is not text; ignored", dotted(path))),
        }
    }
    let path = "/misc/conversion_tags";
    if let Some(value) = find(path) {
        match serde_json::from_value::<Vec<crate::conversion_tag_defs::CustomTag>>(value.clone()) {
            // A tag that cannot be used is kept: the request that uses it,
            // and the list of tags, say why.
            Ok(tags) => {
                settings.custom_tags = tags;
                seen = true;
            }
            Err(_) => notes.push(format!(
                "{} is not a list of tags with name, params and body; ignored",
                dotted(path)
            )),
        }
    }
    let path = "/http/status_100_responses/understand_100_continue_responses";
    if find(path).and_then(Value::as_bool) == Some(false) {
        notes.push(format!(
            "{} = false ignored: WebProbe always reads past interim responses to the final one",
            dotted(path)
        ));
    }
    // A private server's location is not carried by these files, so only
    // "none" against the others matters.
    let path = "/misc/collaborator_server/type";
    if let Some(value) = find(path) {
        match value.as_str() {
            Some(kind) => {
                settings.collaborator_off = kind == "none";
                if !["none", "default"].contains(&kind) {
                    notes.push(format!(
                        "{} = {kind:?} is not read: the Collaborator server set in WebProbe stays",
                        dotted(path)
                    ));
                }
                seen = true;
            }
            None => notes.push(format!("{} is not a string; ignored", dotted(path))),
        }
    }
    let path = "/repeater/default_tab_group";
    if let Some(value) = find(path) {
        match value.as_str() {
            Some(name) => {
                settings.default_tab_group = name.to_string();
                seen = true;
            }
            None => notes.push(format!("{} is not a string; ignored", dotted(path))),
        }
    }
    seen
}

/// Blank, or what `Control::address` can ask.
fn polling_location_is_usable(text: &str) -> bool {
    let control = webprobe_collab::interactsh::Control {
        plain: false,
        location: text.to_string(),
    };
    text.trim().is_empty() || control.address("").is_ok()
}

/// What an import that the user did not start (an extension's, the API's) may
/// not change, put back to what is `now` in force. The browser keeps its
/// sandbox, and the Collaborator is not asked in clear or at another place:
/// each poll carries the session's secret.
pub fn keep_guarded(imported: &mut ToolSettings, now: &ToolSettings, notes: &mut Vec<String>) {
    let mut note = |path: &str| {
        notes.push(format!(
            "{path} is not applied by this import; set it in Settings or a --config-file"
        ));
    };
    if imported.browser_without_sandbox && !now.browser_without_sandbox {
        imported.browser_without_sandbox = false;
        note("misc.embedded_browser.allow_running_without_sandbox");
    }
    if imported.collaborator_poll_http && !now.collaborator_poll_http {
        imported.collaborator_poll_http = false;
        note("misc.collaborator_server.poll_over_unencrypted_http");
    }
    if imported.collaborator_polling_location != now.collaborator_polling_location {
        imported.collaborator_polling_location = now.collaborator_polling_location.clone();
        note("misc.collaborator_server.polling_location");
    }
}

fn dotted(path: &str) -> String {
    path.trim_start_matches('/').replace('/', ".")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_polling_location_is_a_host_or_nothing() {
        for (text, kept) in [
            (" polls.test:8443 ", "polls.test:8443"),
            ("", ""),
            ("polls.test/path", "before.test"),
            ("polls.test:port", "before.test"),
        ] {
            let tree = json!({"misc": {"collaborator_server": {"polling_location": text}}});
            let mut settings = ToolSettings {
                collaborator_polling_location: "before.test".into(),
                ..Default::default()
            };
            let mut notes = Vec::new();
            apply_options(&tree, &mut settings, &mut notes);
            assert_eq!(settings.collaborator_polling_location, kept);
            assert_eq!(notes.is_empty(), kept != "before.test", "{notes:?}");
        }
    }

    #[test]
    fn tool_settings_round_trip_through_project_options_in_burps_key_names() {
        let want = ToolSettings {
            capture_threads: 3,
            capture_throttle_ms: 250,
            max_length_deviation: 2,
            browser_without_sandbox: true,
            browser_disable_gpu: true,
            collaborator_poll_http: true,
            collaborator_polling_location: "poll.example:8443".into(),
            collaborator_off: true,
            pause_new_tasks: true,
            default_tab_group: "Login".into(),
            repeater_expand_tags: true,
            intruder_expand_tags: true,
            match_replace_expand_tags: true,
            session_rules_expand_tags: true,
            custom_tags: vec![crate::conversion_tag_defs::CustomTag {
                name: "sign".into(),
                params: vec!["key".into()],
                body: "<@hmac-sha256($key)>$input</@hmac-sha256>".into(),
                note: String::new(),
            }],
            keep_interim_responses: false,
        };
        let mut tree = json!({});
        add_options(&mut tree, &want);
        assert_eq!(tree["misc"]["conversion_tags"][0]["name"], "sign");
        assert_eq!(tree["sequencer"]["live_capture"]["num_threads"], 3);
        assert_eq!(tree["sequencer"]["live_capture"]["throttle"], 250);
        assert_eq!(tree["misc"]["embedded_browser"]["disable_gpu"], true);
        assert_eq!(
            tree["misc"]["collaborator_server"]["poll_over_unencrypted_http"],
            true
        );
        for tree in [tree.clone(), json!({ "project_options": tree })] {
            let mut got = ToolSettings::default();
            let mut notes = Vec::new();
            assert!(apply_options(&tree, &mut got, &mut notes));
            assert_eq!(got, want);
            assert!(notes.is_empty(), "{notes:?}");
        }
    }

    /// UG-13: Burp's two switches are one here. Not understanding interim
    /// responses is not offered, and a file that asks for it is told so once.
    #[test]
    fn burps_100_continue_switches_map_to_one_setting() {
        let import = |remove: bool, understand: bool| {
            let tree = json!({"project_options": {"http": {"status_100_responses": {
                "remove_100_continue_responses": remove,
                "understand_100_continue_responses": understand
            }}}});
            let mut got = ToolSettings::default();
            let mut notes = Vec::new();
            assert!(apply_options(&tree, &mut got, &mut notes));
            (got.keep_interim_responses, notes.len())
        };
        assert_eq!(import(false, true), (true, 0), "Burp's defaults");
        assert_eq!(import(true, true), (false, 0));
        assert_eq!(import(false, false), (true, 1));
        let mut tree = json!({});
        add_options(&mut tree, &ToolSettings::default());
        assert_eq!(
            tree["http"]["status_100_responses"],
            json!({
                "remove_100_continue_responses": false,
                "understand_100_continue_responses": true
            })
        );
    }

    #[test]
    fn a_value_out_of_range_or_of_the_wrong_type_is_noted_and_ignored() {
        let tree = json!({
            "sequencer": {"live_capture": {"num_threads": 0, "throttle": -1}},
            "misc": {"new_tasks_paused": "yes"}
        });
        let mut got = ToolSettings::default();
        let mut notes = Vec::new();
        assert!(!apply_options(&tree, &mut got, &mut notes));
        assert!(got.is_default());
        assert_eq!(notes.len(), 3, "{notes:?}");
    }

    #[test]
    fn the_settings_in_force_are_kept_within_their_limits() {
        let shared = Shared::in_memory();
        assert!(get(&shared).is_default());
        set(
            &shared,
            ToolSettings {
                capture_threads: 0,
                capture_throttle_ms: u64::MAX,
                ..Default::default()
            },
        );
        assert_eq!(get(&shared).capture_threads, 1);
        assert_eq!(get(&shared).capture_throttle_ms, MAX_CAPTURE_THROTTLE_MS);
    }
}
