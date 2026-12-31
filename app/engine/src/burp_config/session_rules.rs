//! Session handling rules in Burp's key names
//! (`sessions.session_handling_rules`, #1770).
//!
//! A Burp rule has several actions, WebProbe's has one: a rule read from a
//! file becomes one WebProbe rule per action, in the same order and with the
//! same name, and rules that follow each other with the same name, tools and
//! scope are written back as one.
//!
//! The shapes are those of a Burp export with every action
//! (qa/burp-captures-2026-12-24/macro-custom-params).

use super::{add_scope_options, macro_serial, scope_from_options};
use crate::net::{Add, MATCH_REPLACE, SET_VALUES, UPDATE_HEADER, set_value_action};
use crate::net::{AdvancedScopeRule, BROWSER_RECOVERY, Macro, NameFilter, ScopeProtocol};
use crate::net::{ScopeRules, SessionCheck, SessionRule, Shared, UrlScope};
use crate::saved_items::{Kind, Library, SavedAction};
use serde_json::{Map, Value, json};

const KEY: &str = "sessions.session_handling_rules";
/// What Burp calls its own rule, on in every new project. WebProbe keeps it
/// as the cookie jar's list of tools.
const JAR_RULE: &str = "Use cookies from Burp's cookie jar";

fn section<'a>(json: &'a Value, name: &str) -> Option<&'a Value> {
    ["/sessions/", "/project_options/sessions/"]
        .iter()
        .find_map(|at| json.pointer(&format!("{at}{name}")))
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or_default()
}

fn flag(v: &Value, key: &str, default: bool) -> bool {
    v.get(key).and_then(Value::as_bool).unwrap_or(default)
}

fn names(v: &Value, key: &str) -> Vec<String> {
    let list = v.get(key).and_then(Value::as_array);
    let list = list.into_iter().flatten().filter_map(Value::as_str);
    list.map(str::to_string).collect()
}

/// `match_cookies` or `match_params` of an action with its list of names.
fn name_filter(action: &Value, what: &str) -> NameFilter {
    match text(action, &format!("match_{what}")) {
        "" | "all_except" => NameFilter {
            only: false,
            names: names(action, &format!("all_{what}_except")),
        },
        _ => NameFilter {
            only: true,
            names: names(action, &format!("specified_{what}")),
        },
    }
}

/// A rule that only uses the whole jar, on every URL: what the cookie jar's
/// own list of tools says.
pub(crate) fn is_jar_rule(rule: &Value) -> bool {
    let actions = rule.get("actions").and_then(Value::as_array);
    let mut on = actions
        .into_iter()
        .flatten()
        .filter(|a| flag(a, "enabled", true))
        .peekable();
    on.peek().is_some()
        && on.all(|a| {
            text(a, "type") == "use_cookies" && name_filter(a, "cookies") == NameFilter::default()
        })
        && text(rule, "url_scope") == "all"
        && !flag(rule, "restrict_scope_to_named_params", false)
}

/// What the jar's rule says beside the tools that use it. WebProbe keeps the
/// tools only (`cookie_jar::apply_to`), so the rest is named.
pub(crate) fn jar_rule_notes(at: &str, rule: &Value, notes: &mut Vec<String>) {
    let filled = |key: &str| {
        let list = rule.get(key).and_then(Value::as_array);
        list.is_some_and(|list| !list.is_empty())
    };
    if !["", JAR_RULE].contains(&text(rule, "description")) {
        notes.push(format!("{at}.description is not kept"));
    }
    for key in ["include_in_scope", "exclude_from_scope", "named_params"] {
        if filled(key) {
            notes.push(format!(
                "{at}.{key} is not kept: the rule is for every URL and parameter"
            ));
        }
    }
    if flag(rule, "url_scope_advanced_mode", false) {
        notes.push(format!(
            "{at}.url_scope_advanced_mode is not kept: the rule is for every URL"
        ));
    }
}

/// The macros a file's or the project's serial numbers stand for.
pub(crate) fn macro_serials(json: &Value, macros: &[Macro]) -> Vec<(i64, String)> {
    let listed = section(json, "macros").and_then(|m| m.get("macros"));
    let listed = listed.and_then(Value::as_array).into_iter().flatten();
    let listed = listed.enumerate().filter_map(|(n, m)| {
        let serial = m.get("serial_number")?.as_i64()?;
        Some((serial, super::macro_name(m, n)))
    });
    let own = macros
        .iter()
        .map(|m| (macro_serial(&m.name), m.name.clone()));
    listed.chain(own).collect()
}

/// The URL scope a rule names; None when it cannot be read.
fn url_scope(rule: &Value, notes: &mut Vec<String>) -> Option<UrlScope> {
    match text(rule, "url_scope") {
        "all" => return Some(UrlScope::All),
        // `target`: written by WebProbe before Burp's word was known.
        "suite" | "target" => return Some(UrlScope::Target),
        "custom" => {}
        other => {
            notes.push(format!("the URL scope `{other}` is not known"));
            return None;
        }
    }
    let list = |key: &str| rule.get(key).cloned().unwrap_or_else(|| json!([]));
    let (include, exclude) = (list("include_in_scope"), list("exclude_from_scope"));
    // Files from before the switch have the entries only.
    let by_fields = |l: &Value| {
        l.as_array()
            .is_some_and(|l| l.iter().any(|e| e.get("prefix").is_none()))
    };
    let advanced = rule
        .get("url_scope_advanced_mode")
        .cloned()
        .unwrap_or_else(|| json!(by_fields(&include) || by_fields(&exclude)));
    let as_target = json!({ "target": { "scope": {
        "advanced_mode": advanced, "include": include, "exclude": exclude
    } } });
    scope_from_options(&as_target, notes).map(UrlScope::Own)
}

/// The scope keys of a rule in Burp's shape; None when Burp has no form for
/// them. Also how a project file keeps a rule's scope.
pub fn url_scope_json(urls: &UrlScope) -> Option<Value> {
    let (word, lists) = match urls {
        UrlScope::All => ("all", json!({})),
        UrlScope::Target => ("suite", json!({})),
        UrlScope::Own(scope) => {
            let mut tree = json!({});
            add_scope_options(&mut tree, scope);
            ("custom", tree.pointer("/target/scope")?.clone())
        }
    };
    let list = |key: &str| lists.get(key).cloned().unwrap_or_else(|| json!([]));
    Some(json!({
        "exclude_from_scope": list("exclude"),
        "include_in_scope": list("include"),
        "url_scope": word,
        "url_scope_advanced_mode": flag(&lists, "advanced_mode", false),
    }))
}

/// [`url_scope_json`] read back. A scope that cannot be read selects
/// nothing, so a rule is never applied more widely than it was.
pub fn url_scope_from(saved: &Value) -> UrlScope {
    url_scope(saved, &mut Vec::new()).unwrap_or_else(|| UrlScope::Own(ScopeRules::default()))
}

/// The macro an action names by its serial number.
fn macro_of<'a>(action: &Value, serials: &'a [(i64, String)]) -> Option<&'a String> {
    let serial = action.get("macro_serial_number")?.as_i64()?;
    (serials.iter().find(|(s, _)| *s == serial)).map(|(_, name)| name)
}

/// The keys of an action whose value is one of Burp's words, with the words
/// the captures show. `type` is not among them: see [`action_from`].
const WORDS: [(&str, &[&str]); 7] = [
    ("match_cookies", &["all_except", "specified"]),
    ("match_params", &["all_except", "specified"]),
    ("match_indicates", &["invalid", "valid"]),
    ("match_type", &["literal", "regex"]),
    ("pass_back", &["current_response", "final_response"]),
    ("validation_action", &["issue_current_request", "run_macro"]),
    ("add_as", &["url_parameter", "body_parameter", "cookie"]),
];

/// Name the words of `action` that are not known here. Each is read as one of
/// the others, so the rule may do something else than in Burp.
fn note_unknown_words(kind: &str, action: &Value, notes: &mut Vec<String>) {
    for (key, words) in WORDS {
        if let Some(value) = action.get(key).filter(|v| !v.is_null() && *v != "")
            && !value.as_str().is_some_and(|word| words.contains(&word))
        {
            notes.push(format!("{kind}: `{key}` {value} is not known"));
        }
    }
}

/// The types of the actions Burp has.
const TYPES: [&str; 9] = [
    "invoke_extension",
    MATCH_REPLACE_TYPE,
    "prompt_for_browser_recovery",
    "run_macro",
    "run_post_request_macro",
    "set_header",
    "set_param",
    "use_cookies",
    "validate_session",
];

/// What a macro updates in the request after it.
fn updates_from(action: &Value, rule: &mut SessionRule) {
    let filter = |what: &str| match flag(action, &format!("update_with_{what}"), true) {
        true => name_filter(action, what),
        false => NameFilter::none(),
    };
    (rule.cookies, rule.params) = (filter("cookies"), filter("params"));
    rule.tolerate_url_mismatch = flag(action, "tolerate_url_mismatch", false);
}

/// `validate_session`: Burp's "Check session is valid".
fn check_from(
    action: &Value,
    serials: &[(i64, String)],
    rule: &mut SessionRule,
    notes: &mut Vec<String>,
) -> Option<()> {
    rule.action = "check session".into();
    rule.check = text(action, "look_for").into();
    rule.check_invalid_on_match = text(action, "match_indicates") != "valid";
    rule.check_how = SessionCheck {
        in_headers: flag(action, "inspect_http_headers", false),
        in_body: flag(action, "inspect_response_body", false),
        in_redirect: flag(action, "inspect_redirection_url", false),
        regex: text(action, "match_type") == "regex",
        case_sensitive: flag(action, "case_sensitive", false),
        by_macro: String::new(),
        stop_if_valid: flag(action, "stop_if_valid", false),
        every: 1,
    };
    if let Err(why) = rule.check_how.expression(&rule.check) {
        notes.push(format!(
            "validate_session: its expression is not valid here: {why}; skipped"
        ));
        return None;
    }
    if text(action, "validation_action") == "run_macro" {
        let Some(name) = macro_of(action, serials) else {
            notes.push("validate_session: its macro is not in the file; skipped".into());
            return None;
        };
        rule.check_how.by_macro.clone_from(name);
    }
    if flag(action, "validate_every_num_requests", false) {
        let count = action["request_count"].as_u64().unwrap_or(1);
        rule.check_how.every = count.clamp(1, u64::from(u32::MAX)) as u32;
    }
    rule.cookies = NameFilter::none();
    let part = |key: &str| action.get(key).cloned().unwrap_or_default();
    match text(action, "action") {
        _ if !flag(action, "perform_action_if_invalid", false) => {}
        "prompt" => {
            rule.value = BROWSER_RECOVERY.into();
            rule.cookies = name_filter(&part("prompt_action"), "cookies");
        }
        "run_macro" => {
            let run = part("run_macro_action");
            match macro_of(&run, serials) {
                Some(name) => {
                    rule.value.clone_from(name);
                    updates_from(&run, rule);
                }
                None => notes.push(
                    "validate_session: the macro for an invalid session is not in the file".into(),
                ),
            }
            if flag(&run, "invoke_extension_action", false) {
                notes.push(format!(
                    "validate_session: the extension action {:?} is not run after the macro",
                    text(&run, "extension_action")
                ));
            }
        }
        other => notes.push(format!(
            "validate_session: `{other}` for an invalid session is not known"
        )),
    }
    Some(())
}

/// Burp's words for where a value the request does not have is added.
const ADD_AS: [(Add, &str); 3] = [
    (Add::Url, "url_parameter"),
    (Add::Body, "body_parameter"),
    (Add::Cookie, "cookie"),
];
/// Burp's word for its "Replace matching parts of the request".
const MATCH_REPLACE_TYPE: &str = "match_and_replace";

/// One action as WebProbe's action, its value, and the cookies and
/// parameters it updates.
fn action_from(
    action: &Value,
    serials: &[(i64, String)],
    notes: &mut Vec<String>,
) -> Option<SessionRule> {
    let has = |key: &str| action.get(key).is_some();
    let kind = text(action, "type");
    let mut rule = SessionRule {
        params: NameFilter::none(),
        tolerate_url_mismatch: false,
        ..SessionRule::new()
    };
    note_unknown_words(kind, action, notes);
    for part in ["prompt_action", "run_macro_action"] {
        if let Some(part) = action.get(part) {
            note_unknown_words(kind, part, notes);
        }
    }
    if flag(action, "invoke_extension_action", false) && text(action, "extension_action").is_empty()
    {
        notes.push(format!(
            "{kind}: an extension action is to run after the macro and none is named"
        ));
    }
    let is_check = has("look_for") || has("validation_action");
    if kind == "validate_session" {
        check_from(action, serials, &mut rule, notes)?;
    } else if (has("macro_serial_number") || kind == "run_macro") && !is_check {
        let Some(name) = macro_of(action, serials) else {
            notes.push(format!("{kind}: its macro is not in the file; skipped"));
            return None;
        };
        rule.value.clone_from(name);
        rule.action = "run macro".into();
        updates_from(action, &mut rule);
        if has("pass_back") {
            rule.action = "post-request macro".into();
            if rule.params != NameFilter::none() {
                notes.push(format!(
                    "{kind}: the macro's first request is sent as it was recorded"
                ));
            }
            if text(action, "pass_back").contains("final") {
                notes.push(format!(
                    "{kind}: the tool gets the response to its own request, not the macro's"
                ));
            }
        }
    } else if kind == SIGN_TYPE {
        // #2025: WebProbe's own action; Burp's file has no key for it.
        let scheme = action.get("signing").cloned().unwrap_or_default();
        match serde_json::from_value::<crate::signing::Signing>(scheme) {
            Ok(signing) => {
                rule.action = crate::net::SIGN_ACTION.into();
                rule.sign = Some(signing);
            }
            Err(why) => {
                // The error names keys, never values.
                notes.push(format!(
                    "{kind}: its `signing` settings could not be read ({}); skipped",
                    why.to_string().split(" at line").next().unwrap_or_default()
                ));
                return None;
            }
        }
    } else if kind == AUTH_TYPE {
        match serde_json::from_value::<crate::authn::Authentication>(action.clone()) {
            Ok(auth) => {
                rule.action = crate::net::AUTH_ACTION.into();
                rule.auth = Some(auth);
            }
            Err(why) => {
                notes.push(format!(
                    "{kind}: its settings could not be read ({}); skipped",
                    why.to_string().split(" at line").next().unwrap_or_default()
                ));
                return None;
            }
        }
    } else if kind == SAVED_TYPE {
        return saved_action(&Library::user(), text(action, "name"), serials, notes);
    } else if kind == "use_cookies" {
        rule.action = "use cookie jar".into();
        rule.cookies = name_filter(action, "cookies");
    } else if has("action_name") {
        rule.action = "invoke extension".into();
        rule.value = text(action, "action_name").into();
    } else if has("name") && has("value") {
        let (name, value) = (text(action, "name"), text(action, "value"));
        if has("add_as") {
            let place = text(action, "add_as");
            let add = ADD_AS.iter().find(|(_, word)| *word == place);
            let add = match (flag(action, "add_if_not_present", false), add) {
                (false, _) => None,
                (true, Some((add, _))) => Some(*add),
                (true, None) => {
                    notes.push(format!("{kind}: `add_as` {place:?} is not known; skipped"));
                    return None;
                }
            };
            let known = SET_VALUES.iter().find(|(_, adds)| *adds == add);
            rule.action = known?.0.into();
            rule.value = format!("{name}={value}");
        } else {
            let added = flag(action, "add_if_not_present", true);
            let action = if added { "set header" } else { UPDATE_HEADER };
            rule.action = action.into();
            rule.value = format!("{name}: {value}");
        }
    } else if kind == MATCH_REPLACE_TYPE {
        rule.action = MATCH_REPLACE.into();
        rule.check_how.regex = flag(action, "is_regex_match", false);
        rule.check = match text(action, "match") {
            expression if rule.check_how.regex => by_line(expression),
            literal => literal.into(),
        };
        rule.value = text(action, "replacement").into();
        let pattern = (rule.check.as_str(), rule.check_how.regex);
        if let Err(why) = webprobe_analysis::rules::edits_in_message(b"", pattern, &rule.value) {
            notes.push(format!("{kind}: {why}; the rule changes nothing"));
        }
    } else {
        notes.push(format!("the action `{kind}` is not supported; skipped"));
        return None;
    }
    // Read by its other keys. WebProbe's own types have returned or are known.
    if !TYPES.contains(&kind) && ![SIGN_TYPE, AUTH_TYPE].contains(&kind) {
        notes.push(format!(
            "the action `{kind}` is not known; read as \"{}\"",
            rule.action
        ));
    }
    Some(rule)
}

/// One Burp rule as WebProbe's; empty when none of it could be read.
pub(crate) fn rule_from(
    rule: &Value,
    serials: &[(i64, String)],
    notes: &mut Vec<String>,
) -> Vec<SessionRule> {
    let mut found = Vec::new();
    let Some(urls) = url_scope(rule, &mut found) else {
        found.push("skipped".into());
        notes.append(&mut found);
        return Vec::new();
    };
    let mut tools = names(rule, "tools_scope");
    tools.retain(|tool| {
        let known = webprobe_session::cookie_jar::TOOLS.contains(&tool.as_str());
        if !known {
            found.push(format!("session rules do not run for {tool}"));
        }
        known
    });
    let mut named_params = Vec::new();
    if flag(rule, "restrict_scope_to_named_params", false) {
        named_params = names(rule, "named_params");
        if named_params.is_empty() {
            found.push("it is restricted to parameters and names none; skipped".into());
            notes.append(&mut found);
            return Vec::new();
        }
    }
    let actions = rule.get("actions").and_then(Value::as_array);
    let mut out = Vec::new();
    for action in actions.into_iter().flatten() {
        let Some(read) = action_from(action, serials, &mut found) else {
            continue;
        };
        // Burp's "After running the macro, invoke a Burp extension action
        // handler": a rule of its own here, right behind the macro's.
        let handler = text(action, "extension_action");
        let after =
            (flag(action, "invoke_extension_action", false) && !handler.is_empty()).then(|| {
                SessionRule {
                    action: "invoke extension".into(),
                    value: handler.into(),
                    ..SessionRule::new()
                }
            });
        for read in std::iter::once(read).chain(after) {
            out.push(SessionRule {
                enabled: flag(rule, "enabled", true) && flag(action, "enabled", true),
                name: text(rule, "description").to_string(),
                tools: tools.clone(),
                urls: urls.clone(),
                named_params: named_params.clone(),
                ..read
            });
        }
    }
    notes.append(&mut found);
    out
}

/// Whether two rules say the same, name included.
fn same_rule(a: &SessionRule, b: &SessionRule) -> bool {
    a.enabled == b.enabled
        && a.name == b.name
        && a.action == b.action
        && a.host_match == b.host_match
        && a.value == b.value
        && a.tools == b.tools
        && a.check == b.check
        && a.check_invalid_on_match == b.check_invalid_on_match
        && a.check_how == b.check_how
        && a.tolerate_url_mismatch == b.tolerate_url_mismatch
        && a.named_params == b.named_params
        && a.cookies == b.cookies
        && a.params == b.params
        && a.sign == b.sign
        && a.auth == b.auth
        && url_scope_json(&a.urls) == url_scope_json(&b.urls)
}

/// #2025: the `type` of the "sign request" action in a settings file. Its
/// `signing` object is the scheme with its settings, as
/// `crate::signing::Signing` writes them: `{"scheme": "hawk", "id": ...}`.
const SIGN_TYPE: &str = "sign_request";

/// #2098: the `type` of the "apply authentication" action. Its other keys
/// are Burp's too (`crate::authn`).
const AUTH_TYPE: &str = "authentication";

/// #2111: the `type` of an action that is in this user's library; its
/// `name` is the name it was saved under. Only read: an export has the action
/// itself.
const SAVED_TYPE: &str = "saved_action";

fn saved_action(
    library: &Library,
    name: &str,
    serials: &[(i64, String)],
    notes: &mut Vec<String>,
) -> Option<SessionRule> {
    match library.load::<SavedAction>(Kind::SessionAction, name) {
        Ok(saved) => {
            let macros: Vec<String> = serials.iter().map(|(_, name)| name.clone()).collect();
            let to_do = saved.to_do(&macros).into_iter();
            notes.extend(to_do.map(|what| format!("{SAVED_TYPE} {name:?}: {what}")));
            let mut rule = SessionRule::new();
            saved.put_into(&mut rule);
            Some(rule)
        }
        Err(why) => {
            notes.push(format!("{SAVED_TYPE}: {why}; skipped"));
            None
        }
    }
}

/// Put a file's session handling rules in force: one with the name of a rule
/// that is there replaces it, the others are added in the file's order. A
/// rule without a name replaces only one that is the same throughout.
/// Burp's own cookie jar rule is left to the caller. The number of rules
/// read, None when the file has no such section.
pub fn apply_session_rules(
    json: &Value,
    shared: &Shared,
    notes: &mut Vec<String>,
) -> Option<usize> {
    let (read, count) = read_session_rules(json, shared, notes)?;
    put_session_rules(&mut shared.session.rules.lock(), read, notes);
    shared.session.forget_checks();
    Some(count)
}

/// The rules of a file's section, and how many of the file's rules they
/// came from; None when the file has no such section. Nothing is changed.
pub fn read_session_rules(
    json: &Value,
    shared: &Shared,
    notes: &mut Vec<String>,
) -> Option<(Vec<SessionRule>, usize)> {
    let rules = section(json, "session_handling_rules")?
        .get("rules")?
        .as_array()?;
    let serials = macro_serials(json, &shared.session.macros.lock());
    let mut read = Vec::new();
    let mut count = 0;
    for (i, rule) in rules.iter().enumerate().filter(|(_, r)| !is_jar_rule(r)) {
        let mut found = Vec::new();
        let made = rule_from(rule, &serials, &mut found);
        let name = text(rule, "description");
        notes.extend(found.iter().map(|n| {
            format!(
                "{KEY}.rules[{i}] ({name}): {}",
                n.replace("target.scope", "scope")
            )
        }));
        count += usize::from(!made.is_empty());
        read.extend(made);
    }
    // Burp's post-request macro is an action like the others, which a valid
    // session ends; here those rules run after the request, on their own.
    let ends = (read.iter()).position(|r| r.enabled && r.check_how.stop_if_valid);
    if let Some(at) = ends
        && (read[at..].iter()).any(|r| r.enabled && r.action == "post-request macro")
    {
        notes.push(format!(
            "{KEY}: a post-request macro after a session check also runs when the session is valid"
        ));
    }
    Some((read, count))
}

/// Put rules read from a file among those in force (`live`): see
/// [`apply_session_rules`].
///
/// #2025: an exported file has no signing secrets, so a signing rule read
/// from one keeps those of the rule it replaces, when it is used as that
/// rule was: the same tools, hosts, URLs and parameters, and the same way
/// of signing. A file that widens any of these does not get the old
/// secrets; the rule is put in force without them and a note says so.
pub fn put_session_rules(
    live: &mut Vec<SessionRule>,
    mut read: Vec<SessionRule>,
    notes: &mut Vec<String>,
) {
    for new in read.iter_mut().filter(|r| !r.name.is_empty()) {
        let Some(old) = live.iter().find(|old| old.name == new.name) else {
            continue;
        };
        let same_use = new.tools.iter().all(|t| old.tools.contains(t))
            && new.host_match == old.host_match
            && new.named_params == old.named_params
            && url_scope_json(&new.urls) == url_scope_json(&old.urls);
        // Decided on what would be lost, not on what the scheme needs: a
        // rule can have one secret as a `{{reference}}`, which an export
        // keeps, and another as a value, which it leaves out.
        let kept = match (&mut new.sign, &old.sign, &mut new.auth, &old.auth) {
            (Some(new), Some(old), ..) if new.would_lose(old) => {
                same_use && new.keep_secrets_of(old)
            }
            (_, _, Some(new), Some(old)) if new.method.would_lose(&old.method) => {
                same_use && new.method.keep_secrets_of(&old.method)
            }
            _ => continue,
        };
        if !kept {
            notes.push(format!(
                "{KEY} ({}): its scope or its way of signing or authenticating differs from the rule it replaces, so that rule's secrets were not kept: fill them in",
                new.name
            ));
        }
    }
    live.retain(|old| {
        !read
            .iter()
            .any(|new| new.name == old.name && (!new.name.is_empty() || same_rule(new, old)))
    });
    live.append(&mut read);
}

/// `sessions.session_handling_rules`: Burp's cookie jar rule for the tools in
/// `jar_users`, then the session rules. What Burp's file cannot hold is
/// returned, one line each, and left out.
pub fn add_session_rules(
    options: &mut Value,
    jar_users: &[String],
    rules: &[SessionRule],
) -> Vec<String> {
    let mut notes = Vec::new();
    let tools: Vec<&str> = super::COOKIE_JAR_USERS
        .into_iter()
        .filter(|t| jar_users.iter().any(|a| a == t))
        .collect();
    let mut out: Vec<Value> = Vec::new();
    let everywhere = json!({
        "exclude_from_scope": [], "include_in_scope": [],
        "url_scope": "all", "url_scope_advanced_mode": false,
    });
    if !tools.is_empty() {
        let jar = json!({"enabled": true, "match_cookies": "all_except", "type": "use_cookies"});
        out.push(burp_rule(
            JAR_RULE,
            true,
            json!(tools),
            &[],
            everywhere,
            jar,
        ));
    }
    // The rule the last entry of `out` came from.
    let mut last: Option<&SessionRule> = None;
    for rule in rules {
        let (action, scope) = match (action_json(rule), scope_json(rule)) {
            (Ok(action), Ok(scope)) => (action, scope),
            (Err(why), _) | (_, Err(why)) => {
                notes.push(format!(
                    "session rule {:?} is not exported: {why}",
                    rule.name
                ));
                last = None;
                continue;
            }
        };
        if rule.sign.as_ref().is_some_and(|s| !s.secrets().is_empty())
            && action["type"] == SIGN_TYPE
        {
            notes.push(format!(
                "session rule {:?}: the secrets of its signing scheme are left out",
                rule.name
            ));
        }
        if rule.auth.as_ref().is_some_and(|a| a.method.has_secrets()) && action["type"] == AUTH_TYPE
        {
            notes.push(format!(
                "session rule {:?}: the secrets of its authentication are left out",
                rule.name
            ));
        }
        let made = burp_rule(
            &rule.name,
            rule.enabled,
            json!(rule.tools),
            &rule.named_params,
            scope,
            action,
        );
        if last.is_some_and(|l| l.name == rule.name)
            && let Some(before) = out.last_mut()
            && [
                "tools_scope",
                "named_params",
                "include_in_scope",
                "exclude_from_scope",
                "url_scope",
            ]
            .iter()
            .all(|k| before[*k] == made[*k])
        {
            let on = flag(before, "enabled", false) || rule.enabled;
            before["enabled"] = json!(on);
            if let (Some(list), Some(more)) =
                (before["actions"].as_array_mut(), made["actions"].as_array())
            {
                list.extend(more.iter().cloned());
            }
        } else {
            out.push(made);
        }
        last = Some(rule);
    }
    if let Some(root) = options.as_object_mut()
        && let Some(sessions) = root
            .entry("sessions")
            .or_insert_with(|| Value::Object(Map::new()))
            .as_object_mut()
    {
        sessions.insert("session_handling_rules".into(), json!({ "rules": out }));
    }
    notes
}

fn burp_rule(
    name: &str,
    enabled: bool,
    tools: Value,
    named_params: &[String],
    scope: Value,
    action: Value,
) -> Value {
    let mut rule = json!({
        "actions": [action],
        "description": name,
        "enabled": enabled,
        "named_params": named_params,
        "restrict_scope_to_named_params": !named_params.is_empty(),
        "tools_scope": tools,
    });
    if let (Some(rule), Value::Object(scope)) = (rule.as_object_mut(), scope) {
        rule.extend(scope);
    }
    rule
}

/// Why a rule is left out of a file in Burp's format.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct NoBurpForm(String);

/// The URL scope with the host text WebProbe's rules have beside it.
fn scope_json(rule: &SessionRule) -> Result<Value, NoBurpForm> {
    let on_host;
    let urls = match (&rule.urls, rule.host_match.as_str()) {
        (urls, "") => urls,
        (UrlScope::All, host) => {
            on_host = UrlScope::Own(ScopeRules::with_advanced(
                Vec::new(),
                vec![AdvancedScopeRule {
                    enabled: true,
                    include: true,
                    protocol: ScopeProtocol::Any,
                    host: regex::escape(host),
                    port: String::new(),
                    file: String::new(),
                }],
                true,
            ));
            &on_host
        }
        _ => {
            return Err(NoBurpForm(
                "Burp has no rule with both a URL scope and a host text".into(),
            ));
        }
    };
    url_scope_json(urls)
        .ok_or_else(|| NoBurpForm("its URL scope has no form in Burp's file".into()))
}

/// `names` as `match_cookies` or `match_params` with its list.
fn put_filter(action: &mut Value, what: &str, names: &NameFilter) {
    let (word, list) = match names.only {
        true => ("specified", format!("specified_{what}")),
        false => ("all_except", format!("all_{what}_except")),
    };
    action[format!("match_{what}")] = json!(word);
    if !names.names.is_empty() {
        action[list] = json!(names.names);
    }
}

/// What a macro updates: [`updates_from`] written.
fn put_updates(action: &mut Value, what: &str, names: &NameFilter) {
    let on = *names != NameFilter::none();
    action[format!("update_with_{what}")] = json!(on);
    let all = NameFilter::default();
    put_filter(action, what, if on { names } else { &all });
}

/// `run_macro`, also as the part of a session check.
fn put_run_macro(action: &mut Value, rule: &SessionRule) {
    put_updates(action, "cookies", &rule.cookies);
    put_updates(action, "params", &rule.params);
    action["tolerate_url_mismatch"] = json!(rule.tolerate_url_mismatch);
    action["invoke_extension_action"] = json!(false);
    if !rule.value.is_empty() && rule.value != BROWSER_RECOVERY {
        action["macro_serial_number"] = json!(macro_serial(&rule.value));
    }
}

/// An expression of Burp's to replace, in which `.` stands for a line end too,
/// as WebProbe reads it, where it does not. One without `.` is as it was.
fn by_line(expression: &str) -> String {
    match expression.strip_prefix("(?-s)") {
        Some(rest) => rest.into(),
        None if !expression.contains('.') => expression.into(),
        None => format!("(?s){expression}"),
    }
}

/// The other way round of [`by_line`].
fn across_lines(expression: &str) -> String {
    match expression.strip_prefix("(?s)") {
        Some(rest) => rest.into(),
        None if !expression.contains('.') => expression.into(),
        None => format!("(?-s){expression}"),
    }
}

/// "check session" as `validate_session`.
fn put_check(action: &mut Value, rule: &SessionRule) {
    let how = &rule.check_how;
    let (mut run, mut prompt) = (json!({}), json!({}));
    let recovery = rule.value == BROWSER_RECOVERY;
    let all = SessionRule {
        tolerate_url_mismatch: false,
        ..SessionRule::new()
    };
    put_run_macro(&mut run, if recovery { &all } else { rule });
    let cookies = if recovery {
        &rule.cookies
    } else {
        &all.cookies
    };
    put_filter(&mut prompt, "cookies", cookies);
    let more = json!({
        "action": if recovery { "prompt" } else { "run_macro" },
        "case_sensitive": how.case_sensitive,
        "inspect_http_headers": how.in_headers,
        "inspect_redirection_url": how.in_redirect,
        "inspect_response_body": how.in_body,
        "look_for": rule.check,
        "match_indicates": if rule.check_invalid_on_match { "invalid" } else { "valid" },
        "match_type": if how.regex { "regex" } else { "literal" },
        "perform_action_if_invalid": !rule.value.is_empty(),
        "prompt_action": prompt,
        "request_count": if how.every > 1 { how.every } else { 10 },
        "run_macro_action": run,
        "stop_if_valid": how.stop_if_valid,
        "validate_every_num_requests": how.every > 1,
        "validation_action": match how.by_macro.is_empty() {
            true => "issue_current_request",
            false => "run_macro",
        },
    });
    if let (Some(action), Value::Object(more)) = (action.as_object_mut(), more) {
        action.extend(more);
    }
    if !how.by_macro.is_empty() {
        action["macro_serial_number"] = json!(macro_serial(&how.by_macro));
    }
}

/// A rule's action in Burp's shape.
fn action_json(rule: &SessionRule) -> Result<Value, NoBurpForm> {
    // The name and the value of a rule that sets one.
    let pair = |between: char| {
        let filled = rule
            .value
            .split_once('{')
            .is_some_and(|(_, v)| v.contains('}'));
        if filled {
            return Err(NoBurpForm(
                "its value may be filled in from a macro, which Burp's action cannot do".into(),
            ));
        }
        let (name, value) = (rule.value.split_once(between))
            .ok_or_else(|| NoBurpForm(format!("its value has no `{between}`")))?;
        Ok((name.trim(), value.trim()))
    };
    let mut action = json!({ "enabled": rule.enabled });
    let kind = match rule.action.as_str() {
        "use cookie jar" => {
            put_filter(&mut action, "cookies", &rule.cookies);
            "use_cookies"
        }
        "run macro" => {
            put_run_macro(&mut action, rule);
            "run_macro"
        }
        "post-request macro" => {
            put_updates(&mut action, "params", &rule.params);
            action["macro_serial_number"] = json!(macro_serial(&rule.value));
            action["pass_back"] = json!("current_response");
            "run_post_request_macro"
        }
        "check session" => {
            put_check(&mut action, rule);
            "validate_session"
        }
        "invoke extension" => {
            action["action_name"] = json!(rule.value);
            "invoke_extension"
        }
        set @ ("set header" | UPDATE_HEADER) => {
            let (name, value) = pair(':')?;
            (action["name"], action["value"]) = (json!(name), json!(value));
            action["add_if_not_present"] = json!(set != UPDATE_HEADER);
            "set_header"
        }
        MATCH_REPLACE => {
            action["match"] = match rule.check_how.regex {
                true => json!(across_lines(&rule.check)),
                false => json!(rule.check),
            };
            action["is_regex_match"] = json!(rule.check_how.regex);
            action["replacement"] = json!(rule.value);
            MATCH_REPLACE_TYPE
        }
        set @ ("set cookie" | "set parameter") => {
            let (name, value) = pair('=')?;
            (action["name"], action["value"]) = (json!(name), json!(value));
            let cookie = set == "set cookie";
            action["add_if_not_present"] = json!(cookie);
            action["add_as"] = json!(if cookie { "cookie" } else { "url_parameter" });
            "set_param"
        }
        "sign request" => {
            // Without the secrets, as the API client's auths are exported.
            let Some(mut signing) = rule.sign.clone() else {
                return Err(NoBurpForm("it has no signing scheme".into()));
            };
            signing.hide_secrets("");
            action["signing"] = serde_json::to_value(&signing).unwrap_or_default();
            SIGN_TYPE
        }
        crate::net::AUTH_ACTION => {
            let Some(mut auth) = rule.auth.clone() else {
                return Err(NoBurpForm("it has no authentication method".into()));
            };
            auth.method.hide_secrets("");
            if auth.label.is_empty() {
                auth.label.clone_from(&rule.name);
            }
            if let (Ok(Value::Object(settings)), Some(action)) =
                (serde_json::to_value(&auth), action.as_object_mut())
            {
                action.extend(settings);
            }
            AUTH_TYPE
        }
        other => {
            let Some(add) = set_value_action(other) else {
                return Err(NoBurpForm(format!("Burp has no action like `{other}`")));
            };
            let (name, value) = pair('=')?;
            (action["name"], action["value"]) = (json!(name), json!(value));
            action["add_if_not_present"] = json!(add.is_some());
            let place = ADD_AS.iter().find(|(place, _)| Some(*place) == add);
            action["add_as"] = json!(place.map_or("url_parameter", |(_, word)| word));
            "set_param"
        }
    };
    action["type"] = json!(kind);
    Ok(action)
}

#[cfg(test)]
#[path = "session_rules_tests.rs"]
mod tests;
