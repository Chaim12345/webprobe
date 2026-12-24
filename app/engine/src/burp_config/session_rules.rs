//! Session handling rules in Burp's key names
//! (`sessions.session_handling_rules`, #1770).
//!
//! A Burp rule has several actions, WebProbe's has one: a rule read from a
//! file becomes one WebProbe rule per action, in the same order and with the
//! same name, and rules that follow each other with the same name, tools and
//! scope are written back as one.
//!
//! The shapes of `use_cookies` and `run_macro` are known (a Burp export and
//! PortSwigger's Replicator extension). Of the other actions only the key
//! names are, not what `type` says, so they are told apart by their keys on
//! the way in and are not written.

use super::{add_scope_options, macro_serial, scope_from_options};
use crate::net::{AdvancedScopeRule, Macro, NameFilter, ScopeProtocol, ScopeRules};
use crate::net::{SessionRule, Shared, UrlScope};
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
        "target" => return Some(UrlScope::Target),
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
        UrlScope::Target => ("target", json!({})),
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
        ..SessionRule::new()
    };
    let is_check = has("look_for") || has("validation_action");
    if (has("macro_serial_number") || kind == "run_macro") && !is_check {
        let serial = action["macro_serial_number"].as_i64();
        let Some((_, name)) = serials.iter().find(|(s, _)| Some(*s) == serial) else {
            notes.push(format!("{kind}: its macro is not in the file; skipped"));
            return None;
        };
        rule.value.clone_from(name);
        rule.action = "run macro".into();
        rule.cookies = NameFilter::none();
        if flag(action, "update_with_cookies", true) {
            rule.cookies = name_filter(action, "cookies");
        }
        if flag(action, "update_with_params", true) {
            rule.params = name_filter(action, "params");
        }
        if has("pass_back") {
            rule.action = "post-request macro".into();
            if text(action, "pass_back").contains("final") {
                notes.push(format!(
                    "{kind}: the tool gets the response to its own request, not the macro's"
                ));
            }
        }
    } else if kind == "use_cookies" {
        rule.action = "use cookie jar".into();
        rule.cookies = name_filter(action, "cookies");
    } else if has("action_name") {
        rule.action = "invoke extension".into();
        rule.value = text(action, "action_name").into();
    } else if has("name") && has("value") {
        let (name, value) = (text(action, "name"), text(action, "value"));
        if has("add_as") {
            rule.action = "set parameter".into();
            rule.value = format!("{name}={value}");
            if flag(action, "add_if_not_present", false) {
                notes.push(format!(
                    "{kind}: {name} is set where the request has it and not added elsewhere"
                ));
            }
        } else {
            rule.action = "set header".into();
            rule.value = format!("{name}: {value}");
            if !flag(action, "add_if_not_present", true) {
                notes.push(format!(
                    "{kind}: {name} is also added to a request without it"
                ));
            }
        }
    } else {
        notes.push(format!("the action `{kind}` is not supported; skipped"));
        return None;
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
        && a.named_params == b.named_params
        && a.cookies == b.cookies
        && a.params == b.params
        && url_scope_json(&a.urls) == url_scope_json(&b.urls)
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
    let mut live = shared.session.rules.lock();
    live.retain(|old| {
        !read
            .iter()
            .any(|new| new.name == old.name && (!new.name.is_empty() || same_rule(new, old)))
    });
    live.append(&mut read);
    Some(count)
}

/// What a file in Burp's format leaves out of `macros`, one line each.
pub fn macro_export_notes(macros: &[Macro]) -> Vec<String> {
    let mut notes = Vec::new();
    for m in macros {
        for (i, step) in crate::macros::parse(&m.request).iter().enumerate() {
            for (name, _) in &step.capture {
                notes.push(format!(
                    "macro {:?} item {}: the custom parameter {name:?} is not exported: \
                     its form in Burp's file is not known",
                    m.name,
                    i + 1
                ));
            }
        }
    }
    notes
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

/// A rule's action in Burp's shape, for the two that are known.
fn action_json(rule: &SessionRule) -> Result<Value, NoBurpForm> {
    fn filter(action: &mut Value, what: &str, names: &NameFilter) -> Result<(), NoBurpForm> {
        if names.only {
            return Err(NoBurpForm(format!(
                "only some {what} by name, which has no known form"
            )));
        }
        action[format!("match_{what}")] = json!("all_except");
        if !names.names.is_empty() {
            action[format!("all_{what}_except")] = json!(names.names);
        }
        Ok(())
    }
    let mut action = json!({ "enabled": rule.enabled });
    match rule.action.as_str() {
        "use cookie jar" => {
            filter(&mut action, "cookies", &rule.cookies)?;
            action["type"] = json!("use_cookies");
        }
        "run macro" => {
            for (what, names) in [("cookies", &rule.cookies), ("params", &rule.params)] {
                let on = *names != NameFilter::none();
                action[format!("update_with_{what}")] = json!(on);
                let all = NameFilter::default();
                filter(&mut action, what, if on { names } else { &all })?;
            }
            action["type"] = json!("run_macro");
            action["macro_serial_number"] = json!(macro_serial(&rule.value));
            action["tolerate_url_mismatch"] = json!(false);
            action["invoke_extension_action"] = json!(false);
        }
        other => {
            return Err(NoBurpForm(format!(
                "the form of `{other}` in Burp's file is not known"
            )));
        }
    }
    Ok(action)
}

#[cfg(test)]
#[path = "session_rules_tests.rs"]
mod tests;
