//! Extension tools for the catalog (REST API, MCP server, CLI): list what
//! is loaded, load one, unload one. Registered by [`crate::register_runtime`]
//! (the engine's catalog cannot start an extension: the loaders live here).
//!
//! Loading runs code from a path the caller names, so it is off until the
//! operator who started the process allows it ([`allow_extension_load`]);
//! listing and unloading are always there.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde_json::{Value, json};
use webprobe_engine::agent::artex::{model::ToolSpec, suite};
use webprobe_support::ext::{Installed, Kind, RunState};

use crate::net::Shared;

static LOAD_ALLOWED: AtomicBool = AtomicBool::new(false);

/// Let `extension_load` start extensions (`--allow-extension-load`).
pub fn allow_extension_load(allowed: bool) {
    LOAD_ALLOWED.store(allowed, Ordering::SeqCst);
}

fn object(properties: Value, required: &[&str]) -> Value {
    json!({"type": "object", "properties": properties, "required": required})
}

/// Add the extension tools to the catalog.
pub fn register() {
    suite::register_extra(
        ToolSpec::new(
            "extension_list",
            "The installed extensions: name, kind, source, whether enabled and running, their last error lines, and what a BApp says of itself (name, version, author, description, signature).",
            object(json!({}), &[]),
        ).reads(),
        extension_list,
    );
    suite::register_extra(
        ToolSpec::new(
            "extension_load",
            "Load an extension and wait for it to start: a Montoya .jar or a .bapp (kind java), a WebProbe API executable's command line (kind process) or an extension.toml (kind wasm). Refused unless the process was started with --allow-extension-load; a .bapp that PortSwigger did not sign also needs --allow-unsigned-bapps.",
            object(
                json!({
                    "source": {"type": "string", "description": "the .jar or .bapp path, the command line, or the extension.toml path"},
                    "kind": {"type": "string", "description": "java, process or wasm; default by file extension"},
                    "timeout_seconds": {"type": "integer", "description": "how long to wait for it to start, default 60; the first Java extension may take up to ten minutes longer, while WebProbe gets Java ready"},
                }),
                &["source"],
            ),
        ).destroys().sends(),
        extension_load,
    );
    suite::register_extra(
        ToolSpec::new(
            "extension_unload",
            "Unload a loaded extension by name, for this run; its unloading handlers run first. It stays installed: its files are kept and the desktop app loads it again at the next start.",
            object(
                json!({"name": {"type": "string", "description": "the name extension_list shows"}}),
                &["name"],
            ),
        )
        .destroys(),
        extension_unload,
    );
}

fn kind_name(kind: Kind) -> &'static str {
    match kind {
        Kind::Java => "java",
        Kind::Process => "process",
        Kind::Wasm => "wasm",
    }
}

fn extension_list(shared: &Arc<Shared>, _args: &Value) -> suite::ToolReply {
    let mut rows: Vec<Value> = crate::ext_host::with_host(shared, |host| {
        host.extensions
            .iter()
            .map(|e| {
                json!({
                    "name": e.hooks.extension_name(),
                    "enabled": e.enabled,
                    "running": e.hooks.run_state() == RunState::Running,
                    "kind": e.source.as_ref().map(|s| kind_name(s.kind)),
                    "source": e.source.as_ref().map(|s| s.source.clone()),
                    "errors": e.hooks.errors(),
                })
            })
            .collect()
    });
    // Outside the host's lock: it reads the bundles.
    for row in &mut rows {
        let source = row["source"].as_str().unwrap_or_default();
        if row["kind"] != "java" {
            continue;
        }
        row["bapp"] = match crate::bapp_file::about(source) {
            None => continue,
            Some(Err(e)) => json!({ "error": e.0 }),
            Some(Ok(about)) => json!({
                "name": about.name,
                "version": about.version,
                "author": about.author,
                "description": about.description,
                "signature": about.signature_text(),
            }),
        };
    }
    Ok(
        json!({"extensions": rows, "load_allowed": LOAD_ALLOWED.load(Ordering::SeqCst)})
            .to_string(),
    )
}

fn extension_load(shared: &Arc<Shared>, args: &Value) -> suite::ToolReply {
    if !LOAD_ALLOWED.load(Ordering::SeqCst) {
        return Err(
            "extension_load is off: start webprobe-headless with --allow-extension-load".into(),
        );
    }
    let source = args
        .get("source")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("extension_load needs a source")?;
    let kind = match args.get("kind").and_then(Value::as_str) {
        Some("java") => Kind::Java,
        Some("process") => Kind::Process,
        Some("wasm") => Kind::Wasm,
        Some(other) => return Err(format!("extension_load: unknown kind '{other}'").into()),
        None if source.to_ascii_lowercase().ends_with(".jar") => Kind::Java,
        None if crate::bapp_file::is_bundle(source) => Kind::Java,
        None if source.to_ascii_lowercase().ends_with(".toml") => Kind::Wasm,
        None => Kind::Process,
    };
    let timeout = args
        .get("timeout_seconds")
        .and_then(Value::as_u64)
        .unwrap_or(60)
        .clamp(1, 600);
    let plan = [Installed {
        kind,
        source: source.to_string(),
        ..Default::default()
    }];
    crate::bapp_file::check_for_run(shared, &plan).map_err(|failures| failures.join("; "))?;
    match crate::ext_store::load_headless(shared, &plan, Duration::from_secs(timeout)) {
        Ok(names) => {
            crate::ext_host::with_host(shared, |host| {
                host.not_loaded.retain(|i| i.source.trim() != source);
            });
            Ok(json!({"loaded": names}).to_string())
        }
        Err(failures) => Err(failures.join("; ").into()),
    }
}

fn extension_unload(shared: &Arc<Shared>, args: &Value) -> suite::ToolReply {
    let name = args
        .get("name")
        .and_then(Value::as_str)
        .ok_or("extension_unload needs a name")?;
    let removed = crate::ext_host::with_host(shared, |host| {
        host.extensions
            .iter()
            .position(|e| e.hooks.extension_name() == name)
            .map(|i| {
                let extension = host.extensions.remove(i);
                // Still installed: the list is saved with it, and the
                // Extensions page offers to start it again.
                host.not_loaded
                    .extend(extension.source.clone().map(|source| Installed {
                        enabled: extension.enabled,
                        ..source
                    }));
                extension
            })
    });
    let Some(extension) = removed else {
        return Err(format!("no loaded extension is named '{name}'").into());
    };
    // Outside the host lock: a sidecar waits up to 5 s for its JVM.
    extension.hooks.unload();
    shared.log(&format!("Unloaded extension {name}"));
    Ok(json!({"unloaded": name}).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(shared: &Arc<Shared>, name: &str, args: Value) -> (bool, Value) {
        let out = webprobe_engine::agent::artex::catalog::call(
            shared,
            1,
            "test",
            "goal",
            &[],
            name,
            args,
        );
        let content = out["content"].as_str().unwrap_or_default().to_string();
        (
            out["ok"] == true,
            serde_json::from_str(&content).unwrap_or(Value::String(content)),
        )
    }

    /// The extension tools declare what they do like the rest (#1685).
    #[test]
    fn extension_tools_declare_what_a_call_does() {
        register();
        let specs = webprobe_engine::agent::artex::catalog::specs();
        for name in ["extension_list", "extension_load", "extension_unload"] {
            let spec = specs.iter().find(|s| s.name == name).expect(name);
            assert!(spec.hints.is_some(), "{name}");
        }
        let load = specs.iter().find(|s| s.name == "extension_load").unwrap();
        assert!(load.hints.unwrap().destructive, "it runs the code it loads");
    }

    /// #1796: a switched-off extension is listed as not running and can be
    /// taken off the list.
    #[test]
    fn a_switched_off_extension_is_listed_as_not_running() {
        register();
        let shared = Shared::in_memory();
        let (tx, rx) = std::sync::mpsc::channel();
        let off = Installed {
            kind: Kind::Process,
            source: "/nonexistent/off".into(),
            enabled: false,
            ..Default::default()
        };
        crate::ext_store::start_in_background(&shared, off, move |r| tx.send(r).unwrap());
        let name = rx.recv_timeout(Duration::from_secs(30)).unwrap().unwrap();
        let (_, list) = call(&shared, "extension_list", json!({}));
        assert_eq!(list["extensions"][0]["name"], name);
        assert_eq!(list["extensions"][0]["enabled"], false);
        assert_eq!(list["extensions"][0]["running"], false);
        let (ok, gone) = call(&shared, "extension_unload", json!({"name": name}));
        assert!(ok, "{gone}");
        let (_, list) = call(&shared, "extension_list", json!({}));
        assert_eq!(list["extensions"], json!([]));
        // Still installed, as the tool says: the next save keeps it.
        let installed = crate::ext_store::current(&shared).known;
        assert_eq!(installed.len(), 1);
        assert_eq!(installed[0].source, "/nonexistent/off");
        assert!(!installed[0].enabled);
    }

    #[test]
    fn extensions_are_listed_and_loading_needs_the_operator() {
        register();
        allow_extension_load(false);
        let shared = Shared::in_memory();
        let (ok, list) = call(&shared, "extension_list", json!({}));
        assert!(ok, "{list}");
        assert_eq!(list["extensions"], json!([]));
        assert_eq!(list["load_allowed"], false);
        let (ok, refused) = call(&shared, "extension_load", json!({"source": "/x/y.jar"}));
        assert!(!ok);
        assert!(
            refused.as_str().unwrap().contains("--allow-extension-load"),
            "{refused}"
        );
        let (ok, missing) = call(&shared, "extension_unload", json!({"name": "none"}));
        assert!(!ok, "{missing}");

        // Allowed: a jar that is not a file is reported, nothing starts.
        allow_extension_load(true);
        let (ok, failed) = call(&shared, "extension_load", json!({"source": "/no/such.jar"}));
        allow_extension_load(false);
        assert!(!ok);
        assert!(failed.as_str().unwrap().contains("not a file"), "{failed}");
        let (ok, bad) = call(
            &shared,
            "extension_load",
            json!({"source": "x", "kind": "ruby"}),
        );
        assert!(!ok, "{bad}");
    }
}
