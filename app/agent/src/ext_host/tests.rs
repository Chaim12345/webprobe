// The tests of `ext_host::tests` that go through the tools or a project file, and the helpers
// they use.

use super::*;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// The line a test prints when it leaves early for want of `what`. With
/// Java required (CI-4: the CI jobs that own these tests set
/// `WEBPROBE_REQUIRE_JAVA`) it fails instead, so no job passes by skipping.
fn skip_line(required: bool, what: &str) -> String {
    assert!(
        !required,
        "WEBPROBE_REQUIRE_JAVA is set, but this test cannot run: {what}"
    );
    format!("skipping: {what}")
}

fn skip(what: &str) {
    let required = std::env::var_os("WEBPROBE_REQUIRE_JAVA").is_some();
    eprintln!("{}", skip_line(required, what));
}

/// [`skip`] for a test that needs a JDK and the Montoya API jar, naming
/// whichever the lookups did not find.
fn skip_without_java() {
    let missing: Vec<String> = [
        webprobe_support::paths::java().err(),
        webprobe_support::paths::montoya_jar().err(),
    ]
    .into_iter()
    .flatten()
    .map(|m| m.to_string())
    .collect();
    if missing.is_empty() {
        skip("no javac next to java (a JDK is needed, not a JRE)");
    } else {
        skip(&missing.join("; "));
    }
}

/// Compile one of `sidecar/stage-tests` into a fresh class directory
/// with its BurpExtension service entry; None (test skipped) without a
/// JDK or a Montoya API jar.
fn stage_extension(name: &str) -> Option<std::path::PathBuf> {
    stage_extension_with(name, webprobe_support::paths::montoya_jar().ok()?)
}

fn stage_extension_with(name: &str, api: std::path::PathBuf) -> Option<std::path::PathBuf> {
    let java = webprobe_support::paths::java().ok()?;
    let javac = [
        java.with_file_name("javac"),
        std::fs::canonicalize(&java).ok()?.with_file_name("javac"),
    ]
    .into_iter()
    .find(|p| p.is_file())?;
    static N: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "wp-stage-{name}-{}-{}-{}",
        std::process::id(),
        webprobe_support::util::now_secs(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(dir.join("META-INF/services")).ok()?;
    std::fs::write(
        dir.join("META-INF/services/burp.api.montoya.BurpExtension"),
        format!("{name}\n"),
    )
    .ok()?;
    let src = concat!(env!("CARGO_MANIFEST_DIR"), "/../sidecar/stage-tests/").to_string()
        + name
        + ".java";
    let ok = Command::new(javac)
        .arg("-nowarn")
        .arg("-cp")
        .arg(&api)
        .arg("-d")
        .arg(&dir)
        .arg(src)
        .status()
        .ok()?
        .success();
    assert!(ok, "javac failed on {name}");
    Some(dir)
}

/// Wait for an asynchronous bridge report (ui state, persisted data).
fn eventually<T>(mut f: impl FnMut() -> Option<T>) -> T {
    for _ in 0..100 {
        if let Some(v) = f() {
            return v;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    panic!("the bridge never reported it");
}

/// #1854: what an extension's checks reported, and the hosts they ran
/// for, are the open project's. Opening another one with any extension
/// loaded, one with no saved data included, starts them anew.
#[test]
fn montoya_scan_checks_report_again_in_another_project() {
    let Some(dir) = stage_extension("RescanExtension") else {
        skip_without_java();
        return;
    };
    let shared = crate::net::Shared::in_memory();
    let sc = Arc::new(JavaSidecar::spawn(dir.to_str().unwrap()).expect("loads"));
    eventually(|| sc.ui().filter(|u| u.passive_checks == 2));
    with_host(&shared, |h| {
        h.extensions.push(LoadedExtension {
            enabled: true,
            hooks: sc.clone(),
            source: None,
            launch: Default::default(),
        })
    });
    let scan = |path: &str| {
        let issues = sc.scan_passive(&ScanMessage {
            request: format!("GET {path} HTTP/1.1\r\nHost: h\r\n\r\n").into_bytes(),
            response: Some(b"HTTP/1.1 200 OK\r\n\r\nx".to_vec()),
            service: HttpService::new("h", 80, false),
            points: Vec::new(),
        });
        let mut names: Vec<String> = issues.into_iter().map(|i| i.name).collect();
        names.sort();
        names
    };
    assert_eq!(scan("/a"), ["per host", "per request"]);
    assert_eq!(scan("/a?x=1"), Vec::<String>::new(), "known at this path");
    assert_eq!(scan("/b"), ["per request"]);

    // A deleted issue is reported again, unless its like is still listed.
    let issue = |name: &str| webprobe_support::issues::ScanIssue {
        name: name.into(),
        base_url: Some("http://h/a".into()),
        ..Default::default()
    };
    shared.issues.lock().push(issue("per host"));
    issues_removed(&shared, &[issue("per host"), issue("per request")]);
    assert_eq!(scan("/a"), ["per request"]);
    shared.issues.lock().clear();
    issues_removed(&shared, &[issue("per host")]);
    assert_eq!(scan("/a"), ["per host"]);
    assert_eq!(scan("/a"), Vec::<String>::new());

    // The desktop app's switch, then the tool's.
    assert!(sc.extension_data().is_none());
    with_host(&shared, |h| h.restore_data(Default::default()));
    assert_eq!(scan("/a"), ["per host", "per request"]);
    {
        let path = std::env::temp_dir().join(format!("wp-rescan-{}.json", std::process::id()));
        crate::project::save(&path, &crate::project::ProjectData::new_project()).unwrap();
        let args = serde_json::json!({"path": path.to_string_lossy()});
        let opened = crate::agent::artex::catalog::call(
            &shared,
            1,
            "test",
            "goal",
            &[],
            "project_open",
            args,
        );
        assert_eq!(opened["ok"], true, "{opened}");
        assert_eq!(scan("/a"), ["per host", "per request"]);
        let _ = std::fs::remove_file(path);
    }
    assert_eq!(scan("/a"), Vec::<String>::new());
    sc.unload();
    let _ = std::fs::remove_dir_all(dir);
}

fn stage3(
    data: Option<serde_json::Value>,
    prefs: &std::path::Path,
) -> Option<(JavaSidecar, std::path::PathBuf)> {
    let dir = stage_extension("Stage3Extension")?;
    let opts = SidecarOptions {
        headless: true,
        startup: false,
        data,
        prefs_dir: Some(prefs.to_path_buf()),
        tap: None,
        library_jars: Vec::new(),
        python: Default::default(),
        jruby_jar: None,
    };
    let sc = JavaSidecar::spawn_opts(dir.to_str().unwrap(), None, opts).expect("stage 3 loads");
    Some((sc, dir))
}

/// extensionData() goes into the project file and comes back: a second
/// load sees the first one's data, and loading a project hands a
/// running extension that project's data.
#[test]
fn stage3_extension_data_round_trips_through_a_project_file() {
    let prefs = std::env::temp_dir().join(format!(
        "wp-prefs2-{}-{}",
        std::process::id(),
        webprobe_support::util::now_secs()
    ));
    let Some((sc, dir)) = stage3(None, &prefs) else {
        skip_without_java();
        return;
    };
    let source = webprobe_support::ext::Installed {
        kind: webprobe_support::ext::Kind::Java,
        source: dir.to_string_lossy().into_owned(),
        ..Default::default()
    };
    let mut host = ExtensionHost::default();
    host.extensions.push(LoadedExtension {
        enabled: true,
        hooks: Arc::new(sc),
        source: Some(source.clone()),
        launch: Default::default(),
    });
    let saved = eventually(|| {
        host.data_to_save()
            .get(&source.source)
            .filter(|d| d.get("HttpRequest").is_some())
            .cloned()
    });
    assert_eq!(saved["Integer"]["runs"], 1);
    assert_eq!(
        saved["ChildObject"]["child"]["StringList"]["names"],
        serde_json::json!(["a", "b"])
    );
    // Through a project file.
    let file = std::env::temp_dir().join(format!("wp-extdata-{}.json", std::process::id()));
    let data = crate::project::ProjectData {
        extension_data: host.data_to_save(),
        ..Default::default()
    };
    crate::project::save(&file, &data).unwrap();
    let back = crate::project::load(&file).unwrap();
    assert_eq!(back.extension_data, data.extension_data);
    // A new load of the extension with the project's data sees it.
    let opts = SidecarOptions {
        headless: true,
        startup: true,
        data: back.extension_data.get(&source.source).cloned(),
        prefs_dir: Some(prefs.clone()),
        tap: None,
        library_jars: Vec::new(),
        python: Default::default(),
        jruby_jar: None,
    };
    let again = JavaSidecar::spawn_opts(&source.source, None, opts).unwrap();
    let second = eventually(|| again.extension_data().filter(|d| d["Integer"]["runs"] == 2));
    assert_eq!(
        second["HttpRequest"]["req"]["request"],
        saved["HttpRequest"]["req"]["request"]
    );
    again.unload();
    assert!(
        again
            .errors()
            .iter()
            .any(|l| l == "[out] runs before=1 child=[a, b]"),
        "{:#?}",
        again.errors()
    );
    // Loading another project hands the running extension that data.
    host.restore_data(
        [(
            source.source.clone(),
            serde_json::json!({"Integer": {"runs": 7}}),
        )]
        .into_iter()
        .collect(),
    );
    assert_eq!(
        host.extensions[0].hooks.extension_data().unwrap()["Integer"]["runs"],
        7
    );
    let _ = std::fs::remove_file(file);
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(prefs);
}
