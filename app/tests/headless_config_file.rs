//! #1869: the upstream proxy of a `--config-file` holds for every
//! `webprobe-headless` command that sends requests, not only for `proxy`
//! and `scan`. The proxy named here is not running, so nothing at all may
//! reach the site.

use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// A folder made for this test alone: never one that was already there.
fn fresh(name: &str) -> std::path::PathBuf {
    for n in 0.. {
        let dir = std::env::temp_dir().join(format!(
            "wp-headless-config-{name}-{}-{n}",
            std::process::id()
        ));
        if std::fs::create_dir(&dir).is_ok() {
            return dir;
        }
    }
    unreachable!()
}

/// A site that answers everything, and how many connections it was given.
fn site() -> (u16, Arc<AtomicUsize>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(AtomicUsize::new(0));
    let count = seen.clone();
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            count.fetch_add(1, Ordering::SeqCst);
            std::thread::spawn(move || {
                let _ = s.read(&mut [0; 4096]);
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            });
        }
    });
    (port, seen)
}

/// Run one command to its end; what it wrote on standard error.
fn run(data: &std::path::Path, args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_webprobe-headless"))
        .args(args)
        .env("WEBPROBE_DATA_DIR", data)
        .env_remove("WEBPROBE_EXT_JAR")
        .stdin(Stdio::null())
        .output()
        .expect("run webprobe-headless");
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn every_tool_keeps_to_the_config_files_upstream_proxy() {
    let data = fresh("upstream");
    // Bound and let go: nothing listens on it.
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let config = data.join("options.json");
    std::fs::write(
        &config,
        format!(
            r#"{{"project_options":{{"connections":{{"upstream_proxy":{{"use_user_options":false,
            "servers":[{{"enabled":true,"destination_host":"*","proxy_host":"127.0.0.1",
            "proxy_port":{closed},"auth_type":"none"}}]}}}}}}}}"#
        ),
    )
    .unwrap();
    let words = data.join("words.txt");
    std::fs::write(&words, "admin\nlogin\n").unwrap();
    let words = words.to_str().unwrap();
    let config = config.to_str().unwrap();
    let (port, seen) = site();
    let url = format!("http://127.0.0.1:{port}/");
    let marked = format!("{url}FUZZ");
    let ports = port.to_string();
    let discover = [
        "discover",
        url.as_str(),
        "--wordlist",
        words,
        "--no-recurse",
    ];
    // Without the file the site is reached, so its count can be believed.
    run(&data, &discover);
    assert!(seen.swap(0, Ordering::SeqCst) > 0);
    for command in [
        &discover[..],
        &["params", &url, "--wordlist", words],
        &["fuzz", "-u", &marked, "-w", words],
        &["fast", "-u", &marked, "-w", words, "--timeout", "2"],
        &["bypass", &url],
        &["smuggling", &url],
        &["vhosts", &url, "--domain", "site.test", "--wordlist", words],
        &["tech", &url],
        &["jsrecon", &url],
        &["recon", &url, "--no-subdomains"],
        // It cannot use a proxy, so it refuses.
        &["ports", "127.0.0.1", "--ports", &ports],
    ] {
        let mut args = vec!["--config-file", config];
        args.extend(command);
        let said = run(&data, &args);
        assert_eq!(seen.load(Ordering::SeqCst), 0, "{command:?}: {said}");
        assert!(
            said.contains("applied the project's upstream proxy settings"),
            "{command:?}: {said}"
        );
    }
    let _ = std::fs::remove_dir_all(&data);
}
