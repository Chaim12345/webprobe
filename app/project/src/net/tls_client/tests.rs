// Tests of `net::tls_client::tests` that open a project file.

use super::*;

struct TempDir(std::path::PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The system openssl: `/usr/bin/openssl` where it exists, else the
/// one on PATH (Windows runners carry Git's).
fn openssl_bin() -> &'static str {
    if std::path::Path::new("/usr/bin/openssl").exists() {
        "/usr/bin/openssl"
    } else {
        "openssl"
    }
}

fn openssl(dir: &std::path::Path, args: &[&str]) {
    let out = std::process::Command::new(openssl_bin())
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run openssl");
    assert!(
        out.status.success(),
        "openssl {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The function Settings and headless both call. A PKCS#12 generated
/// here (not committed) loads, a wrong password is the existing error,
/// and a PEM file still loads.
#[test]
fn pkcs12_client_certificate_loads_and_a_wrong_password_is_rejected() {
    let dir = std::env::temp_dir().join(format!("wp-p12-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let _guard = TempDir(dir.clone());

    openssl(
        &dir,
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-sha256",
            "-nodes",
            "-keyout",
            "key.pem",
            "-out",
            "cert.pem",
            "-days",
            "1",
            "-subj",
            "/CN=client.test",
        ],
    );
    openssl(
        &dir,
        &[
            "pkcs12",
            "-export",
            "-inkey",
            "key.pem",
            "-in",
            "cert.pem",
            "-out",
            "client.p12",
            "-passout",
            "pass:secret",
        ],
    );
    openssl(
        &dir,
        &[
            "pkcs12",
            "-export",
            "-inkey",
            "key.pem",
            "-in",
            "cert.pem",
            "-out",
            "empty.p12",
            "-passout",
            "pass:",
        ],
    );
    let p12 = dir.join("client.p12");
    let pfx = dir.join("client.pfx");
    std::fs::copy(&p12, &pfx).unwrap();
    let p12 = p12.to_str().unwrap();
    let pfx = pfx.to_str().unwrap();
    let empty = dir.join("empty.p12");
    let empty = empty.to_str().unwrap();
    let cert = dir.join("cert.pem");
    let cert = cert.to_str().unwrap();
    let key = dir.join("key.pem");
    let key = key.to_str().unwrap();

    // macOS's /usr/bin/openssl is LibreSSL; name the tool that made
    // the archive if it does not load (GV-5).
    let rule = ClientCertRule::from_files("mtls.test", p12, "", "secret").unwrap_or_else(|e| {
        let version = std::process::Command::new(openssl_bin())
            .arg("version")
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default();
        panic!("{e} (archive made by {version})")
    });
    assert_eq!(rule.host_pattern, "mtls.test");
    assert!(rule.cert_pem.contains("BEGIN CERTIFICATE"));
    assert!(
        rule.key_pem.contains("BEGIN PRIVATE KEY"),
        "expected a PKCS#8 key"
    );

    let via_flag = ClientCertRule::from_option(&format!("mtls.test={p12},secret")).unwrap();
    assert_eq!(via_flag.cert_pem, rule.cert_pem);
    assert_eq!(via_flag.key_pem, rule.key_pem);

    let via_pfx = ClientCertRule::from_files("mtls.test", pfx, "", "secret").unwrap();
    assert_eq!(via_pfx.cert_pem, rule.cert_pem);

    let via_empty = ClientCertRule::from_files("mtls.test", empty, "", "").unwrap();
    assert!(via_empty.cert_pem.contains("BEGIN CERTIFICATE"));

    match ClientCertRule::from_files("mtls.test", p12, "", "wrong") {
        Err(ClientCertError::Invalid(_)) => {}
        Err(other) => panic!("wrong password should be Invalid, got {other}"),
        Ok(_) => panic!("wrong password should be rejected"),
    }
    let wrong_flag = ClientCertRule::from_option(&format!("mtls.test={p12},wrong"));
    assert!(matches!(wrong_flag, Err(ClientCertError::Invalid(_))));

    let pem = ClientCertRule::from_files("mtls.test", cert, key, "").unwrap();
    let (p12_chain, _) =
        webprobe_support::tls::client_identity(&rule.cert_pem, &rule.key_pem).unwrap();
    let (pem_chain, _) =
        webprobe_support::tls::client_identity(&pem.cert_pem, &pem.key_pem).unwrap();
    assert_eq!(p12_chain[0].as_ref(), pem_chain[0].as_ref());
    let pem_flag = ClientCertRule::from_option(&format!("mtls.test={cert},{key}")).unwrap();
    assert_eq!(pem_flag.cert_pem, pem.cert_pem);

    // #698 d, e: the paths saved with a rule are absolute, and a project
    // reads a key file only from an absolute path to a regular file of
    // at most SAVED_PEM_MAX bytes.
    assert!(std::path::Path::new(&pem.key_path).is_absolute());
    assert!(std::path::Path::new(&pem.cert_path).is_absolute());
    let cert_only = crate::project::strip_private_keys(&pem.cert_pem);
    let saved = |key_path: &str| {
        let empty_store = crate::keystore::InMemoryKeyStore::default();
        let load = crate::project::load_client_certificates(
            &[crate::project::ProjectClientCertificate {
                host: "mtls.test".into(),
                certificate_pem: cert_only.clone(),
                key_pem: String::new(),
                cert_path: String::new(),
                key_path: key_path.to_string(),
                key_keychain: String::new(),
            }],
            false,
            &empty_store,
        );
        (!load.rules[0].key_pem.is_empty(), load.key_missing.len())
    };
    assert_eq!(saved(&pem.key_path), (true, 0), "the key file is read");
    assert_eq!(saved("key.pem"), (false, 1), "a relative path is not read");
    assert_eq!(
        saved(dir.to_str().unwrap()),
        (false, 1),
        "a directory is not a key file"
    );
    let big = std::env::temp_dir().join(format!("webprobe-big-key-{}.pem", std::process::id()));
    let mut text = std::fs::read_to_string(&pem.key_path).unwrap();
    text.push_str(&"\n".repeat(crate::project::SAVED_PEM_MAX as usize));
    std::fs::write(&big, text).unwrap();
    assert_eq!(
        saved(big.to_str().unwrap()),
        (false, 1),
        "a file over the size limit is not read"
    );
    let _ = std::fs::remove_file(big);

    // #698 h: adding the certificate again replaces the keyless entry
    // the project left, so the new rule is the one that matches.
    let keyless = ClientCertRule {
        host_pattern: "MTLS.test".into(),
        cert_pem: cert_only.clone(),
        ..Default::default()
    };
    assert!(keyless.keyless() && !pem.keyless());
    let other = ClientCertRule {
        host_pattern: "other.test".into(),
        cert_pem: cert_only.clone(),
        ..Default::default()
    };
    let mut rules = vec![other.clone(), keyless];
    assert!(
        ClientCertRule::add_to(&mut rules, pem.clone()).replaced,
        "replaced"
    );
    assert_eq!(rules.len(), 2);
    assert!(!rules[1].keyless() && rules[1].host_pattern == "mtls.test");
    assert!(rules[0].keyless(), "another host's entry is untouched");
    // A working entry for the host is not replaced: the new one is added.
    assert!(!ClientCertRule::add_to(&mut rules, pem.clone()).replaced);
    assert_eq!(rules.len(), 3);
}
