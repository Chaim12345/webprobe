// Split from scan.rs (L5, issue #35). Bodies unchanged; visibility promoted
// to pub where siblings across the split need access.

pub struct LinkManipHit {
    pub payload: String,
    pub target: String,
}

/// Reflected link manipulation: a value that chooses the site or the page of a
/// link or redirect. One in the query of a link only passes a parameter on,
/// which is [`run_hpp_reflected`]'s to judge (#2183).
///
/// [`run_hpp_reflected`]: super::run_hpp_reflected
pub fn run_link_manip_check<F: FnMut(&str) -> Option<Vec<u8>>>(
    value: &str,
    mut send: F,
) -> Option<LinkManipHit> {
    // burp.Zb_5 (LINK_MANIPULATION_REFLECTED): the value is replaced by a
    // random 10-character token, which must come back unmodified inside a
    // URL: a link in the page or the Location / Refresh target (Burp, lab
    // /redirect: "echoed unmodified within the response header Location").
    // An address of another site is never kept in front of the token, so an
    // allowlisting redirector (Juice Shop /redirect) rejects the probe. A path
    // is, for a page that takes only paths of its own.
    let token: String = {
        use rand::Rng;
        let mut g = rand::thread_rng();
        (0..10)
            .map(|i| {
                if i == 8 {
                    (b'0' + g.gen_range(0..10)) as char
                } else {
                    (b'a' + g.gen_range(0..26)) as char
                }
            })
            .collect()
    };
    let mut probe = |payload: String| {
        let target = super::led_elsewhere(&send(&payload)?, &token)?;
        Some(LinkManipHit { payload, target })
    };
    let own_path = value.starts_with('/') && !value.starts_with("//");
    probe(token.clone())
        .or_else(|| own_path.then(|| probe(format!("{value}{token}")))?)
        .or_else(|| {
            keeping_probes(value, &token)
                .into_iter()
                .find_map(&mut probe)
        })
}

/// For an application that takes an address only if the original one is in it
/// or starts it: probes that keep a URL value and still lead elsewhere. None
/// for a value that is no URL.
pub(super) fn keeping_probes(value: &str, token: &str) -> Vec<String> {
    let Some((_, site)) = value.split_once("://") else {
        return Vec::new();
    };
    // Behind a line break, past a check that wants it at a line's start.
    let mut probes = vec![format!("https://{token}.example/?a\n{value}")];
    // Behind a bare site the token makes a longer host, past a check of how
    // the address starts. Behind a page it would stay on the same site.
    if !site.contains(['/', '?', '#']) {
        probes.push(format!("{value}{token}"));
    }
    probes
}

/// burp.Zulm: valid (same-file) and invalid path variants of a path-like
/// value. Templates decoded from Zulm.ZV/Zb (%1=sep, %2=file, %3=random).
pub fn file_path_variants(value: &str) -> Option<(String, Vec<String>, Vec<String>)> {
    let sep = if !value.contains('/') && value.contains('\\') {
        "\\"
    } else {
        "/"
    };
    let cut = value.rfind(['/', '\\']);
    let (dir, file) = match cut {
        Some(i) => (&value[..i + 1], &value[i + 1..]),
        None => ("", value),
    };
    if file.is_empty() {
        return None;
    }
    let r = || {
        use rand::Rng;
        let mut g = rand::thread_rng();
        (0..3)
            .map(|_| (b'a' + g.gen_range(0..26)) as char)
            .collect::<String>()
    };
    // Zulm.ZV: redundant paths to the same file (should return the same file).
    let valid = vec![
        format!("{dir}.{sep}{file}"),
        format!("{dir}.{sep}.{sep}{file}"),
        format!("{dir}.{sep}.{sep}.{sep}{file}"),
    ];
    // Zulm.Zb: bogus variants (should not return the same file).
    let invalid = vec![
        format!("{dir}...{sep}{file}"),
        format!("{dir}{}{sep}{file}", r()),
        format!("{dir}{file}{}", r()),
    ];
    Some((dir.to_string(), valid, invalid))
}

pub struct FilePathManipHit {
    pub valid: String,
    pub invalid: String,
    pub attributes: Vec<webprobe_variations::Attr>,
}

/// burp.Zsl1: the redundant-path variants (same file) must respond
/// consistently differently from the bogus variants, proving the parameter
/// selects a file. Runs Burp's differential engine (Zmaq).
pub fn run_file_path_manip_check<F: FnMut(&str) -> Option<Vec<u8>>>(
    value: &str,
    baseline: &[u8],
    accuracy: webprobe_variations::Accuracy,
    mut send: F,
) -> Option<FilePathManipHit> {
    // Also for a plain word: `name=carlos` can be pasted into a path (#2183).
    let (_, valid, invalid) = file_path_variants(value)?;
    let (vi, ii) = (std::cell::Cell::new(0usize), std::cell::Cell::new(0usize));
    let sent = std::cell::RefCell::new(&mut send);
    let attrs = webprobe_variations::differential(
        Some(baseline),
        accuracy,
        || {
            let p = &valid[vi.get() % valid.len()];
            vi.set(vi.get() + 1);
            (sent.borrow_mut())(p)
        },
        || {
            let p = &invalid[ii.get() % invalid.len()];
            ii.set(ii.get() + 1);
            (sent.borrow_mut())(p)
        },
    )?;
    Some(FilePathManipHit {
        valid: valid[0].clone(),
        invalid: invalid[0].clone(),
        attributes: attrs,
    })
}

pub struct KnownFileHit {
    pub payload: String,
    pub control: String,
    pub file: &'static str,
    pub marker: &'static str,
}

/// burp.Zsl1.java:111-128: known files tried in the selected directory once
/// the parameter is shown to select a file, each with the marker(s) that
/// prove retrieval (`.htaccess` hits on any of its three).
const KNOWN_FILES: &[(&str, &[&str])] = &[
    ("Web.config", &["<system.web"]),
    ("WEB-INF/web.xml", &["<web-app"]),
    (".htaccess", &["Options ", "AddHandler", "RewriteRule"]),
];

/// burp.Zsl1.java:179-203: known-file follow-up to the path-manipulation
/// differential. A file counts as retrieved when a marker appears that is in
/// neither the baseline nor the `X`-suffixed negative control (the same
/// control shape as `traversal_control`). Bounded: at most one probe plus
/// one control per known file, and only after the differential proved the
/// parameter selects a file.
pub fn known_file_follow_up<F: FnMut(&str) -> Option<Vec<u8>>>(
    value: &str,
    baseline: &[u8],
    mut send: F,
) -> Option<KnownFileHit> {
    let cut = value.rfind(['/', '\\']);
    let dir = match cut {
        Some(i) => &value[..i + 1],
        None => "",
    };
    let base = String::from_utf8_lossy(baseline);
    for (name, markers) in KNOWN_FILES {
        let payload = format!("{dir}{name}");
        let Some(raw) = send(&payload) else {
            continue;
        };
        let body = String::from_utf8_lossy(&raw);
        let Some(&marker) = markers
            .iter()
            .find(|m| body.contains(**m) && !base.contains(**m))
        else {
            continue;
        };
        let control = format!("{payload}X");
        // A control without an answer rules this file out like a failed
        // probe: there is no evidence the marker is specific to the
        // filename, so an empty answer must not confirm.
        let Some(cbody) = send(&control) else {
            continue;
        };
        if String::from_utf8_lossy(&cbody).contains(marker) {
            continue; // the marker shows regardless of the filename
        }
        return Some(KnownFileHit {
            payload,
            control,
            file: name,
            marker,
        });
    }
    None
}
