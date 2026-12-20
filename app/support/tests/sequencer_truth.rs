//! The Sequencer analysis against Burp Suite's own results.
//!
//! Each fixture in tests/fixtures/sequencer/ is the result object of Burp
//! Suite Professional 2026.7.1 (build 51467, burp.Zpix) for one sample,
//! dumped field by field. The samples are regenerated here exactly as the
//! dump made them (java.util.Random with fixed seeds), analysed with Burp's
//! default settings, and every field is compared: numbers exactly (bit for
//! bit), anomaly texts verbatim, verdict and reliability by wording.
//!
//! One known gap, outside the entropy figures: fields that go through exp()
//! or pow() (count, transition, poker and spectral significances, and the
//! per-bit minimum) may differ in the last place. Java's Math.exp/Math.pow
//! and the C library round differently in rare near-halfway cases (the C
//! library is the correctly rounded one), so those fields are compared to
//! within [`LIBM_ULPS`] units in the last place. Everything else, the
//! compression ratios (zlib, as Burp's java.util.zip.Deflater) included, is
//! exact.

use webprobe_support::seq_bits::{self, Anomalies, BitTest, CharTest, Report, Settings};

/// java.util.Random (48-bit linear congruential generator).
struct JavaRandom(u64);

impl JavaRandom {
    const MULT: u64 = 0x5_DEEC_E66D;
    const MASK: u64 = (1 << 48) - 1;

    fn new(seed: u64) -> Self {
        Self((seed ^ Self::MULT) & Self::MASK)
    }

    fn next(&mut self, bits: u32) -> i32 {
        self.0 = (self.0.wrapping_mul(Self::MULT).wrapping_add(0xB)) & Self::MASK;
        (self.0 >> (48 - bits)) as u32 as i32
    }

    fn next_int(&mut self, bound: i32) -> i32 {
        if bound & -bound == bound {
            return ((i64::from(bound) * i64::from(self.next(31))) >> 31) as i32;
        }
        loop {
            let bits = self.next(31);
            let val = bits % bound;
            if bits.wrapping_sub(val).wrapping_add(bound - 1) >= 0 {
                return val;
            }
        }
    }

    fn next_bytes(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(4) {
            let mut rnd = self.next(32);
            for b in chunk {
                *b = rnd as u8;
                rnd >>= 8;
            }
        }
    }
}

const HEX: &[u8] = b"0123456789abcdef";
const B36: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";

/// The tokens of each sample, as the generator that fed Burp made them.
fn tokens(name: &str) -> Vec<Vec<u8>> {
    match name {
        "s1_random_hex16_n20000" => {
            let mut r = JavaRandom::new(1);
            (0..20_000)
                .map(|_| (0..16).map(|_| HEX[r.next_int(16) as usize]).collect())
                .collect()
        }
        "s2_biased_bit_hex16_n20000" => {
            let mut r = JavaRandom::new(2);
            (0..20_000)
                .map(|i| {
                    (0..16)
                        .map(|j| {
                            let mut v = r.next_int(16) as usize;
                            if j == 5 {
                                v = if i < 8 { 8 + i } else { v & 7 };
                            }
                            HEX[v]
                        })
                        .collect()
                })
                .collect()
        }
        "s3_sequential_decimal_n20000" => (0..20_000)
            .map(|i| (100_000 + i).to_string().into_bytes())
            .collect(),
        "s4_random_base36_varlen_n1000" => {
            let mut r = JavaRandom::new(4);
            (0..1000)
                .map(|_| {
                    let len = 8 + r.next_int(3);
                    (0..len).map(|_| B36[r.next_int(36) as usize]).collect()
                })
                .collect()
        }
        "s5_base64_12bytes_n5000" => {
            use base64::Engine as _;
            let mut r = JavaRandom::new(5);
            (0..5000)
                .map(|_| {
                    let mut raw = [0u8; 12];
                    r.next_bytes(&mut raw);
                    base64::engine::general_purpose::STANDARD
                        .encode(raw)
                        .into_bytes()
                })
                .collect()
        }
        _ => panic!("unknown sample {name}"),
    }
}

/// The JSON text of the value of the field whose key starts with `key`.
fn raw<'a>(text: &'a str, key: &str) -> &'a str {
    let at = text
        .find(&format!("\"{key} "))
        .or_else(|| text.find(&format!("\"{key}\"")))
        .unwrap_or_else(|| panic!("no field {key}"));
    let rest = &text[at + 1..];
    let rest = &rest[rest.find("\": ").expect("key ends") + 3..];
    let end = if rest.starts_with('[') {
        rest.find(']').expect("array ends") + 1
    } else if rest.starts_with('{') {
        rest.find('}').expect("object ends") + 1
    } else {
        rest.find([',', '\n', '}']).unwrap_or(rest.len())
    };
    &rest[..end]
}

/// Numbers parsed from their decimal text (correctly rounded), so the
/// comparison is exact; None for null.
fn floats(text: &str, key: &str) -> Option<Vec<f64>> {
    let v = raw(text, key);
    if v == "null" {
        return None;
    }
    let inner = v.trim_start_matches('[').trim_end_matches(']').trim();
    if !v.starts_with('[') {
        return Some(vec![v.parse().expect("number")]);
    }
    Some(
        inner
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.parse().unwrap_or_else(|_| panic!("{key}: {s}")))
            .collect(),
    )
}

fn float(text: &str, key: &str) -> f64 {
    floats(text, key).expect("not null")[0]
}

fn int(text: &str, key: &str) -> usize {
    raw(text, key).trim().parse().expect("integer")
}

fn json(text: &str, key: &str) -> serde_json::Value {
    serde_json::from_str(raw(text, key)).expect("json value")
}

/// Last-place difference allowed where exp() or pow() is involved.
const LIBM_ULPS: u64 = 2;

fn ulps(a: f64, b: f64) -> u64 {
    if a == b {
        0
    } else if a.is_sign_negative() != b.is_sign_negative() {
        u64::MAX
    } else {
        a.to_bits().abs_diff(b.to_bits())
    }
}

struct Check {
    sample: String,
    failures: Vec<String>,
}

impl Check {
    fn floats(&mut self, what: &str, want: Option<Vec<f64>>, got: Option<Vec<f64>>) {
        self.close(what, want, got, |a, b| a.to_bits() == b.to_bits());
    }

    /// Exact except for the last-place rounding of exp() and pow().
    fn libm(&mut self, what: &str, want: Option<Vec<f64>>, got: Option<Vec<f64>>) {
        if let (Some(w), Some(g)) = (&want, &got) {
            let n = w.iter().zip(g).filter(|(a, b)| a != b).count();
            if n > 0 {
                println!(
                    "{}: {what}: {n} value(s) differ in the last place",
                    self.sample
                );
            }
        }
        self.close(what, want, got, |a, b| ulps(a, b) <= LIBM_ULPS);
    }

    fn close(
        &mut self,
        what: &str,
        want: Option<Vec<f64>>,
        got: Option<Vec<f64>>,
        same: impl Fn(f64, f64) -> bool,
    ) {
        match (want, got) {
            (None, None) => {}
            (Some(w), Some(g)) if w.len() == g.len() => {
                let bad: Vec<String> = w
                    .iter()
                    .zip(&g)
                    .enumerate()
                    .filter(|(_, (a, b))| !same(**a, **b))
                    .map(|(i, (a, b))| format!("[{i}] burp {a:e} webprobe {b:e}"))
                    .collect();
                if !bad.is_empty() {
                    self.failures.push(format!(
                        "{what}: {} of {} differ: {}",
                        bad.len(),
                        w.len(),
                        bad.iter().take(5).cloned().collect::<Vec<_>>().join("; ")
                    ));
                }
            }
            (w, g) => self
                .failures
                .push(format!("{what}: burp {w:?} webprobe {g:?}")),
        }
    }

    fn eq<T: PartialEq + std::fmt::Debug>(&mut self, what: &str, want: T, got: T) {
        if want != got {
            self.failures
                .push(format!("{what}: burp {want:?} webprobe {got:?}"));
        }
    }

    fn anomalies(
        &mut self,
        what: &str,
        text: &str,
        list: &str,
        total: &str,
        got: Option<&Anomalies>,
    ) {
        let want_list = json(text, list);
        let want_total = int(text, total);
        match got {
            None => {
                self.eq(&format!("{what} list"), serde_json::Value::Null, want_list);
                self.eq(&format!("{what} total"), 0, want_total);
            }
            Some(a) => {
                self.eq(&format!("{what} total"), want_total, a.total);
                let want: Vec<String> = serde_json::from_value(want_list).unwrap_or_default();
                for (i, (w, g)) in want.iter().zip(&a.items).enumerate() {
                    if w != g {
                        self.failures
                            .push(format!("{what} [{i}]: burp {w:?} webprobe {g:?}"));
                    }
                }
                self.eq(&format!("{what} count"), want.len(), a.items.len());
            }
        }
    }
}

fn sig(t: &Option<BitTest>) -> Option<Vec<f64>> {
    t.as_ref().map(|t| t.significance.clone())
}

fn char_sig(t: &Option<CharTest>) -> Option<Vec<f64>> {
    t.as_ref().map(|t| t.significance.clone())
}

fn pass(t: &Option<BitTest>) -> serde_json::Value {
    t.as_ref()
        .and_then(|t| t.fips_pass.clone())
        .map_or(serde_json::Value::Null, |v| serde_json::json!(v))
}

fn check_sample(name: &str, text: &str) -> Check {
    // The s5 sample is base64 and is analysed with "Base64-decode" on.
    let settings = Settings {
        base64_decode: name.starts_with("s5"),
        ..Settings::default()
    };
    let r: Report = seq_bits::analyze(&tokens(name), &settings).expect("analysis runs");
    let mut c = Check {
        sample: name.to_string(),
        failures: Vec::new(),
    };
    let ints = |v: &[usize]| Some(v.iter().map(|&x| x as f64).collect::<Vec<f64>>());
    c.eq("sample_size", int(text, "Zul5.Zq"), r.samples);
    c.eq("min_token_length", int(text, "Zul5.Ze"), r.min_length);
    c.eq("max_token_length", int(text, "Zul5.Zk"), r.max_length);
    c.eq("tokens_padded", int(text, "Zul5.ZW"), r.padded);
    c.floats(
        "overall_entropy",
        floats(text, "Zul5.Zs"),
        Some(r.overall.to_vec()),
    );
    c.floats(
        "char_set_size",
        floats(text, "Zul5.ZV"),
        ints(&r.charset_sizes),
    );
    c.floats(
        "max_entropy",
        floats(text, "Zul5.ZG"),
        Some(r.max_entropy.clone()),
    );
    c.floats(
        "total_max_entropy",
        Some(vec![float(text, "Zul5.Z_")]),
        Some(vec![r.total_max_entropy]),
    );
    c.libm(
        "char_significance",
        floats(text, "Zul5.ZU"),
        r.char_significance.clone(),
    );
    c.floats(
        "char_entropy",
        floats(text, "Zul5.Zb"),
        r.char_entropy.map(|e| e.to_vec()),
    );
    c.libm(
        "count_significance",
        floats(text, "Zul5.ZL"),
        char_sig(&r.count),
    );
    c.libm(
        "transition_significance",
        floats(text, "Zul5.Zt"),
        char_sig(&r.transitions),
    );
    c.anomalies(
        "count anomalies",
        text,
        "Zul5.Zz",
        "Zul5.Zh",
        r.count.as_ref().map(|t| &t.anomalies),
    );
    c.anomalies(
        "transition anomalies",
        text,
        "Zul5.Zd",
        "Zul5.ZT",
        r.transitions.as_ref().map(|t| &t.anomalies),
    );
    let bpp: Vec<usize> = r
        .bits_per_position
        .iter()
        .map(|&b| usize::from(b))
        .collect();
    c.floats("bits_per_position", floats(text, "Zul5.ZR"), ints(&bpp));
    c.eq("total_bits", int(text, "Zul5.ZA"), r.total_bits);
    for (what, t, s, p, list, total) in [
        (
            "monobit", &r.monobit, "Zul5.Zu", "Zul5.Zl", "Zul5.Zm", "Zul5.ZY",
        ),
        (
            "poker", &r.poker, "Zul5.Zp", "Zul5.Zw", "Zul5.ZN", "Zul5.Zv",
        ),
        ("runs", &r.runs, "Zul5.ZH", "Zul5.ZQ", "Zul5.Za", "Zul5.ZZ"),
        (
            "long_run",
            &r.long_run,
            "Zul5.Zx",
            "Zul5.Zi",
            "Zul5.Zg",
            "Zul5.ZI",
        ),
    ] {
        if what == "poker" {
            c.libm(what, floats(text, s), sig(t));
        } else {
            c.floats(what, floats(text, s), sig(t));
        }
        c.eq(&format!("{what} fips pass"), json(text, p), pass(t));
        c.anomalies(
            &format!("{what} anomalies"),
            text,
            list,
            total,
            t.as_ref().map(|t| &t.anomalies),
        );
    }
    c.libm("spectral", floats(text, "Zul5.ZK"), sig(&r.spectral));
    c.anomalies(
        "spectral anomalies",
        text,
        "Zul5.ZX",
        "Zul5.ZJ",
        r.spectral.as_ref().map(|t| &t.anomalies),
    );
    c.floats("correlation", floats(text, "Zul5.ZF"), sig(&r.correlation));
    c.anomalies(
        "correlation anomalies",
        text,
        "Zul5.Zj",
        "Zul5.ZM",
        r.correlation.as_ref().map(|t| &t.anomalies),
    );
    c.floats(
        "compression",
        floats(text, "Zul5.ZB"),
        r.compression.as_ref().map(|t| t.ratio.clone()),
    );
    c.anomalies(
        "compression notes",
        text,
        "Zul5.ZC",
        "Zul5.ZP",
        r.compression.as_ref().map(|t| &t.notes),
    );
    c.libm(
        "bit_significance",
        floats(text, "Zul5.Zo"),
        Some(r.bit_significance.clone()),
    );
    c.floats(
        "bit_entropy",
        floats(text, "Zul5.ZD"),
        Some(r.bit_entropy.to_vec()),
    );

    // Entropy weights: {"bit": weight, ...}.
    let weights = raw(text, "Zpix.Zj");
    let mut want: Vec<(usize, f64)> = weights
        .trim_matches(['{', '}'])
        .split(',')
        .filter(|s| !s.trim().is_empty())
        .map(|kv| {
            let (k, v) = kv.split_once(':').expect("pair");
            (
                k.trim().trim_matches('"').parse().expect("bit"),
                v.trim().parse().expect("weight"),
            )
        })
        .collect();
    want.sort_by_key(|(k, _)| *k);
    let got: Vec<(usize, f64)> = r.bit_weights.iter().map(|(k, v)| (*k, *v)).collect();
    c.eq("bit weights", want, got);

    let verdict: String =
        serde_json::from_value(json(text, "ui_overall_quality")).expect("verdict");
    c.eq("verdict", verdict.as_str(), r.rating());
    let rel: String = serde_json::from_value(json(text, "ui_reliability")).expect("reliability");
    c.eq("reliability", rel.as_str(), r.reliability());
    let rounded = int(text, "ui_effective_entropy_at_1pct_rounded");
    let summary = seq_bits::summary(&r);
    c.eq(
        "summary",
        true,
        summary.contains(&format!("estimated to be: {verdict}.\n"))
            && summary.ends_with(&format!("estimated to be: {rounded} bits.")),
    );
    c
}

fn run(name: &str) {
    let path = format!(
        "{}/tests/fixtures/sequencer/truth_{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).expect("fixture");
    let c = check_sample(name, &text);
    assert!(
        c.failures.is_empty(),
        "{}: {} field(s) differ from Burp:\n{}",
        c.sample,
        c.failures.len(),
        c.failures.join("\n")
    );
}

#[test]
fn s1_random_hex_tokens_match_burp() {
    run("s1_random_hex16_n20000");
}

#[test]
fn s2_hex_tokens_with_a_biased_bit_match_burp() {
    run("s2_biased_bit_hex16_n20000");
}

#[test]
fn s3_sequential_decimal_tokens_match_burp() {
    run("s3_sequential_decimal_n20000");
}

#[test]
fn s4_variable_length_base36_tokens_match_burp() {
    run("s4_random_base36_varlen_n1000");
}

#[test]
fn s5_base64_decoded_tokens_match_burp() {
    run("s5_base64_12bytes_n5000");
}

#[test]
fn the_java_random_port_matches_java() {
    // new Random(42).nextInt(), nextInt(10), nextInt(16) in Java.
    let mut r = JavaRandom::new(42);
    assert_eq!(r.next(32), -1_170_105_035);
    assert_eq!(r.next_int(10), 3);
    assert_eq!(r.next_int(16), 10);
}
