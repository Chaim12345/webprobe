//! Sequencer token analysis, as Burp Suite Professional computes it.
//!
//! The analysis follows Burp Suite Professional 2026.7.1 (build 51467) step
//! for step, so every figure matches Burp's own result: the token handling
//! (base64 decoding, padding), the character-level count and transition
//! tests, the conversion of each token to bits, the bit-level FIPS monobit,
//! poker, runs and long-run tests, Burp's spectral, correlation and
//! compression tests, and the effective entropy at Burp's five significance
//! levels. The behaviour is described in SEQUENCER-SPEC (recovered from
//! burp.Zpix and verified against it on five samples); the FIPS tests read
//! Burp's measured significance tables (`support/data/`).
//!
//! Burp's quirks are kept on purpose, because they change the numbers:
//! - a position whose character significance is exactly 1.0 adds nothing to
//!   the character-level entropy (level 5 is skipped), while a bit with
//!   significance 1.0 counts at every level;
//! - level k is `(int)(5 + log10 p)`, so anything above 1e-6 reaches the
//!   ">0.001%" level;
//! - the spectral test labels a cell "sparse" when its count is below the
//!   number of cells, not below the expected count;
//! - the runs test does not count the final run and counts a leading run
//!   of zeros one length too long;
//! - the compression ratio is shown but takes no part in the significance.

mod bits;
mod chars;
mod progress;
mod stats;
mod tables;
#[cfg(test)]
mod tests;
mod text;
use std::collections::{BTreeMap, HashMap};
use std::fmt;

use base64::Engine as _;
use serde::Serialize;

use progress::Step;

pub use progress::Progress;
pub use text::decimal;

/// Burp analyses from 100 tokens (its tables start there) ...
pub const MIN_SAMPLES: usize = 100;
/// ... and at most the first 20,000.
pub const MAX_SAMPLES: usize = 20_000;
/// The correlation test compares every bit with every other one, so its work
/// grows with the square of the token length. Tokens with more bits than this
/// (2,048 hex digits) get no correlation test, and the notes say so.
pub const MAX_CORRELATION_BITS: usize = 8192;
/// Each anomaly list keeps this many entries; the totals keep counting.
pub const ANOMALY_LIMIT: usize = 100;

/// Burp's sample-size grid: its tables exist for these sizes, and a live
/// capture is re-analysed each time the count reaches one of them.
pub const SAMPLE_SIZES: [usize; 28] = [
    100, 200, 300, 400, 500, 600, 700, 800, 900, 1000, 1500, 2000, 2500, 3000, 3500, 4000, 4500,
    5000, 6000, 7000, 8000, 9000, 10_000, 12_000, 14_000, 16_000, 18_000, 20_000,
];

/// Whether a live capture that grew from `before` to `after` tokens has
/// reached a new grid size (Burp's "Auto analyze").
pub fn auto_analyze_due(before: usize, after: usize) -> bool {
    SAMPLE_SIZES.iter().any(|&s| before < s && s <= after)
}

/// The five significance levels, as Burp labels them.
pub const LEVEL_LABELS: [&str; 5] = [">0.001%", ">0.01%", ">0.1%", ">1%", ">10%"];

/// Burp's Sequencer analysis options (Token handling and Token analysis).
/// The defaults are Burp's: every test on, short tokens padded at the start
/// with "0", no base64 decoding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Settings {
    /// Pad short tokens at the end (false: at the start).
    pub pad_at_end: bool,
    pub pad_byte: u8,
    pub base64_decode: bool,
    pub count: bool,
    pub transitions: bool,
    pub monobit: bool,
    pub poker: bool,
    pub runs: bool,
    pub long_run: bool,
    pub spectral: bool,
    pub correlation: bool,
    pub compression: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            pad_at_end: false,
            pad_byte: b'0',
            base64_decode: false,
            count: true,
            transitions: true,
            monobit: true,
            poker: true,
            runs: true,
            long_run: true,
            spectral: true,
            correlation: true,
            compression: true,
        }
    }
}

impl Settings {
    fn char_tests(&self) -> bool {
        self.count || self.transitions
    }

    fn bit_tests(&self) -> bool {
        self.monobit
            || self.poker
            || self.runs
            || self.long_run
            || self.spectral
            || self.correlation
            || self.compression
    }
}

/// Why an analysis was not run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Fewer than [`MIN_SAMPLES`] tokens (the number there were).
    TooFewTokens(usize),
    /// Every test is switched off.
    NoTestEnabled,
    /// Stopped by [`Progress::stop`] before it was done.
    Stopped,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooFewTokens(n) => write!(
                f,
                "The analysis needs at least {MIN_SAMPLES} tokens ({n} collected)."
            ),
            Self::NoTestEnabled => f.write_str("No analysis tests are selected."),
            Self::Stopped => f.write_str("The analysis was stopped."),
        }
    }
}

/// Anomalies of one test: the first [`ANOMALY_LIMIT`] texts and the total.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Anomalies {
    pub total: usize,
    pub items: Vec<String>,
}

impl Anomalies {
    fn note(&mut self, text: impl FnOnce() -> String) {
        self.total += 1;
        if self.total <= ANOMALY_LIMIT {
            self.items.push(text());
        }
    }
}

/// A character-level test: significance per position.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct CharTest {
    pub significance: Vec<f64>,
    pub anomalies: Anomalies,
}

/// A bit-level test: significance per bit and, for the four FIPS tests,
/// whether each bit passes FIPS 140-2.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct BitTest {
    pub significance: Vec<f64>,
    pub fips_pass: Option<Vec<bool>>,
    pub anomalies: Anomalies,
}

/// The compression test: (length - deflated) / length per bit, with a note
/// for each bit that compresses by 10% or more. Informational only.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Compression {
    pub ratio: Vec<f64>,
    pub notes: Anomalies,
}

/// The full result of an analysis (the fields of Burp's result object).
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Report {
    pub samples: usize,
    pub min_length: usize,
    pub max_length: usize,
    /// Tokens shorter than the longest, which were padded.
    pub padded: usize,
    /// Distinct characters at each position.
    pub charset_sizes: Vec<usize>,
    /// log2 of each character set size.
    pub max_entropy: Vec<f64>,
    pub total_max_entropy: f64,
    /// The character-level tests were selected but skipped: fewer than 250
    /// tokens per character of the largest character set.
    pub char_tests_skipped: bool,
    pub count: Option<CharTest>,
    pub transitions: Option<CharTest>,
    /// Smallest character-level significance at each position.
    pub char_significance: Option<Vec<f64>>,
    /// Character-level entropy at each of the five levels.
    pub char_entropy: Option<[f64; 5]>,
    pub bits_per_position: Vec<u8>,
    pub total_bits: usize,
    /// Entropy weight of a bit that stands for a character set which is
    /// not a power of two (bit -> log2(N) / bits).
    pub bit_weights: BTreeMap<usize, f64>,
    pub monobit: Option<BitTest>,
    pub poker: Option<BitTest>,
    pub runs: Option<BitTest>,
    pub long_run: Option<BitTest>,
    pub spectral: Option<BitTest>,
    pub correlation: Option<BitTest>,
    /// The correlation test was selected but skipped: more than
    /// [`MAX_CORRELATION_BITS`] bits.
    pub correlation_skipped: bool,
    pub compression: Option<Compression>,
    /// Smallest bit-level significance of each bit, after correlation.
    pub bit_significance: Vec<f64>,
    /// Bit-level entropy at each of the five levels.
    pub bit_entropy: [f64; 5],
    /// Effective entropy at each of the five levels: the smaller of the
    /// character-level and bit-level figures.
    pub overall: [f64; 5],
}

/// Base64 as java.util.Base64's basic decoder reads it: standard alphabet,
/// padding optional (but complete when present), trailing bits ignored.
const BASE64: base64::engine::GeneralPurpose = base64::engine::GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    base64::engine::GeneralPurposeConfig::new()
        .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true),
);

/// A token base64-decoded after removing tabs, line breaks and spaces; a
/// token that does not decode stays as it is.
fn base64_decoded(token: &[u8]) -> Vec<u8> {
    let compact: Vec<u8> = token
        .iter()
        .copied()
        .filter(|b| !matches!(b, b'\t' | b'\n' | b'\r' | b' '))
        .collect();
    BASE64.decode(&compact).unwrap_or_else(|_| token.to_vec())
}

/// Burp's level of a significance: `(int)(5 + log10 p)`, truncated toward
/// zero.
fn level(p: f64) -> i32 {
    (5.0 + p.log10()) as i32
}

fn clamp(p: f64) -> f64 {
    p.clamp(1.0e-6, 1.0)
}

/// Analyse the tokens (at most the first [`MAX_SAMPLES`] are used).
pub fn analyze(samples: &[Vec<u8>], settings: &Settings) -> Result<Report, Refusal> {
    analyze_watched(samples, settings, &Progress::default())
}

/// [`analyze`] for a caller that shows how far it is and may stop it.
pub fn analyze_watched(
    samples: &[Vec<u8>],
    settings: &Settings,
    progress: &Progress,
) -> Result<Report, Refusal> {
    if !settings.char_tests() && !settings.bit_tests() {
        return Err(Refusal::NoTestEnabled);
    }
    let tokens = &samples[..samples.len().min(MAX_SAMPLES)];
    if tokens.len() < MIN_SAMPLES {
        return Err(Refusal::TooFewTokens(tokens.len()));
    }
    run(tokens, settings, progress).ok_or(Refusal::Stopped)
}

/// The analysis itself. `tokens` holds 1 to 20,000 tokens. None: stopped.
fn run(samples: &[Vec<u8>], settings: &Settings, progress: &Progress) -> Option<Report> {
    let n = samples.len();
    progress.begin(Step::Tokens, 1)?;
    let decoded: Vec<Vec<u8>> = samples
        .iter()
        .map(|t| {
            if settings.base64_decode {
                base64_decoded(t)
            } else {
                t.clone()
            }
        })
        .collect();
    let min_length = decoded.iter().map(Vec::len).min().unwrap_or(0);
    let max_length = decoded.iter().map(Vec::len).max().unwrap_or(0);
    let len = max_length;
    let mut padded = 0;
    let tokens: Vec<Vec<u8>> = decoded
        .into_iter()
        .map(|t| {
            if t.len() == len {
                return t;
            }
            padded += 1;
            let fill = std::iter::repeat_n(settings.pad_byte, len - t.len());
            if settings.pad_at_end {
                t.into_iter().chain(fill).collect()
            } else {
                fill.chain(t).collect()
            }
        })
        .collect();

    // Character sets: the distinct bytes at each position, in byte order.
    let mut ranks = vec![[0u16; 256]; len];
    let mut by_rank: Vec<Vec<u8>> = vec![Vec::new(); len];
    for j in 0..len {
        let mut present = [false; 256];
        for t in &tokens {
            present[usize::from(t[j])] = true;
        }
        for (c, _) in present.iter().enumerate().filter(|(_, p)| **p) {
            ranks[j][c] = by_rank[j].len() as u16;
            by_rank[j].push(c as u8);
        }
    }
    let charset_sizes: Vec<usize> = by_rank.iter().map(Vec::len).collect();
    let largest = charset_sizes.iter().copied().max().unwrap_or(0);
    // Too few tokens for the character set: the character tests are off.
    let small = n < largest * 250;
    let (count_on, transitions_on) = if small {
        (false, false)
    } else {
        (settings.count, settings.transitions)
    };
    let char_on = count_on || transitions_on;
    let max_entropy: Vec<f64> = charset_sizes
        .iter()
        .map(|&s| (s as f64).ln() / 2f64.ln())
        .collect();
    let total_max_entropy = max_entropy.iter().sum();

    let mut report = Report {
        samples: n,
        min_length,
        max_length,
        padded,
        charset_sizes,
        max_entropy,
        total_max_entropy,
        char_tests_skipped: small && settings.char_tests(),
        count: None,
        transitions: None,
        char_significance: None,
        char_entropy: None,
        bits_per_position: Vec::new(),
        total_bits: 0,
        bit_weights: BTreeMap::new(),
        monobit: None,
        poker: None,
        runs: None,
        long_run: None,
        spectral: None,
        correlation: None,
        correlation_skipped: false,
        compression: None,
        bit_significance: Vec::new(),
        bit_entropy: [0.0; 5],
        overall: [0.0; 5],
    };
    if char_on {
        character_level(
            &mut report,
            &tokens,
            &ranks,
            &by_rank,
            (count_on, transitions_on),
            progress,
        )?;
    }
    bit_level(&mut report, &tokens, &ranks, settings, progress)?;

    let bit_on = settings.bit_tests();
    let char_entropy = report.char_entropy.unwrap_or_default();
    let bit_entropy = report.bit_entropy;
    report.overall = std::array::from_fn(|k| match (char_on, bit_on) {
        (true, true) => char_entropy[k].min(bit_entropy[k]),
        (false, true) => bit_entropy[k],
        (true, false) => char_entropy[k],
        (false, false) => 0.0,
    });
    Some(report)
}

fn character_level(
    report: &mut Report,
    tokens: &[Vec<u8>],
    ranks: &[[u16; 256]],
    by_rank: &[Vec<u8>],
    (count_on, transitions_on): (bool, bool),
    progress: &Progress,
) -> Option<()> {
    let len = by_rank.len();
    progress.begin(Step::Characters, len)?;
    let positions = chars::Positions {
        tokens,
        ranks,
        by_rank,
    };
    let mut cache = chars::MapCache::new();
    // Positions with a single character are never computed: 0.0, which
    // the clamp below turns into 1e-6.
    let mut count = vec![0.0f64; len];
    let mut trans = vec![0.0f64; len];
    let (mut count_anomalies, mut trans_anomalies) = (Anomalies::default(), Anomalies::default());
    for j in 0..len {
        progress.reach(j)?;
        if by_rank[j].len() <= 1 {
            continue;
        }
        let counts = positions.counts(j);
        if count_on {
            count[j] = positions.count_test(j, &counts, &mut cache, |a| {
                count_anomalies.note(|| {
                    format!(
                        "character {} is too {} at position {} (count: {}, probability in a random sample: {})",
                        text::character(a.chars.0),
                        if a.rare { "rare" } else { "common" },
                        a.position,
                        a.count,
                        text::probability(a.probability)
                    )
                });
            });
        }
        if transitions_on {
            trans[j] = positions.transition_test(j, &counts, &mut cache, |a| {
                trans_anomalies.note(|| {
                    format!(
                        "transition from {} to {} is too {} at position {} (count: {}, probability in a random sample: {})",
                        text::character(a.chars.0),
                        text::character(a.chars.1.unwrap_or_default()),
                        if a.rare { "rare" } else { "common" },
                        a.position,
                        a.count,
                        text::probability(a.probability)
                    )
                });
            });
        }
    }
    let mut significance = vec![1.0f64; len];
    let mut entropy = [0.0f64; 5];
    for j in 0..len {
        if count_on {
            count[j] = clamp(count[j]);
            significance[j] = significance[j].min(count[j]);
        }
        if transitions_on {
            trans[j] = clamp(trans[j]);
            significance[j] = significance[j].min(trans[j]);
        }
        // Level 5 (significance 1.0) adds nothing here, unlike the bits.
        if let Ok(lv) = usize::try_from(level(significance[j]))
            && lv <= 4
        {
            for e in &mut entropy[..=lv] {
                *e += report.max_entropy[j];
            }
        }
    }
    report.count = count_on.then_some(CharTest {
        significance: count,
        anomalies: count_anomalies,
    });
    report.transitions = transitions_on.then_some(CharTest {
        significance: trans,
        anomalies: trans_anomalies,
    });
    report.char_significance = Some(significance);
    report.char_entropy = Some(entropy);
    Some(())
}

/// FIPS 140-2 bounds on the runs-array counts at 20,000 tokens (index 1..6).
const RUNS_BOUNDS: [(i64, i64); 6] = [
    (2315, 2685),
    (1114, 1386),
    (527, 723),
    (240, 384),
    (103, 209),
    (103, 209),
];

fn bit_test(bits: usize, fips: bool) -> BitTest {
    BitTest {
        significance: vec![1.0; bits],
        fips_pass: fips.then(|| vec![true; bits]),
        anomalies: Anomalies::default(),
    }
}

fn bit_level(
    report: &mut Report,
    tokens: &[Vec<u8>],
    ranks: &[[u16; 256]],
    settings: &Settings,
    progress: &Progress,
) -> Option<()> {
    let matrix = bits::BitMatrix::new(tokens, ranks, &report.charset_sizes);
    let n = matrix.n;
    let ni = n as i64;
    let total = matrix.rows.len();
    let fips = n == MAX_SAMPLES;
    let table = tables::tables();
    let lookup = |t: tables::Table, count: i64| table.lookup(t, ni, count);
    report.bits_per_position = matrix.bits_per_position.clone();
    report.total_bits = total;
    report.bit_weights = matrix.weights.clone();
    progress.begin(Step::Fips, total)?;

    if settings.monobit {
        let mut t = bit_test(total, true);
        for (b, row) in matrix.rows.iter().enumerate() {
            progress.reach(b)?;
            let ones = bits::ones(row, n);
            let p = lookup(tables::Table::Monobit, ones);
            t.significance[b] = p;
            if p < 1.0e-4 {
                t.anomalies.note(|| {
                    format!(
                        "too {} ones at bit {b} (count: {ones}, probability in a random sample: {})",
                        if ones < ni / 2 { "few" } else { "many" },
                        text::probability(p)
                    )
                });
            }
            if let Some(pass) = &mut t.fips_pass {
                pass[b] = if fips {
                    9725 < ones && ones < 10275
                } else {
                    p > 1.0e-4
                };
            }
        }
        report.monobit = Some(t);
    }
    if settings.poker {
        let mut t = bit_test(total, true);
        for (b, row) in matrix.rows.iter().enumerate() {
            progress.reach(b)?;
            let chi = bits::poker_statistic(row, n);
            let p = stats::poker_significance(chi);
            t.significance[b] = p;
            if p < 1.0e-4 {
                t.anomalies.note(|| {
                    format!(
                        "chi-square value is too {} at bit {b} (chi-square: {}, probability in a random sample: {})",
                        if chi < 10.0 { "low" } else { "high" },
                        text::decimal(chi),
                        text::probability(p)
                    )
                });
            }
            if let Some(pass) = &mut t.fips_pass {
                pass[b] = if fips {
                    2.16 < chi && chi < 46.17
                } else {
                    p > 1.0e-4
                };
            }
        }
        report.poker = Some(t);
    }
    if settings.runs || settings.long_run {
        let mut runs_test = bit_test(total, true);
        let mut long_test = bit_test(total, true);
        for (b, row) in matrix.rows.iter().enumerate() {
            progress.reach(b)?;
            let (counts, longest) = bits::runs(row, n);
            if settings.runs {
                let mut pass = true;
                for (l, &(lo, hi)) in (1..=6).zip(&RUNS_BOUNDS) {
                    let c = counts[l];
                    let p = lookup(tables::Table::Runs(l), c);
                    if p < 1.0e-4 {
                        runs_test.anomalies.note(|| {
                            format!(
                                "number of {l}-bit runs is too {} at bit {b} (count: {c}, probability in a random sample: {})",
                                if c < bits::runs_small_bound(n, l) { "small" } else { "large" },
                                text::probability(p)
                            )
                        });
                    }
                    pass &= if fips { lo <= c && c <= hi } else { p > 1.8e-5 };
                    if p < runs_test.significance[b] {
                        runs_test.significance[b] = p;
                    }
                }
                if let Some(v) = &mut runs_test.fips_pass {
                    v[b] = pass;
                }
            }
            if settings.long_run {
                let p = lookup(tables::Table::LongRun, longest);
                long_test.significance[b] = p;
                if p < 1.0e-4 {
                    long_test.anomalies.note(|| {
                        format!(
                            "longest run is too {} at bit {b} (length: {longest}, probability in a random sample: {})",
                            if longest < 12 { "short" } else { "long" },
                            text::probability(p)
                        )
                    });
                }
                if let Some(v) = &mut long_test.fips_pass {
                    // FIPS only fails runs that are too long.
                    v[b] = longest < 12 || if fips { longest < 26 } else { p > 2.98e-4 };
                }
            }
        }
        report.runs = settings.runs.then_some(runs_test);
        report.long_run = settings.long_run.then_some(long_test);
    }
    if settings.spectral {
        progress.begin(Step::Spectral, total)?;
        let mut t = bit_test(total, false);
        let mut maps = HashMap::new();
        for (b, row) in matrix.rows.iter().enumerate() {
            progress.reach(b)?;
            let anomalies = &mut t.anomalies;
            t.significance[b] = bits::spectral(row, n, &mut maps, |a| {
                anomalies.note(|| {
                    let point: Vec<String> = a.point.iter().map(usize::to_string).collect();
                    format!(
                        "bit {b}: {}-D test with {}-bit numbers, point ({}) is too {} (count: {}, probability in a random sample: {})",
                        a.dims,
                        a.width,
                        point.join(","),
                        if a.sparse { "sparse" } else { "dense" },
                        a.count,
                        text::probability(a.probability)
                    )
                });
            });
        }
        report.spectral = Some(t);
    }
    if settings.compression {
        progress.begin(Step::Compression, total)?;
        let mut c = Compression {
            ratio: Vec::with_capacity(total),
            notes: Anomalies::default(),
        };
        for (b, row) in matrix.rows.iter().enumerate() {
            progress.reach(b)?;
            let ratio = bits::compression_ratio(row);
            c.ratio.push(ratio);
            if ratio >= 0.1 {
                c.notes.note(|| {
                    format!(
                        "bit {b}: compressed to {}% of original size",
                        text::decimal((1.0 - ratio) * 100.0)
                    )
                });
            }
        }
        report.compression = Some(c);
    }

    // Each bit's significance: the smallest of its (clamped) tests.
    let mut sig = vec![1.0f64; total];
    for test in [
        &mut report.monobit,
        &mut report.poker,
        &mut report.runs,
        &mut report.long_run,
        &mut report.spectral,
    ]
    .into_iter()
    .flatten()
    {
        for (s, p) in sig.iter_mut().zip(&mut test.significance) {
            *p = clamp(*p);
            *s = s.min(*p);
        }
    }
    report.correlation_skipped = settings.correlation && total > MAX_CORRELATION_BITS;
    if settings.correlation && !report.correlation_skipped {
        progress.begin(Step::Correlation, total * total.saturating_sub(1) / 2)?;
        let mut t = bit_test(total, false);
        let mut pairs = 0;
        for a in 0..total {
            progress.reach(pairs)?;
            pairs += total - a - 1;
            for c in a + 1..total {
                let m = bits::matches(&matrix.rows[a], &matrix.rows[c], n);
                let adjusted = (m - ni / 2) / 2 + ni / 2;
                let p = lookup(tables::Table::Monobit, adjusted);
                if p < t.significance[a] || p < t.significance[c] {
                    // The bit that is already the weaker one takes the blame.
                    let target = if sig[c] < sig[a] { c } else { a };
                    t.significance[target] = t.significance[target].min(p);
                    sig[target] = sig[target].min(p);
                }
                if p <= 1.0e-4 {
                    t.anomalies.note(|| {
                        format!(
                            "bit {a} is {} correlated with bit {c} (matches: {m}, probability in a random sample: {})",
                            if m > ni / 2 { "positively" } else { "negatively" },
                            text::probability(p)
                        )
                    });
                }
            }
        }
        report.correlation = Some(t);
    }
    for (b, &s) in sig.iter().enumerate() {
        let weight = report.bit_weights.get(&b).copied().unwrap_or(1.0);
        if let Ok(lv) = usize::try_from(level(s)) {
            for e in &mut report.bit_entropy[..=lv.min(4)] {
                *e += weight;
            }
        }
    }
    report.bit_significance = sig;
    Some(())
}

impl Report {
    /// Effective entropy at the 1% level, which the overall result uses.
    pub fn effective_entropy(&self) -> f64 {
        self.overall[3]
    }

    /// Burp's verdict for the effective entropy at 1%.
    pub fn rating(&self) -> &'static str {
        rating(self.effective_entropy())
    }

    /// Burp's reliability wording for the sample size.
    pub fn reliability(&self) -> &'static str {
        match self.samples {
            0..200 => "very poor",
            200..1000 => "poor",
            1000..5000 => "reasonable",
            5000..10000 => "good",
            10000..20000 => "very good",
            _ => "FIPS-compliant",
        }
    }
}

/// Burp's verdict for an amount of effective entropy (bits at 1%).
pub fn rating(bits: f64) -> &'static str {
    if bits < 16.0 {
        "extremely poor"
    } else if bits < 24.0 {
        "very poor"
    } else if bits < 32.0 {
        "poor"
    } else if bits < 40.0 {
        "reasonable"
    } else if bits < 60.0 {
        "good"
    } else if bits < 80.0 {
        "very good"
    } else {
        "excellent"
    }
}

/// Java's Math.round for the non-negative figures shown here.
fn java_round(x: f64) -> i64 {
    (x + 0.5).floor() as i64
}

/// Burp's overall result text.
pub fn summary(report: &Report) -> String {
    format!(
        "The overall quality of randomness within the sample is estimated to be: {}.\nAt a significance level of 1%, the amount of effective entropy is estimated to be: {} bits.",
        report.rating(),
        java_round(report.effective_entropy())
    )
}

/// The reliability text for the sample size.
pub fn reliability_text(report: &Report) -> String {
    format!(
        "The analysis is based on a sample of {} tokens. Based on the sample size, the reliability of the results is: {}.",
        decimal(report.samples as f64),
        report.reliability()
    )
}

/// Notes shown under the result: skipped character tests, bits that stand
/// for more than one bit of data.
pub fn notes(report: &Report) -> Vec<String> {
    let mut out = Vec::new();
    if report.char_tests_skipped {
        out.push("Note: Character-level analysis was not performed because the sample size is too small relative to the size of the character set used in the sampled tokens.".to_string());
    }
    if report.correlation_skipped {
        out.push(format!(
            "Note: The correlation test was not performed because the tokens have {} bits of data, more than its limit of {}.",
            decimal(report.total_bits as f64),
            decimal(MAX_CORRELATION_BITS as f64)
        ));
    }
    let compressed = report.total_max_entropy - report.total_bits as f64;
    if compressed > 0.0 {
        out.push(format!(
            "Note: {} bits of data were compressed into other bits, because some character positions have a character set whose size is not a power of two.",
            decimal(compressed)
        ));
    }
    out
}

/// The per-bit results as CSV (one row per bit; empty cells for tests that
/// were not run).
pub fn report_csv(report: &Report) -> String {
    let mut out = String::from(
        "Bit,Monobit,Poker,Runs,Long run,Spectral,Correlation,Compression ratio,Significance\r\n",
    );
    let cell = |t: &Option<BitTest>, b: usize| {
        t.as_ref()
            .map(|t| format!("{}", t.significance[b]))
            .unwrap_or_default()
    };
    for b in 0..report.total_bits {
        out.push_str(&format!(
            "{b},{},{},{},{},{},{},{},{}\r\n",
            cell(&report.monobit, b),
            cell(&report.poker, b),
            cell(&report.runs, b),
            cell(&report.long_run, b),
            cell(&report.spectral, b),
            cell(&report.correlation, b),
            report
                .compression
                .as_ref()
                .map(|c| format!("{}", c.ratio[b]))
                .unwrap_or_default(),
            report.bit_significance[b]
        ));
    }
    out
}

/// The whole report as JSON.
pub fn report_json(report: &Report) -> String {
    serde_json::to_string_pretty(report).unwrap_or_default()
}

/// The token samples one per line, as Burp's "Save tokens" writes them.
pub fn tokens_text(samples: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for s in samples {
        out.extend_from_slice(s);
        out.push(b'\n');
    }
    out
}
