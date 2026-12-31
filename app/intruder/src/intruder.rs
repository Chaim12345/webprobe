//! Intruder engine core: payload positions (C-02), the request matrix of the four
//! attack types (C-01), payload sources (C-03) and payload processing (C-04).
//!
//! Pure and independent of the UI and the network, so the matrix is tested on its
//! own; a runner only has to walk what `requests` returns. Positions are written
//! as `§original§` in the request text, exactly like Burp, and the markers never
//! reach the wire: `Template::render` strips them.
//!
//! Sources turn into plain `Vec<String>` sets (`resolve_sets`), which is exactly
//! what the UI stores and what `requests` consumes, so the new types sit beside
//! the existing API instead of replacing it.

use std::borrow::Cow;
use std::collections::HashSet;

use webprobe_codec::decoder_ops::{self, Op};
use webprobe_support::util;

use crate::byte_text;
use crate::counted::{Counted, Lines, PayloadFileError, Size};
pub use crate::numbers::NumberBase;
use crate::numbers::{Dec, NumberFormat};

pub const MARK: char = '§';

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AttackType {
    /// One set; each position in turn, the others keep their original text.
    Sniper,
    /// One set; the same payload goes into every position at once.
    BatteringRam,
    /// One set per position, walked in lock step; stops at the shortest set.
    Pitchfork,
    /// One set per position; every combination, the last position varying fastest.
    ClusterBomb,
}

impl AttackType {
    pub fn label(self) -> &'static str {
        // Runtime-grounded display strings: burp.Zgu5 enum constants decode to
        // "Sniper attack" / "Battering ram attack" / "Pitchfork attack" /
        // "Cluster bomb attack" (runtime_enums.tsv, runtime.enumConstant:Zgu5).
        match self {
            AttackType::Sniper => "Sniper attack",
            AttackType::BatteringRam => "Battering ram attack",
            AttackType::Pitchfork => "Pitchfork attack",
            AttackType::ClusterBomb => "Cluster bomb attack",
        }
    }

    /// How many payload sets the attack consumes for `positions` positions.
    pub fn sets_needed(self, positions: usize) -> usize {
        match self {
            AttackType::Sniper | AttackType::BatteringRam => 1,
            AttackType::Pitchfork | AttackType::ClusterBomb => positions,
        }
    }
}

/// A request template split at its payload positions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Template {
    /// Text between positions; always one more entry than `defaults`.
    literals: Vec<String>,
    /// The original text inside each marker pair.
    defaults: Vec<String>,
}

/// A piece of a request made from a [`Template`]: text of the template, or
/// what is in one of its positions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlacedPart {
    /// The offset after it.
    pub end: usize,
    /// The same with every position's own text in place.
    pub plain_end: usize,
    /// A payload took the place of the position's own text.
    pub payload: bool,
}

pub struct MarkerSeg {
    pub text: String,
    pub is_marker: bool,
}

pub fn parse_markers(text: &str) -> Vec<MarkerSeg> {
    let mut segs = Vec::new();
    let mut current = String::new();
    let mut in_marker = false;
    for c in text.chars() {
        if c == '§' {
            segs.push(MarkerSeg {
                text: std::mem::take(&mut current),
                is_marker: in_marker,
            });
            in_marker = !in_marker;
        } else {
            current.push(c);
        }
    }
    segs.push(MarkerSeg {
        text: current,
        is_marker: in_marker,
    });
    segs
}

/// Errors from Intruder template/marker handling and payload validation
/// (issue #34). Display text matches the previous `String` messages byte for
/// byte; `From<IntruderError> for String` keeps `?` working in String-typed
/// callers during the gradual conversion.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IntruderError {
    #[error("unbalanced § marker: a position is never closed")]
    UnbalancedMarker,
    #[error("the selection is outside the request")]
    SelectionOutsideRequest,
    #[error("the selection already contains a position marker")]
    SelectionHasMarker,
    #[error("the selection is inside an existing position")]
    SelectionInsidePosition,
    #[error("No extension payload generator is selected.")]
    NoExtensionGenerator,
    #[error("Collaborator payloads need a count of at least 1.")]
    CollaboratorCountZero,
    #[error(
        "Bit flipper payload source cannot operate on the base payload position value when using the battering ram attack type."
    )]
    BitFlipperBaseUnsupported,
    #[error("No bits are selected.")]
    NoBitsSelected,
    #[error("Invalid base string.")]
    InvalidBaseString,
    #[error("Invalid base string")]
    InvalidBase,
    #[error("Base string contains some non-hex characters.")]
    NonHexBase,
    #[error("Invalid block size")]
    InvalidBlockSize,
    #[error("This payload type cannot be used in battering ram attacks")]
    BatteringRamUnsupported,
    #[error("No list items specified.")]
    NoListItems,
    #[error("Cannot copy payload from another position using this attack type.")]
    CopyPayloadWrongAttack,
    #[error("Cannot copy payload from invalid position.")]
    CopyPayloadInvalidPosition,
    #[error("Cannot copy payload from same position.")]
    CopyPayloadSamePosition,
    #[error("Cannot copy payload from another dependent position.")]
    CopyPayloadDependent,
    #[error("no payload positions: mark at least one with §")]
    NoPositions,
    #[error("{attack} needs {needed} payload set(s) for {positions} position(s), got {got}")]
    TooFewSets {
        attack: &'static str,
        needed: usize,
        positions: usize,
        got: usize,
    },
    #[error("payload set {0} is empty")]
    EmptySet(usize),
    /// A payload file that cannot be used (it is not an empty set).
    #[error(transparent)]
    PayloadFile(#[from] PayloadFileError),
    #[error("the attack is too large to count")]
    TooLargeToCount,
    #[error("{attack} would send {total} requests, over the limit of {limit}")]
    OverLimit {
        attack: &'static str,
        total: usize,
        limit: usize,
    },
    #[error(
        "Only {drawn} of {count} Collaborator payloads were available; is the Collaborator running?"
    )]
    CollaboratorShort { drawn: usize, count: usize },
    /// The Collaborator's own failure while minting payloads (its text).
    #[error("{0}")]
    Mint(String),
    #[error("Collaborator payloads must be minted with expand_runtime before resolving.")]
    CollaboratorNotMinted,
    #[error("Only one payload set can use recursive grep.")]
    MultipleRecursive,
    #[error("Recursive grep payloads need a Sniper, Battering ram or Pitchfork attack.")]
    RecursiveNeedsOtherAttack,
    #[error("recursive grep sets are generated while the attack runs")]
    RecursiveAtRuntime,
}

impl From<IntruderError> for String {
    fn from(err: IntruderError) -> Self {
        err.to_string()
    }
}

impl Template {
    pub fn parse(text: &str) -> Result<Self, IntruderError> {
        let segments = parse_markers(text);
        if segments.last().is_some_and(|s| s.is_marker) {
            return Err(IntruderError::UnbalancedMarker);
        }
        let mut literals = Vec::new();
        let mut defaults = Vec::new();
        for segment in segments {
            if segment.is_marker {
                defaults.push(segment.text);
            } else {
                literals.push(segment.text);
            }
        }
        Ok(Self { literals, defaults })
    }

    /// [`Template::parse`] for an attack: a body that is binary, and that the
    /// editor therefore shows with U+FFFD in it, gets its captured bytes back
    /// around the positions. Without this a payload in one part of a file
    /// upload sent the file as U+FFFD characters.
    pub fn for_attack(text: &str) -> Result<Self, IntruderError> {
        let mut template = Self::parse(text)?;
        if !text.contains('\u{fffd}') {
            return Ok(template);
        }
        let plain = template.render(&vec![None; template.positions()]);
        let Some(body) = util::binary_body_of(plain.as_bytes()) else {
            return Ok(template);
        };
        // The text view has one U+FFFD for each invalid sequence.
        let mut lost = Vec::new();
        for chunk in body.utf8_chunks() {
            lost.extend(
                chunk
                    .valid()
                    .chars()
                    .filter(|c| *c == '\u{fffd}')
                    .map(|_| None),
            );
            if !chunk.invalid().is_empty() {
                lost.push(Some(byte_text::from_bytes(chunk.invalid())));
            }
        }
        let head = plain.matches('\u{fffd}').count().saturating_sub(lost.len());
        let mut lost = std::iter::repeat_n(None, head).chain(lost);
        let count = template.defaults.len();
        for i in 0..template.literals.len() {
            for part in [
                Some(&mut template.literals[i]),
                (i < count).then(|| &mut template.defaults[i]),
            ]
            .into_iter()
            .flatten()
            {
                if part.contains('\u{fffd}') {
                    let mut out = String::with_capacity(part.len());
                    for c in part.chars() {
                        match (c == '\u{fffd}').then(|| lost.next().flatten()).flatten() {
                            Some(bytes) => out.push_str(&bytes),
                            None => out.push(c),
                        }
                    }
                    *part = out;
                }
            }
        }
        Ok(template)
    }

    pub fn positions(&self) -> usize {
        self.defaults.len()
    }

    /// The original text inside each marker pair (the base values).
    pub fn position_values(&self) -> &[String] {
        &self.defaults
    }

    /// The template as text with its `§` markers, as [`Template::parse`]
    /// reads it (#1253: a saved attack keeps its request this way).
    pub fn marked_text(&self) -> String {
        let mut out = String::new();
        for (i, literal) in self.literals.iter().enumerate() {
            out.push_str(literal);
            if let Some(default) = self.defaults.get(i) {
                out.push('§');
                out.push_str(default);
                out.push('§');
            }
        }
        out
    }

    /// The request with `values[i]` in position `i`; `None` keeps the original text.
    pub fn render(&self, values: &[Option<&str>]) -> String {
        let mut out = String::new();
        for (i, literal) in self.literals.iter().enumerate() {
            out.push_str(literal);
            if let Some(default) = self.defaults.get(i) {
                out.push_str(values.get(i).copied().flatten().unwrap_or(default));
            }
        }
        out
    }

    /// Where each piece of [`Template::render_bytes`] ends, in the request
    /// with `values` and in the one with every position's own text.
    pub fn placed_parts(&self, values: &[Option<&[u8]>]) -> Vec<PlacedPart> {
        let mut parts = Vec::with_capacity(self.literals.len() * 2);
        let (mut end, mut plain_end) = (0, 0);
        for (i, literal) in self.literals.iter().enumerate() {
            let len = byte_text::to_bytes(literal).len();
            end += len;
            plain_end += len;
            parts.push(PlacedPart {
                end,
                plain_end,
                payload: false,
            });
            if let Some(default) = self.defaults.get(i) {
                let value = values.get(i).copied().flatten();
                let len = byte_text::to_bytes(default).len();
                end += value.map_or(len, <[u8]>::len);
                plain_end += len;
                parts.push(PlacedPart {
                    end,
                    plain_end,
                    payload: value.is_some(),
                });
            }
        }
        parts
    }

    /// The request as it is on the wire, with payloads as an attack holds
    /// them.
    pub fn render_wire(&self, payloads: &[Option<String>]) -> Vec<u8> {
        let bytes: Vec<_> = payloads
            .iter()
            .map(|p| p.as_deref().map(byte_text::to_bytes))
            .collect();
        self.render_bytes(&bytes.iter().map(Option::as_deref).collect::<Vec<_>>())
    }

    /// [`Template::render`] with payloads as bytes, so a payload that is
    /// not text reaches the request unchanged (AR-09).
    pub fn render_bytes(&self, values: &[Option<&[u8]>]) -> Vec<u8> {
        let mut out = Vec::new();
        for (i, literal) in self.literals.iter().enumerate() {
            out.extend_from_slice(&byte_text::to_bytes(literal));
            if let Some(default) = self.defaults.get(i) {
                match values.get(i).copied().flatten() {
                    Some(value) => out.extend_from_slice(value),
                    None => out.extend_from_slice(&byte_text::to_bytes(default)),
                }
            }
        }
        out
    }
}

/// One request of an attack and the payload used in each position (`None` where
/// the position kept its original text, which only happens for Sniper).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attack {
    pub payloads: Vec<Option<String>>,
    pub request: String,
}

/// How many requests the attack will make, or `None` when it overflows.
pub fn count(kind: AttackType, positions: usize, set_lens: &[usize]) -> Option<usize> {
    match kind {
        AttackType::Sniper => positions.checked_mul(*set_lens.first()?),
        AttackType::BatteringRam => set_lens.first().copied(),
        AttackType::Pitchfork => set_lens.iter().take(positions).copied().min(),
        AttackType::ClusterBomb => set_lens
            .iter()
            .take(positions)
            .try_fold(1usize, |acc, &n| acc.checked_mul(n)),
    }
}

fn attack(template: &Template, values: &[Option<&str>]) -> Attack {
    Attack {
        payloads: values.iter().map(|v| v.map(str::to_string)).collect(),
        request: template.render(values),
    }
}

/// The full request matrix. `limit` guards against a cluster bomb that would
/// allocate millions of requests before the first one is sent.
pub fn requests(
    template: &Template,
    kind: AttackType,
    sets: &[Vec<String>],
    limit: usize,
) -> Result<Vec<Attack>, IntruderError> {
    let n = template.positions();
    if n == 0 {
        return Err(IntruderError::NoPositions);
    }
    let needed = kind.sets_needed(n);
    if sets.len() < needed {
        return Err(IntruderError::TooFewSets {
            attack: kind.label(),
            needed,
            positions: n,
            got: sets.len(),
        });
    }
    if let Some(empty) = sets[..needed].iter().position(|s| s.is_empty()) {
        return Err(IntruderError::EmptySet(empty + 1));
    }
    let lens: Vec<usize> = sets[..needed].iter().map(Vec::len).collect();
    let total = count(kind, n, &lens).ok_or(IntruderError::TooLargeToCount)?;
    if total > limit {
        return Err(IntruderError::OverLimit {
            attack: kind.label(),
            total,
            limit,
        });
    }

    let mut out = Vec::with_capacity(total);
    match kind {
        AttackType::Sniper => {
            for pos in 0..n {
                for payload in &sets[0] {
                    let mut values: Vec<Option<&str>> = vec![None; n];
                    values[pos] = Some(payload.as_str());
                    out.push(attack(template, &values));
                }
            }
        }
        AttackType::BatteringRam => {
            for payload in &sets[0] {
                out.push(attack(template, &vec![Some(payload.as_str()); n]));
            }
        }
        AttackType::Pitchfork => {
            for (i, _lead) in sets[0].iter().enumerate().take(total) {
                let values: Vec<Option<&str>> = sets.iter().map(|s| Some(s[i].as_str())).collect();
                out.push(attack(template, &values));
            }
        }
        AttackType::ClusterBomb => {
            let mut index = vec![0usize; n];
            for _ in 0..total {
                let values: Vec<Option<&str>> =
                    (0..n).map(|j| Some(sets[j][index[j]].as_str())).collect();
                out.push(attack(template, &values));
                // Odometer: position 1 varies fastest, as Burp iterates all of
                // set 1 for each payload of set 2 (and so on).
                for j in 0..n {
                    index[j] += 1;
                    if index[j] < lens[j] {
                        break;
                    }
                    index[j] = 0;
                }
            }
        }
    }
    Ok(out)
}

// ---------- positions (C-02) ----------

/// Remove every position marker, keeping the original text.
pub fn clear_markers(text: &str) -> String {
    text.chars().filter(|&c| c != MARK).collect()
}

/// Wrap the byte range `start..end` in a position (the editor's selection).
pub fn add_marker(text: &str, start: usize, end: usize) -> Result<String, IntruderError> {
    if start > end
        || end > text.len()
        || !text.is_char_boundary(start)
        || !text.is_char_boundary(end)
    {
        return Err(IntruderError::SelectionOutsideRequest);
    }
    let selected = &text[start..end];
    if selected.contains(MARK) {
        return Err(IntruderError::SelectionHasMarker);
    }
    if text[..start].chars().filter(|&c| c == MARK).count() % 2 == 1 {
        return Err(IntruderError::SelectionInsidePosition);
    }
    Ok(format!(
        "{}{MARK}{selected}{MARK}{}",
        &text[..start],
        &text[end..]
    ))
}

fn mark_pairs(s: &str, sep: char) -> String {
    s.split(sep)
        .map(|piece| match piece.split_once('=') {
            Some((name, value)) => format!("{name}={MARK}{value}{MARK}"),
            None => piece.to_string(),
        })
        .collect::<Vec<_>>()
        .join(&sep.to_string())
}

fn split_eol(line: &str) -> (&str, &str) {
    if let Some(content) = line.strip_suffix("\r\n") {
        (content, "\r\n")
    } else if let Some(content) = line.strip_suffix('\n') {
        (content, "\n")
    } else {
        (line, "")
    }
}

/// Burp's "Auto §": mark the value of every query parameter, cookie, form body
/// parameter and JSON scalar. Existing markers are cleared first.
pub fn auto_mark(request: &str) -> String {
    let request = clear_markers(request);
    let split = request
        .find("\r\n\r\n")
        .map(|i| i + 4)
        .or_else(|| request.find("\n\n").map(|i| i + 2))
        .unwrap_or(request.len());
    let (head, body) = request.split_at(split);
    let head_lower = head.to_ascii_lowercase();

    let mut out = String::new();
    for (i, line) in head.split_inclusive('\n').enumerate() {
        let (content, eol) = split_eol(line);
        if i == 0 {
            let mut parts = content.splitn(3, ' ');
            let (method, target, rest) = (parts.next(), parts.next(), parts.next());
            match (method, target, rest) {
                (Some(method), Some(target), Some(rest)) if target.contains('?') => {
                    let (path, query) = target.split_once('?').unwrap_or((target, ""));
                    out.push_str(&format!(
                        "{method} {path}?{} {rest}{eol}",
                        mark_pairs(query, '&')
                    ));
                }
                _ => out.push_str(line),
            }
        } else if content
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("cookie:"))
        {
            out.push_str(&format!(
                "{}{}{eol}",
                &content[..7],
                mark_pairs(&content[7..], ';')
            ));
        } else {
            out.push_str(line);
        }
    }

    let trimmed = body.trim_end_matches(['\r', '\n']);
    let tail = &body[trimmed.len()..];
    if head_lower.contains("application/x-www-form-urlencoded") {
        out.push_str(&mark_pairs(trimmed, '&'));
        out.push_str(tail);
    } else if head_lower.contains("json") {
        let re = regex::Regex::new(
            r#"("(?:[^"\\]|\\.)*"\s*:\s*)(?:"((?:[^"\\]|\\.)*)"|(-?\d+(?:\.\d+)?|true|false|null))"#,
        )
        .expect("static pattern");
        let marked = re.replace_all(trimmed, |caps: &regex::Captures| match caps.get(2) {
            Some(text) => format!("{}\"{MARK}{}{MARK}\"", &caps[1], text.as_str()),
            None => format!("{}{MARK}{}{MARK}", &caps[1], &caps[3]),
        });
        out.push_str(&marked);
        out.push_str(tail);
    } else {
        out.push_str(body);
    }
    out
}

/// [`auto_mark`] for "Append to base parameter value": each position is
/// empty and sits after the value, so a payload is added to it rather than
/// replacing it.
pub fn auto_mark_appending(request: &str) -> String {
    let marked = auto_mark(request);
    let mut out = String::with_capacity(marked.len());
    // Markers come in pairs, so every second piece is a marked value.
    for (i, piece) in marked.split(MARK).enumerate() {
        out.push_str(piece);
        if i % 2 == 1 {
            out.push(MARK);
            out.push(MARK);
        }
    }
    out
}

// ---------- payload sources (C-03) ----------

/// Hard cap on a generated set, so a brute forcer or an open-ended number range
/// cannot exhaust memory before the request limit ever sees it.
pub const MAX_PAYLOADS: usize = 1_000_000;

/// The longest payload the brute forcer and character blocks make, and
/// the most bytes one character-blocks set holds: a length typed with a
/// few zeros too many must not take the memory of the machine.
pub const MAX_GENERATED_LEN: usize = 16 << 20;
const MAX_BLOCKS_BYTES: usize = 256 << 20;
/// The longest brute forcer payload: a one-symbol charset makes a
/// payload a length, so the length bounds the bytes of a full set.
const MAX_BRUTE_LEN: usize = 256;

/// A number as typed in one of Numbers' fields. Older projects stored the
/// bounds as integers, so both forms load.
#[derive(Debug, Clone, PartialEq, Eq, Default, Hash)]
pub struct NumText(pub String);

impl From<i64> for NumText {
    fn from(v: i64) -> Self {
        NumText(v.to_string())
    }
}

impl From<&str> for NumText {
    fn from(v: &str) -> Self {
        NumText(v.to_string())
    }
}

impl serde::Serialize for NumText {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> serde::Deserialize<'de> for NumText {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(serde::Deserialize)]
        #[serde(untagged)]
        enum Any {
            Int(i64),
            Text(String),
        }
        Ok(match Any::deserialize(d)? {
            Any::Int(v) => NumText(v.to_string()),
            Any::Text(t) => NumText(t),
        })
    }
}

/// Burp's automatic Max integer digits (burp.Zrvd.ZA): the length of each
/// bound written in decimal (a minus sign counts), the longer of the two.
/// None when either bound cannot be read, and Burp leaves the field alone.
pub fn bound_digits(from: &str, to: &str, hex: bool) -> Option<usize> {
    let len = |t: &str| -> Option<usize> {
        let v = if hex {
            i32::from_str_radix(t.trim(), 16).ok()?
        } else {
            t.trim().parse::<i32>().ok()?
        };
        Some(v.to_string().len())
    };
    Some(len(from)?.max(len(to)?))
}

fn max_digits_default() -> usize {
    127
}

/// A small random source for Numbers' random mode: Burp draws from
/// Math.random, so no seed is kept.
fn random_unit(state: &mut u64) -> f64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    (*state >> 11) as f64 / (1u64 << 53) as f64
}

fn random_seed() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u64(0x9e37_79b9_7f4a_7c15);
    h.finish() | 1
}

/// A field of the Numbers panel; Burp's stores "0" for one it cannot read.
fn read_number(text: &NumText, base: NumberBase) -> Dec {
    match base {
        NumberBase::Hex => Dec::parse_hex(&text.0),
        NumberBase::Decimal => Dec::parse(&text.0),
    }
    .unwrap_or(Dec::ZERO)
}

fn random_numbers(from: Dec, to: Dec, how_many: u32, format: NumberFormat) -> Vec<String> {
    let mut seed = random_seed();
    let (lo, span) = (from.to_f64(), to.to_f64() - from.to_f64());
    (0..(how_many as usize).min(MAX_PAYLOADS))
        .map(|_| format.write(Dec::from_f64(lo + random_unit(&mut seed) * span)))
        .collect()
}

/// burp.Zemz.Zl: no payloads for a zero step, a fractional hex step or a
/// step pointing away from `to`.
fn sequential_numbers(from: Dec, to: Dec, step: Dec, format: NumberFormat) -> Counted {
    use std::cmp::Ordering::{Greater, Less};
    let way = to.cmp(from);
    let runs = step.signum() != 0
        && (format.base == NumberBase::Decimal || step.is_integer())
        && !(way == Less && step.signum() > 0)
        && !(way == Greater && step.signum() < 0);
    Counted::Numbers {
        from,
        step,
        count: if runs { from.steps_to(to, step) } else { 0 },
        format,
    }
}

/// Where a payload set comes from. `generate` is deterministic: the same source
/// always yields the same list, in the same order.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, Hash)]
pub enum PayloadSource {
    /// Payloads from a Montoya extension's generator (registered with
    /// `intruder().registerPayloadGeneratorProvider`): `payloads` are
    /// fetched from the extension when the attack starts.
    Extension {
        provider: String,
        payloads: Vec<String>,
    },
    /// The list as typed, one payload per entry.
    SimpleList { items: Vec<String> },
    /// Lines of a file, read when the set is generated (not when it is edited).
    RuntimeFile { path: String },
    /// Burp's Numbers payloads (burp.Zccg, settings burp.Zht4, 2026.7.1):
    /// a sequential run from `from` towards `to` by `step`, or `how_many`
    /// random values between them; decimal values are written the way
    /// java.text.NumberFormat writes them with the four digit limits, hex
    /// values as lowercase hex padded to `min_digits` and cut to
    /// `max_int_digits`. Bounds are decimal text, as in Burp's fields.
    Numbers {
        #[serde(default)]
        random: bool,
        from: NumText,
        to: NumText,
        step: NumText,
        #[serde(default)]
        how_many: u32,
        base: NumberBase,
        /// Minimum integer digits.
        min_digits: usize,
        #[serde(default = "max_digits_default")]
        max_int_digits: usize,
        /// Minimum fraction digits.
        fraction_digits: usize,
        #[serde(default = "max_digits_default")]
        max_fraction_digits: usize,
    },
    /// Every combination over `charset`, shortest first, charset order preserved.
    BruteForcer {
        charset: String,
        min_len: usize,
        max_len: usize,
    },
    /// Burp's Dates payloads (burp.Zccj, settings burp.Zbtv, panel
    /// burp.Zrvf, 2026.7.1): each date from `from` to `to` inclusive,
    /// stepping `step` `unit`s, written with one of Burp's six preset
    /// formats or a java.time DateTimeFormatter pattern.
    Dates {
        from: DateText,
        to: DateText,
        #[serde(default = "one_step")]
        step: u32,
        #[serde(default)]
        unit: DateUnit,
        /// Index into `DATE_PRESETS`; None uses the custom `format`.
        #[serde(default)]
        preset: Option<u8>,
        #[serde(deserialize_with = "legacy_date_format")]
        format: String,
        /// Older projects stepped in seconds; read once, never written.
        #[serde(default, skip_serializing)]
        step_secs: Option<u64>,
    },
    /// The base string repeated and truncated to each length in the range.
    /// Burp's character blocks (burp.Zccr, 2026.7.1): the base string's
    /// bytes repeated and cut to each length from `min_len` to `max_len`
    /// by `step`.
    CharacterBlocks {
        base: String,
        min_len: usize,
        max_len: usize,
        #[serde(default = "one_usize")]
        step: usize,
    },
    /// Empty payloads (the request is sent unchanged `count` times).
    /// Burp's "Continue indefinitely" is `indefinite`; WebProbe stops at
    /// MAX_PAYLOADS empty payloads.
    NullPayloads {
        count: usize,
        #[serde(default)]
        indefinite: bool,
    },
    /// Each list item in every selected case form, in Burp's option order.
    CaseModification {
        items: Vec<String>,
        no_change: bool,
        lower: bool,
        upper: bool,
        propername: bool,
        proper_name: bool,
    },
    /// The base value with each character position in turn bumped by one.
    /// Burp's frobber (burp.Zcc0): each byte of the base in turn raised by
    /// one (0xff wraps to 0x00). `base` None operates on the payload
    /// position's base value, Burp's default.
    CharacterFrobber { base: Option<String> },
    /// Burp's custom iterator (burp.Zcce): up to eight positions, each a list
    /// of items written followed by that position's separator; position 1
    /// varies fastest. `lists` and `separators` hold eight entries each.
    CustomIterator {
        lists: Vec<Vec<String>>,
        separators: Vec<String>,
    },
    /// Each list item with every combination of the substitutions applied
    /// (burp.Zcco). `rules` are Burp's 16 one-character from/to slots;
    /// without `case_sensitive` both cases of each "from" match.
    CharacterSubstitution {
        items: Vec<String>,
        rules: Vec<(String, String)>,
        case_sensitive: bool,
    },
    /// Each payload is extracted from the previous response by Grep - Extract
    /// item `extract_index` (burp.Zccc); `initial` goes into the first request.
    /// The runner drives it: `generate` only knows the first payload.
    RecursiveGrep {
        initial: String,
        extract_index: usize,
        stop_on_duplicate: bool,
    },
    /// Each selected bit of each byte flipped in turn (burp.Zcc8). `base` None
    /// means the base value of the payload position; `hex` treats the base as
    /// ASCII hex, flipping bits of the decoded bytes.
    BitFlipper {
        base: Option<String>,
        hex: bool,
        mask: u8,
    },
    /// Usernames derived from "first last" / "first.last@domain" items
    /// (burp.Zccz); `max_per_item` 0 means no limit.
    UsernameGenerator {
        items: Vec<String>,
        max_per_item: usize,
    },
    /// Every distinct ciphertext block inserted at every block boundary
    /// (burp.Zccf). `base` None means the base value of the payload position.
    EcbBlockShuffler {
        base: Option<String>,
        hex: bool,
        block_size: usize,
        extra: Vec<String>,
    },
    /// The payload of another (1-based) position in the same request
    /// (burp.Zccn); only valid for Pitchfork and Cluster bomb.
    CopyOtherPayload { from_position: usize },
    /// Each list item with every `match_char` replaced by each illegal
    /// encoding of `replace_char` (burp.Zccv): overlong UTF-8 up to
    /// `max_bytes`, optional illegal continuation bytes and illegal hex digits,
    /// written as hex (with `%` prefixes by default).
    IllegalUnicode {
        items: Vec<String>,
        match_char: String,
        replace_char: String,
        max_bytes: u8,
        max_encodings: usize,
        illegal_utf8: bool,
        utf8_permute: bool,
        illegal_hex: bool,
        hex_permute: bool,
        percent_prefix: bool,
        lowercase: bool,
    },
    /// Burp Collaborator payloads: one unique identifier per payload. Burp
    /// generates these indefinitely while the attack runs; WebProbe mints
    /// `count` of them from the Collaborator pool when the attack starts
    /// (the same pool the scanner draws from). With `include_location` the
    /// full server address is used, otherwise only the identifier. `generate`
    /// is pure and cannot mint: callers must run `expand_runtime` on their
    /// sources before `resolve_specs`.
    CollaboratorPayloads {
        include_location: bool,
        count: usize,
    },
}

/// burp.Zccv's static table: for each byte value, every two-character pair
/// over [0-9a-z] whose "hex" value (16 * hi + lo, mod 256) is that byte.
fn illegal_hex_pairs(byte: u8) -> Vec<[u8; 2]> {
    const DIGITS: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut out = Vec::new();
    for (i, &hi) in DIGITS.iter().enumerate() {
        for (j, &lo) in DIGITS.iter().enumerate() {
            if ((i * 16 + j) & 255) as u8 == byte {
                out.push([hi, lo]);
            }
        }
    }
    out
}

/// The illegal encodings of byte `c` (burp.Zccv.ZM), in Burp's order and
/// deduplicated, capped at `max` (0 = no cap).
#[expect(
    clippy::too_many_arguments,
    reason = "the parameters are one call's inputs; a struct would only move the list to the call sites"
)]
fn illegal_unicode_encodings(
    c: u8,
    max_bytes: u8,
    illegal_utf8: bool,
    utf8_permute: bool,
    illegal_hex: bool,
    hex_permute: bool,
    percent: bool,
    lowercase: bool,
    max: usize,
) -> Vec<String> {
    // The byte itself, then overlong forms: lead byte, 0x80 fillers and a
    // last continuation byte carrying the low six bits. The bits above those
    // go into the byte before it. Burp drops them, so that its form of a
    // backslash (%c0%9c, not %c1%9c) decodes to another character.
    const LEADS: [u8; 7] = [0, 0, 0xC0, 0xE0, 0xF0, 0xF8, 0xFC];
    let mut enc: Vec<Vec<u8>> = vec![vec![c]];
    for (n, &lead) in LEADS
        .iter()
        .enumerate()
        .take(max_bytes.min(6) as usize + 1)
        .skip(2)
    {
        let mut v = vec![lead];
        v.extend(std::iter::repeat_n(0x80, n - 2));
        if let Some(before) = v.last_mut() {
            *before |= c >> 6;
        }
        v.push(0x80 ^ (c & 63));
        enc.push(v);
    }
    let alter = |b: u8, kind: usize| match kind {
        1 => b & 63,
        2 => (b & 63) ^ 64,
        3 => (b & 63) ^ 192,
        _ => b,
    };
    if illegal_utf8 {
        for k in 0..enc.len() {
            let e = enc[k].clone();
            if e.len() <= 1 {
                continue;
            }
            if utf8_permute {
                // Every continuation byte in each of its four top-bit forms,
                // the last byte varying fastest.
                let mut ctr = vec![0usize; e.len() - 1];
                while ctr[0] < 4 {
                    let mut v = e.clone();
                    for (i, &kind) in ctr.iter().enumerate() {
                        v[i + 1] = alter(v[i + 1], kind);
                    }
                    enc.push(v);
                    *ctr.last_mut().unwrap() += 1;
                    for i in (1..ctr.len()).rev() {
                        if ctr[i] > 3 {
                            ctr[i] = 0;
                            ctr[i - 1] += 1;
                        }
                    }
                }
            } else {
                for i in 1..e.len() {
                    for kind in 1..=3 {
                        let mut v = e.clone();
                        v[i] = alter(v[i], kind);
                        enc.push(v);
                    }
                }
            }
        }
    }
    let hex = |b: u8| {
        [
            b"0123456789abcdef"[(b >> 4) as usize],
            b"0123456789abcdef"[(b & 15) as usize],
        ]
    };
    let mut out: Vec<String> = Vec::new();
    let full = |out: &Vec<String>| max != 0 && out.len() >= max;
    let add = |out: &mut Vec<String>, mut bytes: Vec<u8>| {
        if !lowercase {
            bytes.make_ascii_uppercase();
        }
        let s = latin1_string(&bytes);
        if !out.contains(&s) {
            out.push(s);
        }
    };
    let write = |buf: &mut Vec<u8>, pair: [u8; 2]| {
        if percent {
            buf.push(b'%');
        }
        buf.extend_from_slice(&pair);
    };
    for e in &enc {
        if full(&out) {
            break;
        }
        if !illegal_hex {
            let mut buf = Vec::new();
            for &b in e {
                write(&mut buf, hex(b));
            }
            add(&mut out, buf);
        } else if hex_permute {
            let tables: Vec<Vec<[u8; 2]>> = e.iter().map(|&b| illegal_hex_pairs(b)).collect();
            let mut ctr = vec![0usize; e.len()];
            while ctr[0] < tables[0].len() && !full(&out) {
                let mut buf = Vec::new();
                for (i, t) in tables.iter().enumerate() {
                    write(&mut buf, t[ctr[i]]);
                }
                add(&mut out, buf);
                *ctr.last_mut().unwrap() += 1;
                for i in (1..ctr.len()).rev() {
                    if ctr[i] >= tables[i].len() {
                        ctr[i] = 0;
                        ctr[i - 1] += 1;
                    }
                }
            }
        } else {
            for i in 0..e.len() {
                for alt in illegal_hex_pairs(e[i]) {
                    if full(&out) {
                        break;
                    }
                    let mut buf = Vec::new();
                    for (j, &b) in e.iter().enumerate() {
                        write(&mut buf, if j == i { alt } else { hex(b) });
                    }
                    add(&mut out, buf);
                }
            }
        }
    }
    out
}

/// Burp's default character substitutions (burp.Zrvh constructor: the
/// strings "abegiostz" -> "483610572"), padded to its 16 slots.
pub fn default_substitutions() -> Vec<(String, String)> {
    let mut rules: Vec<(String, String)> = "abegiostz"
        .chars()
        .zip("483610572".chars())
        .map(|(f, t)| (f.to_string(), t.to_string()))
        .collect();
    rules.resize(16, (String::new(), String::new()));
    rules
}

/// The substitution table Burp builds in `Zrvh.ZR`: one entry per complete
/// one-character slot, or a lower-case and an upper-case entry when the match
/// is case-insensitive.
fn substitution_table(rules: &[(String, String)], case_sensitive: bool) -> Vec<(char, char)> {
    let mut table = Vec::new();
    for (from, to) in rules {
        let (mut f, mut t) = (from.chars(), to.chars());
        let (Some(a), None, Some(b), None) = (f.next(), f.next(), t.next(), t.next()) else {
            continue;
        };
        if case_sensitive {
            table.push((a, b));
        } else {
            table.push((a.to_ascii_lowercase(), b));
            table.push((a.to_ascii_uppercase(), b));
        }
    }
    table
}

/// How many characters of `item` the table can substitute (k: 2^k variants).
fn substitutable(item: &str, table: &[(char, char)]) -> u32 {
    item.chars()
        .filter(|c| table.iter().any(|(f, _)| f == c))
        .count() as u32
}

/// burp.Zcco.Zt: variant `i` substitutes the j-th substitutable character
/// when bit j of `i` is set, so variant 0 is the item unchanged. The first
/// matching table entry wins.
fn substitution_variants(item: &str, table: &[(char, char)], cap: usize) -> Vec<String> {
    let k = substitutable(item, table);
    let total = if k >= 63 { u64::MAX } else { 1u64 << k };
    let mut out = Vec::new();
    let mut i = 0u64;
    while i < total && out.len() < cap {
        let mut j = 0u32;
        let variant: String = item
            .chars()
            .map(|c| match table.iter().find(|(f, _)| *f == c) {
                None => c,
                Some(&(_, to)) => {
                    let on = j < 64 && (i >> j) & 1 == 1;
                    j += 1;
                    if on { to } else { c }
                }
            })
            .collect();
        out.push(variant);
        i += 1;
    }
    out
}

/// Custom iterator: every combination, position 1 fastest. Each position
/// writes its item (if its list has any) and then its separator. Burp's
/// odometer (burp.Zcce.ZOa) starts position 1 at -1, which skips the first
/// item of position 2 when position 1 is empty; WebProbe walks only the
/// non-empty lists so every combination appears exactly once.
fn custom_iterations(lists: &[Vec<String>], separators: &[String]) -> Vec<String> {
    let lists: Vec<Vec<&String>> = lists
        .iter()
        .map(|l| l.iter().filter(|s| !s.is_empty()).collect())
        .collect();
    let used: Vec<usize> = (0..lists.len()).filter(|&p| !lists[p].is_empty()).collect();
    if used.is_empty() {
        return Vec::new();
    }
    let slots = lists.len().max(separators.len());
    let mut index = vec![0usize; lists.len()];
    let mut out = Vec::new();
    loop {
        if out.len() >= MAX_PAYLOADS {
            return out;
        }
        let mut s = String::new();
        for (p, &idx) in index.iter().enumerate().take(slots) {
            if let Some(item) = lists.get(p).and_then(|l| l.get(idx)) {
                s.push_str(item);
            }
            if let Some(sep) = separators.get(p) {
                s.push_str(sep);
            }
        }
        out.push(s);
        let mut carry = true;
        for &p in &used {
            index[p] += 1;
            if index[p] < lists[p].len() {
                carry = false;
                break;
            }
            index[p] = 0;
        }
        if carry {
            return out;
        }
    }
}

/// Burp's byte view of a string (ISO-8859-1; wider characters become '?').
fn latin1_bytes(s: &str) -> Vec<u8> {
    byte_text::shown(s)
        .chars()
        .map(|c| if (c as u32) < 256 { c as u8 } else { b'?' })
        .collect()
}

/// The inverse of `latin1_bytes`: one character per byte, as text. A payload
/// that has to go out as these bytes is made with [`byte_text::from_bytes`].
fn latin1_string(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| b as char).collect()
}

fn hex_pair(bytes: &[u8], at: usize) -> Option<u8> {
    let s = std::str::from_utf8(bytes.get(at..at + 2)?).ok()?;
    if !s.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    u8::from_str_radix(s, 16).ok()
}

/// burp.Zcc8: byte position outer, selected bits inner (LSB first). In hex
/// mode positions are hex pairs; pairs that are not hex are skipped and the
/// flipped byte is written back as two lower-case hex digits.
fn bit_flips(bytes: &[u8], hex: bool, mask: u8) -> Vec<String> {
    let positions = if hex { bytes.len() / 2 } else { bytes.len() };
    let mut out = Vec::new();
    for p in 0..positions {
        let decoded = if hex {
            match hex_pair(bytes, 2 * p) {
                Some(v) => Some(v),
                None => continue,
            }
        } else {
            None
        };
        for bit in 0..8 {
            let b = 1u8 << bit;
            if mask & b == 0 {
                continue;
            }
            let mut v = bytes.to_vec();
            match decoded {
                Some(d) => {
                    let h = format!("{:02x}", d ^ b);
                    v[2 * p] = h.as_bytes()[0];
                    v[2 * p + 1] = h.as_bytes()[1];
                }
                None => v[p] ^= b,
            }
            out.push(byte_text::from_bytes(&v));
        }
    }
    out
}

/// One parsed username-generator item (burp.Zccz.ZZU): the first run of
/// letters/digits, then every letter/digit up to '@', then the '@...' suffix.
fn parse_name(item: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let b = item.as_bytes();
    let mut i = 0;
    let mut first = Vec::new();
    while i < b.len() {
        if b[i].is_ascii_alphanumeric() {
            first.push(b[i]);
        } else if !first.is_empty() {
            break;
        }
        i += 1;
    }
    let mut last = Vec::new();
    while i < b.len() {
        if b[i].is_ascii_alphanumeric() {
            last.push(b[i]);
        } else if b[i] == b'@' {
            break;
        }
        i += 1;
    }
    let suffix = b[i.min(b.len())..].to_vec();
    (first, last, suffix)
}

/// burp.Zccz.ZZZ, transcribed: advance the six-counter scheme state
/// [dot, swap, abbreviate, abbreviated side, k4, k5]. False when the item's
/// schemes are exhausted.
fn username_advance(s: &mut [i64; 6], f: i64, l: i64) -> bool {
    let empty = if s[2] == 0 {
        f == 0 || l == 0
    } else if s[3] == 0 {
        s[5] - f == 0 || s[4] == 0
    } else {
        s[4] == 0 || s[5] - l == 0
    };
    s[0] += 1;
    if s[0] == 1 && !empty {
        return true;
    }
    s[0] = 0;
    s[1] += 1;
    if s[1] == 1 && !empty {
        return true;
    }
    s[1] = 0;
    if s[2] == 0 {
        s[2] = 1;
        if !empty {
            return true;
        }
    }
    s[3] += 1;
    if s[3] != 1 || s[4] + s[5] >= f || s[5] > l || (s[4] <= 0 && l - s[5] <= 0) {
        s[4] += 1;
        if s[4] + s[5] < l && s[5] <= f {
            s[3] = 0;
            true
        } else if s[4] + s[5] < f && s[5] <= l {
            s[3] = 1;
            true
        } else {
            s[4] = 0;
            s[5] += 1;
            if s[5] < f && s[5] <= l {
                s[3] = 0;
                true
            } else if s[5] < l && s[5] <= f {
                s[3] = 1;
                true
            } else {
                false
            }
        }
    } else {
        true
    }
}

/// burp.Zccz.Zt's emit step for one state.
fn username_emit(s: &[i64; 6], first: &[u8], last: &[u8], suffix: &[u8]) -> String {
    let (f, l) = (first.len() as i64, last.len() as i64);
    let (nf, nl) = if s[2] == 1 {
        if s[3] == 0 {
            (f - s[5], s[4])
        } else {
            (s[4], l - s[5])
        }
    } else {
        (f, l)
    };
    let take = |v: &[u8], n: i64| v[..(n.clamp(0, v.len() as i64) as usize)].to_vec();
    let (a, b) = if s[1] == 0 {
        (take(first, nf), take(last, nl))
    } else {
        (take(last, nl), take(first, nf))
    };
    let mut out = a;
    if s[0] == 1 {
        out.push(b'.');
    }
    out.extend(b);
    out.extend_from_slice(suffix);
    String::from_utf8_lossy(&out).into_owned()
}

fn usernames(items: &[String], max_per_item: usize) -> Vec<String> {
    let mut out = Vec::new();
    for item in items {
        let (first, last, suffix) = parse_name(item);
        if first.is_empty() && last.is_empty() {
            continue;
        }
        let mut state = [0i64; 6];
        let mut made = 0usize;
        loop {
            if (max_per_item > 0 && made >= max_per_item) || out.len() >= MAX_PAYLOADS {
                break;
            }
            if made > 0 && !username_advance(&mut state, first.len() as i64, last.len() as i64) {
                break;
            }
            out.push(username_emit(&state, &first, &last, &suffix));
            made += 1;
        }
    }
    out
}

/// burp.Zccf: the sorted distinct blocks of the base and the extra strings,
/// each inserted (not substituted) at every block boundary 0, bs, 2bs ... up
/// to the end of the base; boundary outer, block inner. In hex mode a block
/// is `2 * block_size` hex characters.
fn ecb_shuffles(base: &str, hex: bool, block_size: usize, extra: &[String]) -> Vec<String> {
    let bs = if hex { block_size * 2 } else { block_size };
    if bs == 0 {
        return Vec::new();
    }
    let mut blocks = std::collections::BTreeSet::new();
    for s in std::iter::once(base).chain(extra.iter().map(String::as_str)) {
        let chars: Vec<char> = s.chars().collect();
        for chunk in chars.chunks_exact(bs) {
            blocks.insert(chunk.iter().collect::<String>());
        }
    }
    let chars: Vec<char> = base.chars().collect();
    let mut out = Vec::new();
    let mut offset = 0;
    while offset <= chars.len() {
        let (head, tail): (String, String) = (
            chars[..offset].iter().collect(),
            chars[offset..].iter().collect(),
        );
        for block in &blocks {
            if out.len() >= MAX_PAYLOADS {
                return out;
            }
            out.push(format!("{head}{block}{tail}"));
        }
        offset += bs;
    }
    out
}

/// Burp's case-modification forms, in the order Burp's generator emits
/// them (burp.Zcc6, 2026.7.1): unchanged, ProperName (first letter upper,
/// rest kept), Propername (rest lower), upper, lower; a form already in the
/// item's list is skipped. Only ASCII letters change, as in Burp.
fn case_forms(
    item: &str,
    no_change: bool,
    lower: bool,
    upper: bool,
    propername: bool,
    proper_name: bool,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |v: String| {
        if !out.contains(&v) {
            out.push(v);
        }
    };
    if no_change {
        push(item.to_string());
    }
    if proper_name {
        push(proper_name_form(item, false));
    }
    if propername {
        push(proper_name_form(item, true));
    }
    if upper {
        push(item.to_ascii_uppercase());
    }
    if lower {
        push(item.to_ascii_lowercase());
    }
    out
}

impl PayloadSource {
    /// Burp's payload-type dropdown entries that WebProbe generates, in
    /// Burp's order (enum burp.Zg3a), each with its default configuration.
    pub fn defaults() -> Vec<PayloadSource> {
        vec![
            PayloadSource::SimpleList { items: Vec::new() },
            PayloadSource::RuntimeFile {
                path: String::new(),
            },
            PayloadSource::CustomIterator {
                lists: vec![Vec::new(); 8],
                separators: vec![String::new(); 8],
            },
            // Zrvh: abegiostz -> 483610572, "Case sensitive match" unticked.
            PayloadSource::CharacterSubstitution {
                items: Vec::new(),
                rules: default_substitutions(),
                case_sensitive: false,
            },
            PayloadSource::CaseModification {
                items: Vec::new(),
                no_change: true,
                lower: true,
                upper: true,
                propername: true,
                proper_name: true,
            },
            // burp.Zb: empty initial payload, stop-on-duplicate off, item 0.
            PayloadSource::RecursiveGrep {
                initial: String::new(),
                extract_index: 0,
                stop_on_duplicate: false,
            },
            // burp.Zrv8: match '*', encode '/', 2 bytes, stop at 1000, % prefix
            // and lower case on, the illegal UTF-8 / hex options off.
            PayloadSource::IllegalUnicode {
                items: Vec::new(),
                match_char: "*".into(),
                replace_char: "/".into(),
                max_bytes: 2,
                max_encodings: 1000,
                illegal_utf8: false,
                utf8_permute: false,
                illegal_hex: false,
                hex_permute: false,
                percent_prefix: true,
                lowercase: true,
            },
            // burp.Zrvo: base "A", lengths 100 to 1000 by 50.
            PayloadSource::CharacterBlocks {
                base: "A".into(),
                min_len: 100,
                max_len: 1000,
                step: 50,
            },
            // burp.Zrvd: From and To blank, Step 1, Sequential, Decimal and
            // every digit field 0 until From or To is typed.
            PayloadSource::Numbers {
                random: false,
                from: NumText::default(),
                to: NumText::default(),
                step: "1".into(),
                how_many: 0,
                base: NumberBase::Decimal,
                min_digits: 0,
                max_int_digits: 0,
                fraction_digits: 0,
                max_fraction_digits: 0,
            },
            // burp.Zrvf: From and To today, Step 1 Days, the first preset.
            PayloadSource::Dates {
                from: DateText::of(local_today()),
                to: DateText::of(local_today()),
                step: 1,
                unit: DateUnit::Days,
                preset: Some(0),
                format: DATE_CUSTOM_DEFAULT.into(),
                step_secs: None,
            },
            PayloadSource::BruteForcer {
                charset: "abcdefghijklmnopqrstuvwxyz0123456789".into(),
                min_len: 4,
                max_len: 4,
            },
            PayloadSource::NullPayloads {
                count: 10,
                indefinite: false,
            },
            // burp.Zrv_: "Base value of payload position" selected.
            PayloadSource::CharacterFrobber { base: None },
            // burp.Zxnb: base value of the position, literal, all 8 bits.
            PayloadSource::BitFlipper {
                base: None,
                hex: false,
                mask: 0xFF,
            },
            // burp.Zrv6: "Maximum payloads per item" 50.
            PayloadSource::UsernameGenerator {
                items: Vec::new(),
                max_per_item: 50,
            },
            // burp.Zhcf: ASCII hex, block size 8, base value of the position.
            PayloadSource::EcbBlockShuffler {
                base: None,
                hex: true,
                block_size: 8,
                extra: Vec::new(),
            },
            // Burp's list: "Extension-generated" sits before "Copy other payload".
            PayloadSource::Extension {
                provider: String::new(),
                payloads: Vec::new(),
            },
            PayloadSource::CopyOtherPayload { from_position: 1 },
            // Last in Burp's dropdown. Burp has no count (it generates
            // indefinitely); 100 matches the kind of run Collaborator
            // payloads are used for.
            PayloadSource::CollaboratorPayloads {
                include_location: false,
                count: 100,
            },
        ]
    }

    /// The encodings of `replace_char` (burp.Zccv.ZH), for the panel's count.
    pub fn illegal_encodings(&self) -> Vec<String> {
        let PayloadSource::IllegalUnicode {
            replace_char,
            max_bytes,
            max_encodings,
            illegal_utf8,
            utf8_permute,
            illegal_hex,
            hex_permute,
            percent_prefix,
            lowercase,
            ..
        } = self
        else {
            return Vec::new();
        };
        let Some(&c) = latin1_bytes(replace_char).first() else {
            return Vec::new();
        };
        illegal_unicode_encodings(
            c,
            *max_bytes,
            *illegal_utf8,
            *utf8_permute,
            *illegal_hex,
            *hex_permute,
            *percent_prefix,
            *lowercase,
            *max_encodings,
        )
    }

    /// burp.Zccv.Zt: every item containing the match character, with each
    /// occurrence replaced by each encoding in turn (at most `max_encodings`
    /// per item); items without the match character are skipped.
    fn illegal_unicode(&self) -> Vec<String> {
        let PayloadSource::IllegalUnicode {
            items,
            match_char,
            max_encodings,
            ..
        } = self
        else {
            return Vec::new();
        };
        let Some(m) = match_char.chars().next() else {
            return Vec::new();
        };
        let encodings = self.illegal_encodings();
        let mut out = Vec::new();
        for item in items.iter().filter(|i| i.contains(m)) {
            for e in encodings.iter().take(if *max_encodings == 0 {
                usize::MAX
            } else {
                *max_encodings
            }) {
                if out.len() >= MAX_PAYLOADS {
                    return out;
                }
                out.push(item.replace(m, e));
            }
        }
        out
    }

    /// True for types whose payloads come from the base value of the payload
    /// position when no specific string is set.
    pub fn uses_position_base(&self) -> bool {
        matches!(
            self,
            PayloadSource::BitFlipper { base: None, .. }
                | PayloadSource::EcbBlockShuffler { base: None, .. }
                | PayloadSource::CharacterFrobber { base: None }
        )
    }

    /// `generate` with `base` standing in for "base value of payload position".
    /// The bit flipper and the frobber change the bytes the request holds
    /// there, so a character outside ASCII is all of its UTF-8 bytes.
    pub fn generate_for_base(&self, position_base: &str) -> Vec<String> {
        match self {
            PayloadSource::BitFlipper {
                base: None,
                hex,
                mask,
            } => bit_flips(&byte_text::to_bytes(position_base), *hex, *mask),
            PayloadSource::EcbBlockShuffler {
                base: None,
                hex,
                block_size,
                extra,
            } => ecb_shuffles(position_base, *hex, *block_size, extra),
            PayloadSource::CharacterFrobber { base: None } => {
                frob(&byte_text::to_bytes(position_base))
            }
            other => other.generate(),
        }
    }

    /// Display strings for the payload-type dropdown, as in Burp Intruder.
    pub fn label(&self) -> &'static str {
        match self {
            PayloadSource::SimpleList { .. } => "Simple list",
            PayloadSource::RuntimeFile { .. } => "Runtime file",
            PayloadSource::Numbers { .. } => "Numbers",
            PayloadSource::BruteForcer { .. } => "Brute forcer",
            PayloadSource::Dates { .. } => "Dates",
            PayloadSource::CharacterBlocks { .. } => "Character blocks",
            PayloadSource::NullPayloads { .. } => "Null payloads",
            PayloadSource::Extension { .. } => "Extension-generated",
            PayloadSource::CaseModification { .. } => "Case modification",
            PayloadSource::CharacterFrobber { .. } => "Character frobber",
            PayloadSource::CustomIterator { .. } => "Custom iterator",
            PayloadSource::CharacterSubstitution { .. } => "Character substitution",
            PayloadSource::RecursiveGrep { .. } => "Recursive grep",
            PayloadSource::BitFlipper { .. } => "Bit flipper",
            PayloadSource::UsernameGenerator { .. } => "Username generator",
            PayloadSource::EcbBlockShuffler { .. } => "ECB block shuffler",
            PayloadSource::CopyOtherPayload { .. } => "Copy other payload",
            PayloadSource::IllegalUnicode { .. } => "Illegal Unicode",
            PayloadSource::CollaboratorPayloads { .. } => "Collaborator payloads",
        }
    }

    /// The source as a set whose payloads are made one at a time, for the
    /// types that can: brute forcer, sequential numbers, null payloads and a
    /// file. `None` for the others.
    pub fn counted(&self) -> Result<Option<Counted>, IntruderError> {
        Ok(Some(match self {
            PayloadSource::RuntimeFile { path } => {
                Counted::Lines(std::sync::Arc::new(Lines::read(path)?))
            }
            PayloadSource::Numbers {
                random: false,
                from,
                to,
                step,
                base,
                min_digits,
                max_int_digits,
                fraction_digits,
                max_fraction_digits,
                ..
            } => sequential_numbers(
                read_number(from, *base),
                read_number(to, *base),
                read_number(step, *base),
                NumberFormat {
                    base: *base,
                    min_int: *min_digits,
                    max_int: *max_int_digits,
                    min_frac: *fraction_digits,
                    max_frac: *max_fraction_digits,
                },
            ),
            PayloadSource::BruteForcer {
                charset,
                min_len,
                max_len,
            } => {
                let alphabet: std::sync::Arc<[char]> = charset.chars().collect();
                let max = (*max_len).min(MAX_BRUTE_LEN);
                if alphabet.is_empty() || max == 0 || *min_len > max {
                    Counted::Null(Some(0))
                } else {
                    Counted::Brute {
                        alphabet,
                        min: *min_len,
                        max,
                    }
                }
            }
            PayloadSource::NullPayloads { count, indefinite } => {
                Counted::Null((!indefinite).then_some(*count))
            }
            _ => return Ok(None),
        }))
    }

    /// The payloads this source produces, at most [`MAX_PAYLOADS`]. Unreadable
    /// files and empty alphabets yield an empty set; nothing here panics or
    /// blocks. An attack takes the longer sets from [`PayloadSource::counted`].
    pub fn generate(&self) -> Vec<String> {
        if let Some(counted) = self.counted().unwrap_or(Some(Counted::Null(Some(0)))) {
            return counted.iter().take(MAX_PAYLOADS).collect();
        }
        match self {
            PayloadSource::SimpleList { items } => items.clone(),
            // Worked out above.
            PayloadSource::RuntimeFile { .. }
            | PayloadSource::BruteForcer { .. }
            | PayloadSource::NullPayloads { .. } => Vec::new(),
            PayloadSource::Numbers {
                from,
                to,
                how_many,
                base,
                min_digits,
                max_int_digits,
                fraction_digits,
                max_fraction_digits,
                ..
            } => random_numbers(
                read_number(from, *base),
                read_number(to, *base),
                *how_many,
                NumberFormat {
                    base: *base,
                    min_int: *min_digits,
                    max_int: *max_int_digits,
                    min_frac: *fraction_digits,
                    max_frac: *max_fraction_digits,
                },
            ),
            PayloadSource::Dates {
                from,
                to,
                step,
                unit,
                preset,
                format,
                step_secs,
            } => {
                let (step, unit) = match step_secs {
                    Some(secs) => (((secs / 86_400).max(1)) as u32, DateUnit::Days),
                    None => (*step, *unit),
                };
                dates_payloads(from, to, step, unit, *preset, format)
            }
            PayloadSource::CharacterBlocks {
                base,
                min_len,
                max_len,
                step,
            } => character_blocks(base, *min_len, *max_len, *step),
            PayloadSource::Extension { payloads, .. } => {
                payloads.iter().take(MAX_PAYLOADS).cloned().collect()
            }
            PayloadSource::CaseModification {
                items,
                no_change,
                lower,
                upper,
                propername,
                proper_name,
            } => items
                .iter()
                .filter(|i| !i.is_empty())
                .flat_map(|i| case_forms(i, *no_change, *lower, *upper, *propername, *proper_name))
                .take(MAX_PAYLOADS)
                .collect(),
            PayloadSource::CharacterFrobber { base } => {
                frob(&latin1_bytes(base.as_deref().unwrap_or("")))
            }
            PayloadSource::CustomIterator { lists, separators } => {
                custom_iterations(lists, separators)
            }
            PayloadSource::CharacterSubstitution {
                items,
                rules,
                case_sensitive,
            } => {
                let table = substitution_table(rules, *case_sensitive);
                let mut out = Vec::new();
                for item in items.iter().filter(|i| !i.is_empty()) {
                    let room = MAX_PAYLOADS - out.len();
                    if room == 0 {
                        break;
                    }
                    out.extend(substitution_variants(item, &table, room));
                }
                out
            }
            PayloadSource::RecursiveGrep { initial, .. } => vec![initial.clone()],
            PayloadSource::BitFlipper { base, hex, mask } => {
                bit_flips(&latin1_bytes(base.as_deref().unwrap_or("")), *hex, *mask)
            }
            PayloadSource::UsernameGenerator {
                items,
                max_per_item,
            } => {
                let items: Vec<String> = items
                    .iter()
                    .filter(|i| !i.trim().is_empty())
                    .cloned()
                    .collect();
                usernames(&items, *max_per_item)
            }
            PayloadSource::EcbBlockShuffler {
                base,
                hex,
                block_size,
                extra,
            } => {
                let extra: Vec<String> = extra.iter().filter(|e| !e.is_empty()).cloned().collect();
                ecb_shuffles(base.as_deref().unwrap_or(""), *hex, *block_size, &extra)
            }
            // A placeholder: the value is copied from another position when
            // the request matrix is built (`SetSpec::Copy`).
            PayloadSource::CopyOtherPayload { .. } => vec![String::new()],
            PayloadSource::IllegalUnicode { .. } => self.illegal_unicode(),
            // Pure generation cannot mint Collaborator identifiers: callers
            // expand this source with `expand_runtime` before resolving.
            PayloadSource::CollaboratorPayloads { .. } => Vec::new(),
        }
    }

    /// How many payloads an attack takes from this source; `usize::MAX` when
    /// they go on until it is stopped or cannot be counted ([`Self::size`]
    /// tells). Cheap except for `RuntimeFile`, which has to read the file.
    pub fn len(&self) -> usize {
        match self.size() {
            Size::Of(n) => n,
            Size::Endless | Size::TooMany => usize::MAX,
        }
    }

    /// As [`PayloadSource::len`], with the two unlimited cases told apart.
    pub fn size(&self) -> Size {
        match self.counted() {
            Ok(Some(counted)) => counted.size(),
            Ok(None) => Size::Of(self.listed_len()),
            Err(_) => Size::Of(0),
        }
    }

    /// The length of a source that is generated as a list.
    fn listed_len(&self) -> usize {
        match self {
            PayloadSource::SimpleList { items } => items.len(),
            PayloadSource::RuntimeFile { .. }
            | PayloadSource::BruteForcer { .. }
            | PayloadSource::NullPayloads { .. } => 0,
            PayloadSource::Numbers { how_many, .. } => (*how_many as usize).min(MAX_PAYLOADS),
            PayloadSource::Dates { .. } => self.generate().len(),
            PayloadSource::CharacterBlocks { .. } => self.generate().len(),
            PayloadSource::Extension { payloads, .. } => payloads.len().min(MAX_PAYLOADS),
            PayloadSource::CaseModification { .. } | PayloadSource::CharacterFrobber { .. } => {
                self.generate().len()
            }
            PayloadSource::CustomIterator { lists, .. } => {
                let mut total = 1usize;
                let mut any = false;
                for l in lists {
                    let n = l.iter().filter(|s| !s.is_empty()).count();
                    if n > 0 {
                        any = true;
                        total = total.saturating_mul(n);
                    }
                }
                if any { total.min(MAX_PAYLOADS) } else { 0 }
            }
            PayloadSource::CharacterSubstitution {
                items,
                rules,
                case_sensitive,
            } => {
                let table = substitution_table(rules, *case_sensitive);
                items
                    .iter()
                    .filter(|i| !i.is_empty())
                    .map(|i| {
                        let k = substitutable(i, &table);
                        if k >= 63 {
                            usize::MAX
                        } else {
                            1usize.checked_shl(k).unwrap_or(usize::MAX)
                        }
                    })
                    .fold(0usize, |a, n| a.saturating_add(n))
                    .min(MAX_PAYLOADS)
            }
            // Unknown until the attack runs: one per response.
            PayloadSource::RecursiveGrep { .. } => 1,
            PayloadSource::BitFlipper { base, hex, mask } => {
                let n = latin1_bytes(base.as_deref().unwrap_or("")).len();
                (if *hex { n / 2 } else { n }) * mask.count_ones() as usize
            }
            PayloadSource::UsernameGenerator { .. } => self.generate().len(),
            PayloadSource::EcbBlockShuffler { .. } => self.generate().len(),
            PayloadSource::CopyOtherPayload { .. } => 1,
            PayloadSource::IllegalUnicode { .. } => self.generate().len(),
            // The intended size once expanded; `generate` itself is empty.
            PayloadSource::CollaboratorPayloads { count, .. } => (*count).min(MAX_PAYLOADS),
        }
    }

    /// Whether `generate` would return no payloads.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Burp's per-type validation before an attack starts (the `Zir2`
    /// messages of Zeu8, Zi17, Zsza, Zxfq). `position` is this set's 0-based
    /// index; `sets` the number of payload sets the attack uses.
    pub fn validate(
        &self,
        kind: AttackType,
        position: usize,
        sources: &[PayloadSource],
    ) -> Result<(), IntruderError> {
        match self {
            PayloadSource::CollaboratorPayloads { count, .. } if *count == 0 => {
                Err(IntruderError::CollaboratorCountZero)
            }
            PayloadSource::Extension { provider, .. } if provider.is_empty() => {
                Err(IntruderError::NoExtensionGenerator)
            }
            PayloadSource::BitFlipper { base, mask, hex } => {
                if kind == AttackType::BatteringRam && base.is_none() {
                    return Err(IntruderError::BitFlipperBaseUnsupported);
                }
                if *mask == 0 {
                    return Err(IntruderError::NoBitsSelected);
                }
                if let Some(b) = base {
                    let n = latin1_bytes(b).len();
                    if (if *hex { n / 2 } else { n }) == 0 {
                        return Err(IntruderError::InvalidBaseString);
                    }
                    if *hex && !b.chars().all(|c| c.is_ascii_hexdigit()) {
                        return Err(IntruderError::NonHexBase);
                    }
                }
                Ok(())
            }
            PayloadSource::EcbBlockShuffler {
                base, block_size, ..
            } => {
                if *block_size == 0 {
                    return Err(IntruderError::InvalidBlockSize);
                }
                if base.as_deref() == Some("") {
                    return Err(IntruderError::InvalidBase);
                }
                if kind == AttackType::BatteringRam {
                    return Err(IntruderError::BatteringRamUnsupported);
                }
                Ok(())
            }
            PayloadSource::UsernameGenerator { items, .. }
                if items.iter().all(|i| i.trim().is_empty()) =>
            {
                Err(IntruderError::NoListItems)
            }
            PayloadSource::CopyOtherPayload { from_position } => {
                if !matches!(kind, AttackType::Pitchfork | AttackType::ClusterBomb) {
                    return Err(IntruderError::CopyPayloadWrongAttack);
                }
                if *from_position < 1 || *from_position > sources.len() {
                    return Err(IntruderError::CopyPayloadInvalidPosition);
                }
                if from_position - 1 == position {
                    return Err(IntruderError::CopyPayloadSamePosition);
                }
                if matches!(
                    sources[from_position - 1],
                    PayloadSource::CopyOtherPayload { .. }
                ) {
                    return Err(IntruderError::CopyPayloadDependent);
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

/// The desktop asks before an attack sends more requests than this (N-04
/// guard). Longer sets are not listed in memory but counted.
pub const REQUEST_LIMIT: usize = 100_000;

// ---------- attack plan: sets resolved against the template ----------

/// One payload set as the request matrix consumes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetSpec {
    /// The same list for whichever position the set feeds.
    List(Vec<String>),
    /// A set too long to list: its payloads are made as they are sent.
    Counted(Counted),
    /// Sniper with a base-value generator: one list per position, generated
    /// from that position's base value (Burp re-runs the generator).
    PerPosition(Vec<Vec<String>>),
    /// Copy other payload: the value of position `src` (0-based). `processed`
    /// is set when a payload processor runs on the copy: entry `k` is the
    /// processed form of entry `k` of the source list, so the copy keeps its
    /// own value while the source keeps its own. `None` copies the source
    /// value as it is placed.
    Copy {
        src: usize,
        processed: Option<Vec<String>>,
    },
    /// Recursive grep: driven by responses (see `RecursiveWalk`).
    Recursive {
        initial: String,
        extract_index: usize,
        stop_on_duplicate: bool,
    },
}

impl SetSpec {
    /// How many payloads it has for `position`; `None` when that is not its
    /// own (a copy, or recursive grep).
    pub fn size(&self, position: usize) -> Option<Size> {
        match self {
            SetSpec::List(l) => Some(Size::Of(l.len())),
            SetSpec::Counted(c) => Some(c.size()),
            SetSpec::PerPosition(v) => v.get(position).map(|l| Size::Of(l.len())),
            SetSpec::Copy { .. } | SetSpec::Recursive { .. } => None,
        }
    }

    /// Payload `i` for `position`.
    fn value(&self, position: usize, i: usize) -> Option<Cow<'_, str>> {
        let of = |l: &'_ [String]| l.get(i).cloned().map(Cow::Owned);
        match self {
            SetSpec::List(l) => l.get(i).map(|v| Cow::Borrowed(v.as_str())),
            SetSpec::PerPosition(v) => of(v.get(position)?),
            SetSpec::Counted(c) => c.get(i).map(Cow::Owned),
            SetSpec::Copy { .. } | SetSpec::Recursive { .. } => None,
        }
    }

    fn is_empty(&self) -> bool {
        match self {
            SetSpec::PerPosition(v) => v.iter().all(Vec::is_empty),
            other => other.size(0) == Some(Size::Of(0)),
        }
    }

    /// Null payloads, which can repeat a request that marks no position.
    fn repeats_the_request(&self) -> bool {
        match self {
            SetSpec::List(l) => l.iter().all(String::is_empty),
            SetSpec::Counted(c) => matches!(c, Counted::Null(_)),
            _ => false,
        }
    }

    /// The set as a list, for what works on whole lists (processing rules and
    /// extensions): at most [`MAX_PAYLOADS`], refused beyond.
    pub fn make_list(&mut self) -> Result<(), RuleError> {
        if let SetSpec::Counted(counted) = self {
            if !matches!(counted.size(), Size::Of(n) if n <= MAX_PAYLOADS) {
                return Err(RuleError(format!(
                    "processing rules and extensions run on at most {MAX_PAYLOADS} payloads"
                )));
            }
            *self = SetSpec::List(counted.iter().collect());
        }
        Ok(())
    }
}

/// Expand the runtime-minted sources (Collaborator payloads) in `sources`
/// into concrete lists: `mint` draws `count` unique `(identifier,
/// full_address)` pairs from the Collaborator pool (the scanner's
/// `shared.oob` pool on the desktop). With `include_location` the payload is
/// the full server address, otherwise only the identifier (Burp's "Include
/// Collaborator server location" checkbox). Every other source passes
/// through unchanged.
pub fn expand_runtime(
    sources: &[PayloadSource],
    mint: &dyn Fn(usize) -> Result<Vec<(String, String)>, String>,
) -> Result<Vec<PayloadSource>, IntruderError> {
    let mut out = Vec::with_capacity(sources.len());
    for source in sources {
        out.push(match source {
            PayloadSource::CollaboratorPayloads {
                include_location,
                count,
            } => {
                let drawn = mint(*count).map_err(IntruderError::Mint)?;
                if drawn.len() < *count {
                    return Err(IntruderError::CollaboratorShort {
                        drawn: drawn.len(),
                        count: *count,
                    });
                }
                let items = drawn
                    .into_iter()
                    .map(|(id, addr)| if *include_location { addr } else { id })
                    .collect();
                PayloadSource::SimpleList { items }
            }
            other => other.clone(),
        });
    }
    Ok(out)
}

/// Turn the payload sources into the sets the attack consumes, applying
/// Burp's per-type validation. `sources` is one per payload set; only the
/// first `kind.sets_needed(positions)` are used.
pub fn resolve_specs(
    template: &Template,
    kind: AttackType,
    sources: &[PayloadSource],
) -> Result<Vec<SetSpec>, IntruderError> {
    let n = template.positions();
    // Without a position null payloads still repeat the request.
    let needed = kind.sets_needed(n).max(1).min(sources.len());
    let used = &sources[..needed];
    // An unexpanded Collaborator source would resolve to an empty set and
    // the attack would silently send nothing: refuse instead of relying on
    // every caller remembering `expand_runtime` first.
    if used
        .iter()
        .any(|s| matches!(s, PayloadSource::CollaboratorPayloads { .. }))
    {
        return Err(IntruderError::CollaboratorNotMinted);
    }
    let mut out = Vec::with_capacity(needed);
    for (i, source) in used.iter().enumerate() {
        source.validate(kind, i, used)?;
        out.push(match source {
            PayloadSource::CopyOtherPayload { from_position } => SetSpec::Copy {
                src: from_position - 1,
                processed: None,
            },
            PayloadSource::RecursiveGrep {
                initial,
                extract_index,
                stop_on_duplicate,
            } => SetSpec::Recursive {
                initial: initial.clone(),
                extract_index: *extract_index,
                stop_on_duplicate: *stop_on_duplicate,
            },
            s if s.uses_position_base() => match kind {
                AttackType::Sniper => SetSpec::PerPosition(
                    template
                        .position_values()
                        .iter()
                        .map(|b| s.generate_for_base(b))
                        .collect(),
                ),
                _ => SetSpec::List(
                    s.generate_for_base(
                        template
                            .position_values()
                            .get(i)
                            .map(String::as_str)
                            .unwrap_or(""),
                    ),
                ),
            },
            s => match s.counted()? {
                Some(c) if !matches!(c.size(), Size::Of(n) if n <= REQUEST_LIMIT) => {
                    SetSpec::Counted(c)
                }
                Some(c) => SetSpec::List(c.iter().collect()),
                None => SetSpec::List(s.generate()),
            },
        });
    }
    if out
        .iter()
        .filter(|s| matches!(s, SetSpec::Recursive { .. }))
        .count()
        > 1
    {
        return Err(IntruderError::MultipleRecursive);
    }
    if kind == AttackType::ClusterBomb && out.iter().any(|s| matches!(s, SetSpec::Recursive { .. }))
    {
        return Err(IntruderError::RecursiveNeedsOtherAttack);
    }
    Ok(out)
}

/// The request count for resolved sets: `None` when it overflows, has no end
/// or depends on responses (recursive grep); `attack_size` tells which.
pub fn count_specs(kind: AttackType, positions: usize, specs: &[SetSpec]) -> Option<usize> {
    match attack_size(kind, positions, specs)? {
        Size::Of(n) => Some(n),
        Size::Endless | Size::TooMany => None,
    }
}

/// An attack's payload sets placed as its type says. Only the sets are in
/// memory: [`Matrix::attack`] makes request `i`.
#[derive(Debug, Clone)]
pub struct Matrix {
    template: Template,
    kind: AttackType,
    specs: Vec<SetSpec>,
    size: Size,
}

/// How many requests resolved sets make. `None` with a recursive-grep set,
/// whose payloads come from the responses. A copy neither multiplies a
/// Cluster bomb nor ends a Pitchfork.
fn attack_size(kind: AttackType, positions: usize, specs: &[SetSpec]) -> Option<Size> {
    if specs.iter().any(|s| matches!(s, SetSpec::Recursive { .. })) {
        return None;
    }
    if positions > 0
        && kind == AttackType::Sniper
        && let spec @ SetSpec::PerPosition(_) = specs.first()?
    {
        return Some(
            (0..positions)
                .filter_map(|p| spec.size(p))
                .fold(Size::Of(0), |a, b| join(a, b, usize::checked_add)),
        );
    }
    let used = specs.iter().take(kind.sets_needed(positions).max(1));
    size_of_sets(
        kind,
        positions,
        used.enumerate().filter_map(|(i, s)| s.size(i)),
    )
}

/// How many requests sets of these sizes make.
fn size_of_sets(
    kind: AttackType,
    positions: usize,
    mut sizes: impl Iterator<Item = Size>,
) -> Option<Size> {
    match kind {
        // Without a position the request itself is sent for each payload.
        _ if positions == 0 => sizes.next(),
        AttackType::Sniper => Some(join(Size::Of(positions), sizes.next()?, usize::checked_mul)),
        AttackType::BatteringRam => sizes.next(),
        // The shortest set ends it.
        AttackType::Pitchfork => sizes.reduce(|a, b| match (a, b) {
            (Size::Of(a), Size::Of(b)) => Size::Of(a.min(b)),
            (Size::Of(n), _) | (_, Size::Of(n)) => Size::Of(n),
            (Size::TooMany, _) | (_, Size::TooMany) => Size::TooMany,
            _ => Size::Endless,
        }),
        AttackType::ClusterBomb => {
            Some(sizes.fold(Size::Of(1), |a, b| join(a, b, usize::checked_mul)))
        }
    }
}

fn join(a: Size, b: Size, f: fn(usize, usize) -> Option<usize>) -> Size {
    match (a, b) {
        (Size::Of(a), Size::Of(b)) => f(a, b).map_or(Size::TooMany, Size::Of),
        (Size::TooMany, _) | (_, Size::TooMany) => Size::TooMany,
        _ => Size::Endless,
    }
}

impl Matrix {
    /// Checks that the attack can run: enough sets, none of them empty, and a
    /// marked position. Null payloads need no position, they repeat the
    /// request.
    pub fn new(
        template: &Template,
        kind: AttackType,
        specs: &[SetSpec],
    ) -> Result<Self, IntruderError> {
        let n = template.positions();
        if n == 0 && !specs.first().is_some_and(SetSpec::repeats_the_request) {
            return Err(IntruderError::NoPositions);
        }
        let needed = kind.sets_needed(n).max(1);
        if specs.len() < needed {
            return Err(IntruderError::TooFewSets {
                attack: kind.label(),
                needed,
                positions: n,
                got: specs.len(),
            });
        }
        let specs = &specs[..needed];
        let size = attack_size(kind, n, specs).ok_or(IntruderError::RecursiveAtRuntime)?;
        if let Some(i) = specs.iter().position(SetSpec::is_empty) {
            return Err(IntruderError::EmptySet(i + 1));
        }
        if size == Size::TooMany {
            return Err(IntruderError::TooLargeToCount);
        }
        Ok(Matrix {
            template: template.clone(),
            kind,
            specs: specs.to_vec(),
            size,
        })
    }

    /// How many requests; `None` when they go on until the attack is stopped.
    pub fn total(&self) -> Option<usize> {
        match self.size {
            Size::Of(n) => Some(n),
            _ => None,
        }
    }

    /// Request `i`; `None` past the end.
    pub fn attack(&self, mut i: usize) -> Option<Attack> {
        if self.total().is_some_and(|n| i >= n) {
            return None;
        }
        let n = self.template.positions();
        let mut values: Vec<Option<Cow<'_, str>>> = vec![None; n];
        // Which payload of its set each position uses.
        let mut index = vec![i; n];
        match self.kind {
            _ if n == 0 => {}
            AttackType::Sniper => {
                let spec = &self.specs[0];
                for (position, value) in values.iter_mut().enumerate() {
                    match spec.size(position)? {
                        Size::Of(len) if i >= len => i -= len,
                        _ => {
                            *value = Some(spec.value(position, i)?);
                            break;
                        }
                    }
                }
            }
            AttackType::BatteringRam => {
                let value = self.specs[0].value(0, i)?;
                values.fill(Some(value));
            }
            AttackType::Pitchfork | AttackType::ClusterBomb => {
                if self.kind == AttackType::ClusterBomb {
                    // Position 1 fastest: Burp sends all of set 1 for each
                    // payload of set 2, and so on.
                    for (position, spec) in self.specs.iter().enumerate() {
                        index[position] = i;
                        match spec.size(position) {
                            Some(Size::Of(len)) => {
                                index[position] = i % len;
                                i /= len;
                            }
                            Some(_) => i = 0,
                            None => {}
                        }
                    }
                }
                for (position, spec) in self.specs.iter().enumerate() {
                    values[position] = spec.value(position, index[position]);
                }
                copy_values(&mut values, &self.specs, |src| index[src]);
            }
        }
        let values: Vec<Option<&str>> = values.iter().map(Option::as_deref).collect();
        Some(attack(&self.template, &values))
    }

    pub fn iter(&self) -> impl Iterator<Item = Attack> + '_ {
        (0..).map_while(|i| self.attack(i))
    }
}

/// Fill the copy positions from their source position. `at(src)` is the index
/// of the payload the source uses in this request, which picks the processed
/// value of a copy that has some.
fn copy_values<'a>(
    values: &mut [Option<Cow<'a, str>>],
    specs: &'a [SetSpec],
    at: impl Fn(usize) -> usize,
) {
    for (i, spec) in specs.iter().enumerate().take(values.len()) {
        if let SetSpec::Copy { src, processed } = spec {
            values[i] = match processed {
                Some(list) => list.get(at(*src)).map(|v| Cow::Borrowed(v.as_str())),
                None => values.get(*src).cloned().flatten(),
            };
        }
    }
}

/// `requests` over resolved sets. Recursive sets are rejected here: they are
/// walked by `RecursiveWalk` instead.
pub fn requests_specs(
    template: &Template,
    kind: AttackType,
    specs: &[SetSpec],
    limit: usize,
) -> Result<Vec<Attack>, IntruderError> {
    let matrix = Matrix::new(template, kind, specs)?;
    let total = matrix.total().ok_or(IntruderError::TooLargeToCount)?;
    if total > limit {
        return Err(IntruderError::OverLimit {
            attack: kind.label(),
            total,
            limit,
        });
    }
    Ok(matrix.iter().collect())
}

/// Why a set's processing rules cannot run (#891): the message names the
/// set and the rule.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct RuleError(pub String);

/// A payload processor failed on a recursive-grep payload (its text).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct PayloadProcessError(pub String);

/// Recursive grep (burp.Zccc / burp.Zwi0): the attack is walked one request
/// at a time, each payload of the recursive set being the Grep - Extract
/// value of the previous response. Sniper walks each position in turn
/// (restarting from the initial payload), Battering ram puts the value in
/// every position, Pitchfork pairs it with the other sets in lock step.
#[derive(Debug, Clone)]
pub struct RecursiveWalk {
    kind: AttackType,
    /// Shared and never changed by the walk, so cloning a walk (the
    /// processor path probes a copy per request, #708 item 6) copies a
    /// pointer, not every set's payload list.
    specs: std::sync::Arc<[SetSpec]>,
    rec: usize,
    /// The walk's strings are shared too: an extracted value or a payload
    /// can be large, and a probe copy should not copy it (#1110 review).
    initial: std::sync::Arc<str>,
    extract_index: usize,
    stop_on_duplicate: bool,
    position: usize,
    step: usize,
    next: Option<std::sync::Arc<str>>,
    previous: Option<std::sync::Arc<str>>,
}

impl RecursiveWalk {
    /// `None` when the specs contain no recursive set.
    pub fn new(kind: AttackType, specs: &[SetSpec]) -> Option<Self> {
        let rec = specs
            .iter()
            .position(|s| matches!(s, SetSpec::Recursive { .. }))?;
        let SetSpec::Recursive {
            initial,
            extract_index,
            stop_on_duplicate,
        } = specs[rec].clone()
        else {
            return None;
        };
        let initial: std::sync::Arc<str> = initial.into();
        Some(Self {
            kind,
            specs: specs.into(),
            rec,
            next: Some(initial.clone()),
            initial,
            extract_index,
            stop_on_duplicate,
            position: 0,
            step: 0,
            previous: None,
        })
    }

    /// The next request, or `None` when the attack is over.
    pub fn next_attack(&mut self, template: &Template) -> Option<Attack> {
        self.next_attack_with(template, &mut |p, _| Ok(p.to_string()))
            .unwrap_or(None)
    }

    /// [`RecursiveWalk::next_attack`] with a payload processor: `process`
    /// gets the payload the walk made and the position whose base value
    /// belongs to it, and returns the payload to send. An `Err` ends the
    /// attack for the caller to report; the walk is then not advanced. The
    /// walk keeps the unprocessed payload for its stop-on-duplicate check.
    pub fn next_attack_with(
        &mut self,
        template: &Template,
        process: &mut dyn FnMut(&str, usize) -> Result<String, PayloadProcessError>,
    ) -> Result<Option<Attack>, PayloadProcessError> {
        let n = template.positions();
        if n == 0 {
            return Ok(None);
        }
        loop {
            let current = self.next.clone();
            let stop = match &current {
                None => true,
                Some(c) => self.stop_on_duplicate && self.previous.as_ref() == Some(c),
            };
            if stop {
                // Sniper moves on to the next position and restarts the walk.
                if self.kind == AttackType::Sniper && self.position + 1 < n {
                    self.position += 1;
                    self.next = Some(self.initial.clone());
                    self.previous = None;
                    continue;
                }
                return Ok(None);
            }
            let Some(payload) = current else {
                return Ok(None);
            };
            let base_position = match self.kind {
                AttackType::Sniper => self.position,
                AttackType::BatteringRam => 0,
                _ => self.rec,
            };
            // A list beside the recursive set has run out: the attack is
            // over, and the processor is not shown a payload that would
            // never be sent (#708 item 3).
            if !matches!(self.kind, AttackType::Sniper | AttackType::BatteringRam)
                && self
                    .specs
                    .iter()
                    .enumerate()
                    .take(n)
                    .any(|(j, spec)| spec.size(j).is_some() && spec.value(j, self.step).is_none())
            {
                return Ok(None);
            }
            let sent = process(&payload[..], base_position)?;
            let sent = Cow::Borrowed(sent.as_str());
            let mut values: Vec<Option<Cow<'_, str>>> = vec![None; n];
            match self.kind {
                AttackType::Sniper => values[self.position] = Some(sent),
                AttackType::BatteringRam => values.fill(Some(sent)),
                _ => {
                    for (j, spec) in self.specs.iter().enumerate().take(n) {
                        values[j] = if j == self.rec {
                            Some(sent.clone())
                        } else {
                            spec.value(j, self.step)
                        };
                    }
                    copy_values(&mut values, &self.specs, |_| self.step);
                }
            }
            let values: Vec<Option<&str>> = values.iter().map(Option::as_deref).collect();
            let out = attack(template, &values);
            self.previous = Some(payload);
            self.next = None;
            self.step += 1;
            return Ok(Some(out));
        }
    }

    /// Feed the Grep - Extract results of the response to the last request.
    /// A missing item or no match ends the walk (Burp's `Zwi0.Zb` stores null).
    pub fn feed(&mut self, extracts: &[Option<String>]) {
        self.next = extracts
            .get(self.extract_index)
            .and_then(|v| v.as_deref())
            .map(std::sync::Arc::from);
    }
}

/// `generate` for every source, in order — the payload sets an attack consumes.
pub fn resolve_sets(sources: &[PayloadSource]) -> Vec<Vec<String>> {
    sources.iter().map(PayloadSource::generate).collect()
}

/// A calendar date as "YYYY-MM-DD". Older projects stored Unix seconds.
#[derive(Debug, Clone, PartialEq, Eq, Default, Hash)]
pub struct DateText(pub String);

impl DateText {
    pub fn of(date: time::Date) -> Self {
        DateText(format!(
            "{:04}-{:02}-{:02}",
            date.year(),
            u8::from(date.month()),
            date.day()
        ))
    }

    pub fn date(&self) -> Option<time::Date> {
        let mut it = self.0.trim().splitn(3, '-');
        let y: i32 = it.next()?.parse().ok()?;
        let m: u8 = it.next()?.parse().ok()?;
        let d: u8 = it.next()?.parse().ok()?;
        let month = time::Month::try_from(m).ok()?;
        time::Date::from_calendar_date(y, month, d.min(month.length(y))).ok()
    }
}

impl serde::Serialize for DateText {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> serde::Deserialize<'de> for DateText {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(serde::Deserialize)]
        #[serde(untagged)]
        enum Any {
            Secs(u64),
            Text(String),
        }
        Ok(match Any::deserialize(d)? {
            Any::Secs(s) => DateText::of(
                time::OffsetDateTime::from_unix_timestamp(s.min(253_402_300_799) as i64)
                    .map(|t| t.date())
                    .unwrap_or(time::Date::MIN),
            ),
            Any::Text(t) => DateText(t),
        })
    }
}

/// Burp's step units (Days, Weeks, Months, Years).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize, Hash,
)]
pub enum DateUnit {
    #[default]
    Days,
    Weeks,
    Months,
    Years,
}

impl DateUnit {
    pub const ALL: [DateUnit; 4] = [
        DateUnit::Days,
        DateUnit::Weeks,
        DateUnit::Months,
        DateUnit::Years,
    ];

    pub fn label(self) -> &'static str {
        match self {
            DateUnit::Days => "Days",
            DateUnit::Weeks => "Weeks",
            DateUnit::Months => "Months",
            DateUnit::Years => "Years",
        }
    }
}

/// Burp's six preset date formats (burp.Ze78, en_US): SHORT, MEDIUM and
/// LONG localized dates, then three fixed patterns.
pub const DATE_PRESETS: [&str; 6] = [
    "M/d/yy",
    "MMM d, y",
    "MMMM d, y",
    "E d/M/y",
    "MM/yy",
    "MM/yyyy",
];

/// The custom format Burp's panel starts with.
pub const DATE_CUSTOM_DEFAULT: &str = "E dd.MM.yyyy";

fn one_usize() -> usize {
    1
}

/// Burp's frobber over its byte view of `base`: one payload per byte, that
/// byte raised by one and wrapped, as Java's byte++ does.
fn frob(bytes: &[u8]) -> Vec<String> {
    (0..bytes.len().min(MAX_PAYLOADS))
        .map(|i| {
            let mut v = bytes.to_vec();
            v[i] = v[i].wrapping_add(1);
            byte_text::from_bytes(&v)
        })
        .collect()
}

/// Burp's character blocks: the base bytes repeated and cut to each length.
fn character_blocks(base: &str, min_len: usize, max_len: usize, step: usize) -> Vec<String> {
    let bytes = latin1_bytes(base);
    let max_len = max_len.min(MAX_GENERATED_LEN);
    if bytes.is_empty() || step == 0 || min_len > max_len {
        return Vec::new();
    }
    let mut budget = MAX_BLOCKS_BYTES;
    (min_len..=max_len)
        .step_by(step)
        .take(MAX_PAYLOADS)
        .take_while(|len| {
            let fits = *len <= budget;
            budget = budget.saturating_sub(*len);
            fits
        })
        .map(|len| {
            byte_text::from_bytes(&bytes.iter().copied().cycle().take(len).collect::<Vec<u8>>())
        })
        .collect()
}

fn one_step() -> u32 {
    1
}

/// Older projects held a strftime subset; turn it into the same java.time
/// pattern. A pattern without % codes is read as it is.
fn legacy_date_format<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let text = <String as serde::Deserialize>::deserialize(d)?;
    if !text.contains('%') {
        return Ok(text);
    }
    let mut out = String::new();
    let mut literal = String::new();
    let flush = |out: &mut String, literal: &mut String| {
        if !literal.is_empty() {
            out.push('\'');
            out.push_str(&literal.replace('\'', "''"));
            out.push('\'');
            literal.clear();
        }
    };
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        let code = if c == '%' { chars.next() } else { None };
        let field = match code {
            Some('Y') => "yyyy",
            Some('m') => "MM",
            Some('d') => "dd",
            Some('H') => "HH",
            Some('M') => "mm",
            Some('S') => "ss",
            Some(other) => {
                if other != '%' {
                    literal.push('%');
                }
                literal.push(other);
                continue;
            }
            None if c == '%' => {
                literal.push('%');
                continue;
            }
            None => {
                if c.is_ascii_alphabetic() || c == '\'' {
                    literal.push(c);
                } else {
                    flush(&mut out, &mut literal);
                    out.push(c);
                }
                continue;
            }
        };
        flush(&mut out, &mut literal);
        out.push_str(field);
    }
    flush(&mut out, &mut literal);
    Ok(out)
}

/// The offset the zone fields (X, Z, O, z) are written for. Burp uses the
/// system zone; WebProbe carries no time-zone data and writes UTC.
fn local_offset() -> time::UtcOffset {
    time::UtcOffset::UTC
}

/// Today in the local zone, for a new Dates set (Burp fills in today).
pub fn local_today() -> time::Date {
    time::OffsetDateTime::now_utc()
        .to_offset(local_offset())
        .date()
}

const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];
const DAYS: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];

/// java.time.format.DateTimeFormatter.ofPattern(pattern) in en_US, applied
/// to a local date-time at `offset`. None for a pattern Java refuses.
/// Zone names need a time-zone database WebProbe does not carry, so z and
/// V write the offset as GMT+hh:mm.
pub fn java_date_format(
    pattern: &str,
    at: time::PrimitiveDateTime,
    offset: time::UtcOffset,
) -> Option<String> {
    let date = at.date();
    let (year, month, day) = (date.year(), u8::from(date.month()), date.day());
    let sun0 = date.weekday().number_days_from_sunday() as i64;
    let hour = at.hour();
    let pad = |v: i64, n: usize| {
        if v < 0 {
            format!("-{:0>n$}", -v)
        } else {
            format!("{v:0>n$}")
        }
    };
    // Week-based year and week (US: weeks start Sunday, week 1 holds 1 Jan).
    // A week that runs past the last date the calendar holds ends in the
    // next year.
    let week_start = date.checked_sub(time::Duration::days(sun0))?;
    let week_end = week_start.checked_add(time::Duration::days(6));
    let (wb_year, wb_week) = if week_end.is_none_or(|end| end.year() > year) {
        (year + 1, 1)
    } else {
        let jan1 = time::Date::from_calendar_date(year, time::Month::January, 1).ok()?;
        let off = jan1.weekday().number_days_from_sunday() as i64;
        (year, (date.ordinal() as i64 - 1 + off) / 7 + 1)
    };
    let first = date.replace_day(1).ok()?;
    let week_of_month = (day as i64 - 1 + first.weekday().number_days_from_sunday() as i64) / 7 + 1;
    let secs = offset.whole_seconds();
    let (oh, om) = (
        (secs.abs() / 3600) as i64,
        ((secs.abs() % 3600) / 60) as i64,
    );
    let sign = if secs < 0 { '-' } else { '+' };
    let nano = at.nanosecond() as i64;
    let year_text = |y: i64, n: usize| match n {
        2 => format!("{:02}", y.rem_euclid(100)),
        1 => y.to_string(),
        _ => pad(y, n),
    };
    let mut out = String::new();
    let chars: Vec<char> = pattern.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\'' {
            // 'literal', '' is one quote.
            if chars.get(i + 1) == Some(&'\'') {
                out.push('\'');
                i += 2;
                continue;
            }
            let mut j = i + 1;
            loop {
                match chars.get(j) {
                    None => return None,
                    Some('\'') if chars.get(j + 1) == Some(&'\'') => {
                        out.push('\'');
                        j += 2;
                    }
                    Some('\'') => break,
                    Some(&ch) => {
                        out.push(ch);
                        j += 1;
                    }
                }
            }
            i = j + 1;
            continue;
        }
        if matches!(c, '{' | '}' | '#') {
            return None;
        }
        if c == '[' || c == ']' {
            i += 1;
            continue;
        }
        if !c.is_ascii_alphabetic() {
            out.push(c);
            i += 1;
            continue;
        }
        let mut n = 1;
        while chars.get(i + n) == Some(&c) {
            n += 1;
        }
        i += n;
        let m = month as usize;
        let text = match (c, n) {
            ('G', 1..=3) => "AD".to_string(),
            ('G', 4) => "Anno Domini".into(),
            ('G', 5) => "A".into(),
            ('y' | 'u', _) => year_text(year as i64, n),
            ('Y', _) => year_text(wb_year as i64, n),
            ('M' | 'L', 1) => month.to_string(),
            ('M' | 'L', 2) => pad(month as i64, 2),
            ('M' | 'L', 3) => MONTHS[m - 1][..3].to_string(),
            ('M' | 'L', 4) => MONTHS[m - 1].to_string(),
            ('M' | 'L', 5) => MONTHS[m - 1][..1].to_string(),
            ('d', 1..=2) => pad(day as i64, n),
            ('D', 1..=3) => pad(date.ordinal() as i64, n),
            ('Q' | 'q', 1..=2) => pad((m as i64 - 1) / 3 + 1, n),
            ('Q' | 'q', 3) => format!("Q{}", (m - 1) / 3 + 1),
            ('Q' | 'q', 4) => ["1st", "2nd", "3rd", "4th"][(m - 1) / 3].to_string() + " quarter",
            ('Q' | 'q', 5) => ((m - 1) / 3 + 1).to_string(),
            ('E', 1..=3) | ('e' | 'c', 3) => DAYS[sun0 as usize][..3].to_string(),
            ('E' | 'e' | 'c', 4) => DAYS[sun0 as usize].to_string(),
            ('E' | 'e' | 'c', 5) => DAYS[sun0 as usize][..1].to_string(),
            ('e', 1..=2) => pad(sun0 + 1, n),
            ('c', 1) => (sun0 + 1).to_string(),
            ('w', 1..=2) => pad(wb_week, n),
            ('W', 1) => week_of_month.to_string(),
            ('F', 1) => ((day as i64 - 1) / 7 + 1).to_string(),
            ('a', 1) => if hour < 12 { "AM" } else { "PM" }.to_string(),
            ('h', 1..=2) => pad(
                if hour.is_multiple_of(12) {
                    12
                } else {
                    hour as i64 % 12
                },
                n,
            ),
            ('K', 1..=2) => pad(hour as i64 % 12, n),
            ('k', 1..=2) => pad(if hour == 0 { 24 } else { hour as i64 }, n),
            ('H', 1..=2) => pad(hour as i64, n),
            ('m', 1..=2) => pad(at.minute() as i64, n),
            ('s', 1..=2) => pad(at.second() as i64, n),
            ('S', 1..=9) => format!("{nano:09}")[..n].to_string(),
            ('n', _) => pad(nano, n),
            ('A', _) => pad(
                ((hour as i64 * 60 + at.minute() as i64) * 60 + at.second() as i64) * 1000
                    + nano / 1_000_000,
                n,
            ),
            ('N', _) => pad(
                ((hour as i64 * 60 + at.minute() as i64) * 60 + at.second() as i64) * 1_000_000_000
                    + nano,
                n,
            ),
            ('X', 1..=5) if secs == 0 => "Z".into(),
            ('X' | 'x', 1) => {
                if om == 0 {
                    format!("{sign}{oh:02}")
                } else {
                    format!("{sign}{oh:02}{om:02}")
                }
            }
            ('X' | 'x', 2 | 4) | ('Z', 1..=3) => format!("{sign}{oh:02}{om:02}"),
            ('X' | 'x', 3 | 5) => format!("{sign}{oh:02}:{om:02}"),
            ('Z', 5) if secs == 0 => "Z".into(),
            ('Z', 5) => format!("{sign}{oh:02}:{om:02}"),
            ('O' | 'Z', 4) | ('z', 4) | ('V', 2) if secs == 0 => "GMT".into(),
            ('O', 1) if secs == 0 => "GMT".into(),
            ('O', 1) => {
                if om == 0 {
                    format!("GMT{sign}{oh}")
                } else {
                    format!("GMT{sign}{oh}:{om:02}")
                }
            }
            ('O' | 'Z', 4) | ('z', 1..=4) | ('V', 2) => format!("GMT{sign}{oh:02}:{om:02}"),
            _ => return None,
        };
        out.push_str(&text);
    }
    Some(out)
}

/// One step of Burp's date run (ZonedDateTime.plus): months and years keep
/// the day where the month allows it, as java.time does.
fn date_plus(date: time::Date, step: u32, unit: DateUnit) -> Option<time::Date> {
    let add_months = |date: time::Date, months: i64| {
        let total = date.year() as i64 * 12 + u8::from(date.month()) as i64 - 1 + months;
        let (y, m) = (
            total.div_euclid(12) as i32,
            (total.rem_euclid(12) + 1) as u8,
        );
        let month = time::Month::try_from(m).ok()?;
        time::Date::from_calendar_date(y, month, date.day().min(month.length(y))).ok()
    };
    match unit {
        DateUnit::Days => date.checked_add(time::Duration::days(step as i64)),
        DateUnit::Weeks => date.checked_add(time::Duration::weeks(step as i64)),
        DateUnit::Months => add_months(date, step as i64),
        DateUnit::Years => add_months(date, step as i64 * 12),
    }
}

fn dates_payloads(
    from: &DateText,
    to: &DateText,
    step: u32,
    unit: DateUnit,
    preset: Option<u8>,
    format: &str,
) -> Vec<String> {
    let pattern = match preset {
        Some(p) => DATE_PRESETS
            .get(p as usize)
            .copied()
            .unwrap_or(DATE_PRESETS[0]),
        None => format,
    };
    let (Some(mut date), Some(last)) = (from.date(), to.date()) else {
        return Vec::new();
    };
    let offset = local_offset();
    let mut out = Vec::new();
    // Burp's From is midnight and its To noon, so the To day is included.
    while step > 0 && date <= last && out.len() < MAX_PAYLOADS {
        match java_date_format(
            pattern,
            time::PrimitiveDateTime::new(date, time::Time::MIDNIGHT),
            offset,
        ) {
            Some(text) => out.push(text),
            None => return Vec::new(),
        }
        match date_plus(date, step, unit) {
            Some(next) => date = next,
            None => break,
        }
    }
    out
}

// ---------- payload processing (C-04) ----------

/// The platforms of Burp's constructed-string encodings, in its list order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, Hash)]
pub enum Platform {
    JavaScript,
    SqlServer,
    Oracle,
    MySql,
}

impl Platform {
    pub const ALL: [Platform; 4] = [
        Platform::JavaScript,
        Platform::SqlServer,
        Platform::Oracle,
        Platform::MySql,
    ];

    /// The name in Burp's "Convert to ... constructed string" items.
    pub fn label(self) -> &'static str {
        match self {
            Platform::JavaScript => "JavaScript",
            Platform::SqlServer => "Microsoft SQL Server",
            Platform::Oracle => "Oracle",
            Platform::MySql => "MySQL",
        }
    }
}

/// `s` rebuilt from its decimal character codes for `platform`, as Burp
/// writes it (captured 2026-12-09, Burp 2026.7.3):
/// `String.fromCharCode(97,98,99)`, `char(97)+char(98)+char(99)`,
/// `chr(97)||chr(98)||chr(99)`, `concat(char(97),char(98),char(99))`.
/// One code per byte of Burp's Latin-1 view of the payload (Burp's encoders
/// work on bytes). An empty payload stays empty.
pub fn constructed_string(platform: Platform, s: &str) -> String {
    if s.is_empty() {
        return String::new();
    }
    let codes: Vec<u32> = burp_bytes(s).into_iter().map(u32::from).collect();
    let each = |f: &dyn Fn(u32) -> String, sep: &str| {
        codes.iter().map(|c| f(*c)).collect::<Vec<_>>().join(sep)
    };
    match platform {
        Platform::JavaScript => format!("String.fromCharCode({})", each(&|c| c.to_string(), ",")),
        Platform::SqlServer => each(&|c| format!("char({c})"), "+"),
        Platform::Oracle => each(&|c| format!("chr({c})"), "||"),
        Platform::MySql => format!("concat({})", each(&|c| format!("char({c})"), ",")),
    }
}

/// One rule in an ordered payload-processing pipeline.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, Hash)]
pub enum Processor {
    AddPrefix(String),
    AddSuffix(String),
    /// `regex` is a Rust `regex` pattern. The replacement follows Java's
    /// `Matcher.replaceAll`, as Burp's does (#919): `$0`, `$1`, `${name}`,
    /// `\x` for a literal x; a lone `$` or `\` makes the rule change nothing.
    MatchReplace {
        regex: String,
        replacement: String,
    },
    /// Character offsets, `-1` = last character, both ends clamped; `end` is
    /// exclusive, so `-3..-1` keeps the last two characters.
    Substring {
        start: i64,
        end: i64,
    },
    Reverse,
    Lowercase,
    Uppercase,
    /// Burp's "To Propername": first letter upper case, the rest lower.
    Propername,
    /// Burp's "To ProperName": first letter upper case, the rest unchanged.
    ProperNameKeep,
    /// Burp's Hash rule with any of its 15 JCA digests, named as Burp names
    /// them ("MD2", "SHA-512/224", "SHAKE128-256", ...).
    Hash(String),
    Base64Encode,
    Base64Decode,
    /// Percent-encode every byte, including unreserved characters.
    UrlEncodeAll,
    /// Percent-encode only the characters that are unsafe in a URL key.
    UrlEncodeKey,
    HtmlEncode,
    /// Burp's "URL-encode all characters (Unicode)": every UTF-16 unit as
    /// `%u` and four lowercase hex digits (`a` -> `%u0061`).
    UrlEncodeAllUnicode,
    /// Burp's "HTML-encode all characters": `" & ' < >` as named entities,
    /// everything else as a decimal entity (`a` -> `&#97;`).
    HtmlEncodeAll,
    /// Burp's "HTML-encode all characters (numeric entities)": `&#97;`.
    HtmlEncodeAllNumeric,
    /// Burp's "HTML-encode all characters (hex entities)": `&#x61;`.
    HtmlEncodeAllHex,
    HexEncode,
    Md5,
    Sha1,
    Sha256,
    /// Drop the payload from the set when the pattern matches.
    SkipIfMatches {
        regex: String,
    },
    /// Dedupe the set; `max` 0 means unlimited. A set-level rule, so `process`
    /// passes the payload through and `process_set` does the work.
    MakeUnique {
        max: usize,
    },
    /// Burp's Substring (#1118): `length` characters from `offset`
    /// (0-indexed), both clamped to the payload. Rules saved before #1118
    /// use [`Processor::Substring`]'s start and end offsets.
    SubstringLen {
        offset: usize,
        length: usize,
    },
    /// Burp's Reverse substring: the end sits `offset` characters before
    /// the end of the payload, and `length` counts back from it.
    ReverseSubstring {
        offset: usize,
        length: usize,
    },
    /// Burp's Add raw payload: the payload as it was before any rule,
    /// before or after the current value (to send it both raw and hashed).
    AddRaw {
        before: bool,
    },
    /// Burp's "Convert to ... constructed string" encodings (#1118): the
    /// payload rebuilt from its character codes, as observed in Burp
    /// 2026.7.3 (`abc` -> `String.fromCharCode(97,98,99)`).
    Constructed(Platform),
    UrlDecode,
    HtmlDecode,
    /// ASCII hex to bytes, read as UTF-8 (lossy).
    HexDecode,
    /// Burp's Replace placeholder with base value: `{base}` becomes the
    /// base value of the position the payload is placed in.
    ReplaceBase,
    /// Burp's Replace placeholder with Collaborator payload: each match of
    /// `regex` becomes a fresh Collaborator payload, its full server address
    /// with `include_location`, otherwise only the identifier.
    ReplaceCollaborator {
        regex: String,
        include_location: bool,
    },
    /// Burp's Invoke Burp extension, at its place in the list: the named
    /// payload processor an extension registered.
    InvokeExtension {
        processor: String,
    },
}

/// Whether `pattern` can be saved as a match/replace or skip rule: Burp's rule
/// dialog refuses an invalid regex ("Invalid regex", OK disabled; #919 c). This
/// is the check for that dialog; WebProbe has no processing-rules dialog yet
/// (#891), so nothing calls it from the UI today. The engine still skips a rule
/// that does not compile, so a saved invalid rule never changes what is sent.
pub fn check_regex(pattern: &str) -> Result<(), regex::Error> {
    regex::Regex::new(pattern).map(|_| ())
}

/// `Matcher.replaceAll` semantics over `re`, which Burp's Match/replace uses
/// (captures in `qa/intruder-matchreplace-r1`: `[$1]`, `[$0]`, a lone `$` or `\`
/// sends the payload unchanged, `x*` -> `-` inserts at every boundary). The
/// replacement is read per Java's `appendReplacement`:
///
/// - `\x` is a literal x;
/// - `$n` is group n, taking further digits only while the number stays a
///   valid group (`$1abc` is group 1 then "abc"; the `regex` crate would read
///   a group named `1abc`); a group that did not take part adds nothing;
/// - `${name}` is a named group;
/// - anything else after `$`, a trailing `\`, an unknown group or name is an
///   error in Java, which Burp reports as no substitution: `None` here (the
///   payload stays as it is). Java reads the replacement only when something
///   matches, so a replacement that is never reached is never an error.
fn java_replace_all(re: &regex::Regex, text: &str, replacement: &str) -> Option<String> {
    let groups = re.captures_len() - 1;
    let rep: Vec<char> = replacement.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    for caps in re.captures_iter(text) {
        let whole = caps.get(0)?;
        out.push_str(&text[last..whole.start()]);
        let mut i = 0;
        while i < rep.len() {
            match rep[i] {
                '\\' => {
                    i += 1;
                    out.push(*rep.get(i)?);
                    i += 1;
                }
                '$' => {
                    i += 1;
                    match rep.get(i)? {
                        '{' => {
                            let close = rep[i..].iter().position(|c| *c == '}')? + i;
                            let name: String = rep[i + 1..close].iter().collect();
                            if name.is_empty()
                                || !name.chars().all(|c| c.is_ascii_alphanumeric())
                                || name.chars().next()?.is_ascii_digit()
                            {
                                return None;
                            }
                            // Unknown name: an error in Java. A group that exists but
                            // did not take part adds nothing.
                            if !re.capture_names().flatten().any(|n| n == name) {
                                return None;
                            }
                            if let Some(g) = caps.name(&name) {
                                out.push_str(g.as_str());
                            }
                            i = close + 1;
                        }
                        d if d.is_ascii_digit() => {
                            let mut n = d.to_digit(10)? as usize;
                            if n > groups {
                                return None;
                            }
                            i += 1;
                            while let Some(next) = rep.get(i).and_then(|c| c.to_digit(10)) {
                                let wider = n * 10 + next as usize;
                                if wider > groups {
                                    break;
                                }
                                n = wider;
                                i += 1;
                            }
                            if let Some(g) = caps.get(n) {
                                out.push_str(g.as_str());
                            }
                        }
                        _ => return None,
                    }
                }
                c => {
                    out.push(c);
                    i += 1;
                }
            }
        }
        last = whole.end();
    }
    out.push_str(&text[last..]);
    Some(out)
}

/// What a decoding rule makes of a payload: the decoded bytes, which are sent
/// as they are, or the payload itself when there was nothing to decode.
fn decoded(payload: &str, decode: fn(&[u8]) -> Vec<u8>) -> String {
    let bytes = burp_bytes(&byte_text::shown(payload));
    let out = decode(&bytes);
    if out == bytes {
        payload.to_string()
    } else {
        byte_text::from_bytes(&out)
    }
}

/// `cut` on Burp's byte view: a character is one byte there, and one beyond
/// Latin-1 its low byte.
fn cut_bytes(payload: &str, cut: impl FnOnce(&[u8]) -> &[u8]) -> String {
    let shown = byte_text::shown(payload);
    let bytes = burp_bytes(&shown);
    let kept = cut(&bytes);
    if byte_text::has_bytes(payload) || shown.chars().any(|c| c as u32 > 0xFF) {
        byte_text::from_bytes(kept)
    } else {
        latin1_string(kept)
    }
}

/// Apply `rules` in order to one payload. `None` means a skip rule matched.
/// Invalid regexes leave the payload unchanged instead of failing the whole
/// attack; undecodable Base64 ends the rules with the value so far.
pub fn process(payload: &str, rules: &[Processor]) -> Option<String> {
    CompiledRules::lenient(rules).run_payload(payload)
}

/// One rule that needs nothing but the payload. `None` where Burp's rule
/// throws: no later rule runs on it.
fn map_rule(rule: &Processor, payload: &str) -> Option<String> {
    // Rules read the characters Burp shows; a payload of bytes stays one.
    let text = |f: &dyn Fn(&str) -> String| byte_text::on_shown(payload, f);
    Some(match rule {
        Processor::SubstringLen { offset, length } => cut_bytes(payload, |bytes| {
            let start = (*offset).min(bytes.len());
            &bytes[start..start.saturating_add(*length).min(bytes.len())]
        }),
        Processor::ReverseSubstring { offset, length } => cut_bytes(payload, |bytes| {
            let end = bytes.len().saturating_sub(*offset);
            &bytes[end.saturating_sub(*length)..end]
        }),
        Processor::UrlDecode => decoded(payload, burp_url_decode),
        Processor::HtmlDecode => decoded(payload, burp_html_decode),
        Processor::HexDecode => decoded(payload, burp_hex_decode),
        Processor::Base64Decode => byte_text::from_bytes(&burp_base64_decode(&burp_bytes(
            &byte_text::shown(payload),
        ))?),
        Processor::AddPrefix(prefix) => text(&|p| format!("{prefix}{p}")),
        Processor::AddSuffix(suffix) => text(&|p| format!("{p}{suffix}")),
        Processor::Substring { start, end } => substring(payload, *start, *end),
        Processor::Reverse => payload.chars().rev().collect(),
        // Burp changes ASCII letters only (É stays É).
        Processor::Lowercase => payload.to_ascii_lowercase(),
        Processor::Uppercase => payload.to_ascii_uppercase(),
        Processor::Propername => proper_name_form(payload, true),
        Processor::ProperNameKeep => proper_name_form(payload, false),
        Processor::Base64Encode => text(&|p| util::b64_encode(&burp_bytes(p))),
        Processor::UrlEncodeAll => text(&url_encode_all),
        Processor::UrlEncodeKey => text(&util::url_encode_key),
        Processor::HtmlEncode => text(&util::html_encode),
        Processor::UrlEncodeAllUnicode => text(&url_encode_all_unicode),
        Processor::HtmlEncodeAll => text(&|p| html_encode_all(p, HtmlAll::Named)),
        Processor::HtmlEncodeAllNumeric => text(&|p| html_encode_all(p, HtmlAll::Decimal)),
        Processor::HtmlEncodeAllHex => text(&|p| html_encode_all(p, HtmlAll::Hex)),
        Processor::HexEncode => text(&|p| util::hex_encode(&burp_bytes(p))),
        Processor::Constructed(platform) => text(&|p| constructed_string(*platform, p)),
        Processor::Md5 => text(&|p| digest(Op::Md5, p)),
        Processor::Sha1 => text(&|p| digest(Op::Sha1, p)),
        Processor::Sha256 => text(&|p| digest(Op::Sha256, p)),
        Processor::Hash(name) => {
            let bytes = burp_bytes(&byte_text::shown(payload));
            webprobe_support::hash_list::by_label(name)
                .and_then(|spec| webprobe_support::hash_list::digest_hex(spec, &bytes).ok())
                .unwrap_or_else(|| payload.to_string())
        }
        // Compiled to steps of their own (see `CompiledRules::new`).
        Processor::MatchReplace { .. }
        | Processor::SkipIfMatches { .. }
        | Processor::AddRaw { .. }
        | Processor::ReplaceBase
        | Processor::MakeUnique { .. }
        | Processor::ReplaceCollaborator { .. }
        | Processor::InvokeExtension { .. } => payload.to_string(),
    })
}

/// Apply the pipeline to a whole set: skip rules drop payloads, and a
/// `MakeUnique` rule dedupes what reached it (capped by its `max`, 0 =
/// unlimited) at its place in the order, so rules after it see the deduped
/// set (#891 review). A regex that does not compile leaves the payload
/// unchanged, as in [`process`]; [`CompiledRules::new`] refuses it instead.
pub fn process_set(set: &[String], rules: &[Processor]) -> Vec<String> {
    CompiledRules::lenient(rules).run_set(set)
}

/// What the processing rules that reach outside the payload need (#1118):
/// the base value of the position the set feeds, the Collaborator pool and
/// the extensions' payload processors. [`RuleEnv::default`] has none: a
/// `{base}` placeholder then becomes empty, and Collaborator and extension
/// rules leave the payload unchanged (the Payloads panel's count preview).
/// Mints `n` unique `(identifier, full_address)` Collaborator payloads.
pub type MintFn<'a> = &'a dyn Fn(usize) -> Result<Vec<(String, String)>, RuleError>;

/// Runs a named extension payload processor over a batch with a base value.
pub type ExtensionFn<'a> = &'a dyn Fn(&str, &[String], &str) -> Result<Vec<String>, RuleError>;

#[derive(Default, Clone, Copy)]
pub struct RuleEnv<'a> {
    pub base: &'a str,
    /// Mints `n` unique `(identifier, full_address)` Collaborator payloads.
    pub mint: Option<MintFn<'a>>,
    /// Runs the named extension payload processor over a batch, with the
    /// position's base value; a payload it skips is left out.
    pub extension: Option<ExtensionFn<'a>>,
}

/// One step of a compiled pipeline: regexes compiled once per set, not once
/// per payload.
enum Step {
    Map(Processor),
    Replace(regex::Regex, String),
    Skip(regex::Regex),
    Unique(usize),
    /// Add raw payload: needs the payload as it was before any rule.
    Raw(bool),
    /// Replace placeholder with base value.
    Base,
    /// Replace placeholder with Collaborator payload: a batch step (the
    /// payloads are minted for the whole set at once).
    Collaborator(regex::Regex, bool),
    /// Invoke Burp extension: a batch step at its place in the list.
    Extension(String),
    /// A rule whose regex did not compile (lenient mode): no effect.
    Nothing,
}

impl Step {
    /// A step that works on the whole set, not one payload at a time.
    fn is_batch(&self) -> bool {
        matches!(
            self,
            Step::Unique(_) | Step::Collaborator(..) | Step::Extension(_)
        )
    }
}

/// A payload on its way through the rules.
#[derive(Clone)]
struct InRules {
    /// As it was before any rule (for "Add raw payload").
    raw: String,
    now: String,
    /// A rule failed on it: Burp's pipeline is one try block, so no later rule
    /// runs and the payload keeps the value it had so far.
    ended: bool,
}

impl InRules {
    fn new(payload: &str) -> Self {
        InRules {
            raw: payload.to_string(),
            now: payload.to_string(),
            ended: false,
        }
    }
}

/// A processing pipeline ready to run over a set.
pub struct CompiledRules(Vec<Step>);

impl CompiledRules {
    /// The rules compiled, or the first rule whose regex does not compile.
    pub fn new(rules: &[Processor]) -> Result<Self, (usize, regex::Error)> {
        let mut steps = Vec::with_capacity(rules.len());
        for (i, rule) in rules.iter().enumerate() {
            steps.push(match rule {
                Processor::MatchReplace { regex, replacement } => Step::Replace(
                    regex::Regex::new(regex).map_err(|e| (i, e))?,
                    replacement.clone(),
                ),
                Processor::SkipIfMatches { regex } => {
                    Step::Skip(regex::Regex::new(regex).map_err(|e| (i, e))?)
                }
                Processor::MakeUnique { max } => Step::Unique(*max),
                Processor::AddRaw { before } => Step::Raw(*before),
                Processor::ReplaceBase => Step::Base,
                Processor::ReplaceCollaborator {
                    regex,
                    include_location,
                } => Step::Collaborator(
                    regex::Regex::new(regex).map_err(|e| (i, e))?,
                    *include_location,
                ),
                Processor::InvokeExtension { processor } => Step::Extension(processor.clone()),
                other => Step::Map(other.clone()),
            });
        }
        Ok(CompiledRules(steps))
    }

    /// As [`CompiledRules::new`], with a rule that does not compile kept as
    /// a rule that does nothing.
    fn lenient(rules: &[Processor]) -> Self {
        CompiledRules(
            rules
                .iter()
                .map(|rule| {
                    CompiledRules::new(std::slice::from_ref(rule))
                        .ok()
                        .and_then(|mut c| c.0.pop())
                        .unwrap_or(Step::Nothing)
                })
                .collect(),
        )
    }

    /// True when a rule needs the position's base value, so a Sniper set
    /// is processed once per position.
    pub fn uses_base(&self) -> bool {
        self.0
            .iter()
            .any(|s| matches!(s, Step::Base | Step::Extension(_)))
    }

    /// One payload through `steps` (no batch step among them); `None` when a
    /// skip rule matched.
    fn one(steps: &[Step], mut item: InRules, base: &str) -> Option<InRules> {
        for step in steps {
            if item.ended {
                break;
            }
            match step {
                Step::Raw(true) => item.now.insert_str(0, &item.raw),
                Step::Raw(false) => item.now.push_str(&item.raw),
                Step::Base => item.now = item.now.replace("{base}", base),
                Step::Map(rule) => match map_rule(rule, &item.now) {
                    Some(now) => item.now = now,
                    None => item.ended = true,
                },
                Step::Replace(re, replacement) => {
                    item.now = byte_text::on_shown(&item.now, |now| {
                        java_replace_all(re, now, replacement).unwrap_or_else(|| now.to_string())
                    });
                }
                Step::Skip(re) => {
                    if re.is_match(&byte_text::shown(&item.now)) {
                        return None;
                    }
                }
                Step::Unique(_) | Step::Collaborator(..) | Step::Extension(_) | Step::Nothing => {}
            }
        }
        Some(item)
    }

    /// A batch step over the payloads that still go through the rules.
    fn batch(
        step: &Step,
        mut items: Vec<InRules>,
        env: &RuleEnv,
    ) -> Result<Vec<InRules>, RuleError> {
        match step {
            Step::Unique(max) => {
                let mut seen = HashSet::new();
                items.retain(|item| seen.insert(item.now.clone()));
                if *max > 0 {
                    items.truncate(*max);
                }
            }
            Step::Collaborator(re, include_location) => {
                let Some(mint) = env.mint else {
                    return Ok(items);
                };
                let wanted: usize = items
                    .iter()
                    .filter(|item| !item.ended)
                    .map(|item| re.find_iter(&item.now).count())
                    .sum();
                if wanted == 0 {
                    return Ok(items);
                }
                let minted = mint(wanted)?;
                if minted.len() < wanted {
                    return Err(RuleError(format!(
                        "Replace placeholder with Collaborator payload: the Collaborator pool gave {} of {wanted} payloads",
                        minted.len()
                    )));
                }
                let mut next = minted.into_iter();
                for item in items.iter_mut().filter(|item| !item.ended) {
                    item.now = re
                        .replace_all(&item.now, |_: &regex::Captures| {
                            let (id, full) = next.next().unwrap_or_default();
                            if *include_location { full } else { id }
                        })
                        .into_owned();
                }
            }
            Step::Extension(name) => {
                let Some(extension) = env.extension else {
                    return Ok(items);
                };
                let values: Vec<String> = items
                    .iter()
                    .filter(|item| !item.ended)
                    .map(|item| item.now.clone())
                    .collect();
                let out = extension(name, &values, env.base)
                    .map_err(|e| RuleError(format!("Invoke Burp extension \"{name}\": {}", e.0)))?;
                if out.len() == values.len() {
                    for (item, now) in items.iter_mut().filter(|item| !item.ended).zip(out) {
                        item.now = now;
                    }
                } else {
                    // Some were skipped: which raw value goes with which
                    // result is unknown, so later Add raw rules see the
                    // extension's value.
                    items.retain(|item| item.ended);
                    items.splice(0..0, out.iter().map(|p| InRules::new(p)));
                }
            }
            _ => {}
        }
        Ok(items)
    }

    /// One payload through every rule but the batch ones; `None` when a skip
    /// rule matched.
    fn run_payload(&self, payload: &str) -> Option<String> {
        Self::one(&self.0, InRules::new(payload), "").map(|item| item.now)
    }

    /// The whole set through the pipeline, each batch step at its place.
    pub fn run_set(&self, set: &[String]) -> Vec<String> {
        self.run_set_in(set, &RuleEnv::default())
            .unwrap_or_default()
    }

    /// As [`CompiledRules::run_set`], with what the rules need from outside.
    pub fn run_set_in(&self, set: &[String], env: &RuleEnv) -> Result<Vec<String>, RuleError> {
        let mut items: Vec<InRules> = set.iter().map(|p| InRules::new(p)).collect();
        let mut start = 0;
        for (i, step) in self.0.iter().enumerate() {
            if !step.is_batch() {
                continue;
            }
            let stage = &self.0[start..i];
            items = items
                .into_iter()
                .filter_map(|item| Self::one(stage, item, env.base))
                .collect();
            items = Self::batch(step, items, env)?;
            start = i + 1;
        }
        let stage = &self.0[start..];
        Ok(items
            .into_iter()
            .filter_map(|item| Self::one(stage, item, env.base))
            .map(|item| item.now)
            .collect())
    }

    /// One payload that has to stay one payload: skip rules and Make
    /// unique do not apply.
    pub fn run_one(&self, payload: &str) -> String {
        self.run_one_in(payload, &RuleEnv::default())
    }

    /// As [`CompiledRules::run_one`], with what the rules need from outside.
    /// An extension that skips the payload, or a step that fails, leaves it
    /// as it was.
    pub fn run_one_in(&self, payload: &str, env: &RuleEnv) -> String {
        let mut item = InRules::new(payload);
        for step in &self.0 {
            if matches!(step, Step::Skip(_) | Step::Unique(_)) {
                continue;
            }
            let next = if step.is_batch() {
                Self::batch(step, vec![item.clone()], env)
                    .ok()
                    .and_then(|mut v| v.pop())
            } else {
                Self::one(std::slice::from_ref(step), item.clone(), env.base)
            };
            item = next.unwrap_or(item);
        }
        item.now
    }
}

/// One rule of a payload set's "Payload processing" list (#891): the rule and
/// whether it is on (Burp's Enabled checkbox).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, Hash)]
pub struct ProcessingRule {
    #[serde(default = "rule_on")]
    pub enabled: bool,
    pub rule: Processor,
}

fn rule_on() -> bool {
    true
}

impl ProcessingRule {
    pub fn new(rule: Processor) -> Self {
        ProcessingRule {
            enabled: true,
            rule,
        }
    }
}

/// #1118: a set's separate "Extension processor" (saved before Invoke Burp
/// extension became a rule) becomes that rule at the end of the set's list,
/// where it ran, and the separate field is cleared.
pub fn fold_extension_processors(rules: &mut Vec<Vec<ProcessingRule>>, processors: &mut [String]) {
    for (set, name) in processors.iter_mut().enumerate() {
        if name.trim().is_empty() {
            continue;
        }
        if rules.len() <= set {
            rules.resize(set + 1, Vec::new());
        }
        rules[set].push(ProcessingRule::new(Processor::InvokeExtension {
            processor: std::mem::take(name),
        }));
    }
}

/// The rules of a list that are on, in order.
pub fn enabled_rules(rules: &[ProcessingRule]) -> Vec<Processor> {
    rules
        .iter()
        .filter(|r| r.enabled)
        .map(|r| r.rule.clone())
        .collect()
}

impl Processor {
    /// The rule as Burp's processing table shows it ("Add prefix: x").
    pub fn label(&self) -> String {
        match self {
            Processor::AddPrefix(p) => format!("Add prefix: {p}"),
            Processor::AddSuffix(s) => format!("Add suffix: {s}"),
            Processor::MatchReplace { regex, replacement } => {
                format!("Match/replace: {regex} -> {replacement}")
            }
            Processor::Substring { start, end } => format!("Substring: {start}, {end}"),
            Processor::Reverse => "Reverse".into(),
            Processor::Lowercase => "Modify case: lower".into(),
            Processor::Uppercase => "Modify case: upper".into(),
            Processor::Propername => "Modify case: Propername".into(),
            Processor::ProperNameKeep => "Modify case: ProperName".into(),
            Processor::Base64Encode => "Encode: Base64-encode".into(),
            Processor::Base64Decode => "Decode: Base64-decode".into(),
            Processor::UrlEncodeAll => "Encode: URL-encode all characters".into(),
            Processor::UrlEncodeKey => "Encode: URL-encode key characters".into(),
            Processor::HtmlEncode => "Encode: HTML-encode key characters".into(),
            Processor::UrlEncodeAllUnicode => "Encode: URL-encode all characters (Unicode)".into(),
            Processor::HtmlEncodeAll => "Encode: HTML-encode all characters".into(),
            Processor::HtmlEncodeAllNumeric => {
                "Encode: HTML-encode all characters (numeric entities)".into()
            }
            Processor::HtmlEncodeAllHex => {
                "Encode: HTML-encode all characters (hex entities)".into()
            }
            Processor::HexEncode => "Encode: ASCII hex".into(),
            Processor::Constructed(platform) => {
                format!("Encode: Convert to {} constructed string", platform.label())
            }
            Processor::Md5 => "Hash: MD5".into(),
            Processor::Sha1 => "Hash: SHA-1".into(),
            Processor::Hash(name) => format!("Hash: {name}"),
            Processor::Sha256 => "Hash: SHA-256".into(),
            Processor::SkipIfMatches { regex } => format!("Skip if matches regex: {regex}"),
            Processor::MakeUnique { max } if *max == 0 => "Make unique".into(),
            Processor::MakeUnique { max } => format!("Make unique (at most {max})"),
            Processor::SubstringLen { offset, length } => {
                format!("Substring: offset {offset}, length {length}")
            }
            Processor::ReverseSubstring { offset, length } => {
                format!("Reverse substring: offset {offset}, length {length}")
            }
            Processor::AddRaw { before: true } => "Add raw payload: before".into(),
            Processor::AddRaw { before: false } => "Add raw payload: after".into(),
            Processor::UrlDecode => "Decode: URL-decode".into(),
            Processor::HtmlDecode => "Decode: HTML-decode".into(),
            Processor::HexDecode => "Decode: ASCII hex".into(),
            Processor::ReplaceBase => "Replace placeholder with base value".into(),
            Processor::ReplaceCollaborator {
                regex,
                include_location,
            } => format!(
                "Replace placeholder with Collaborator payload: {regex}{}",
                if *include_location {
                    " (with server location)"
                } else {
                    ""
                }
            ),
            Processor::InvokeExtension { processor } => {
                format!("Invoke Burp extension: {processor}")
            }
        }
    }
}

/// Run each payload list through its own enabled processing rules (#891),
/// before the attack starts: `rules[i]` is set i's list. Lists (and the
/// per-position lists of a base-value generator) go through the whole
/// pipeline, so skip rules drop payloads and Make unique dedupes. Copies
/// are processed later, by [`apply_copy_rules`], once their sources are
/// final; recursive-grep payloads per probe. Refused, before anything is
/// processed: an enabled rule whose regex does not compile (a hand-edited
/// or older saved rule), a list too long to process, and rules on a copy of
/// a set that is not a list (they could not run).
pub fn apply_processing_rules(
    specs: &mut [SetSpec],
    rules: &[Vec<ProcessingRule>],
) -> Result<(), RuleError> {
    apply_processing_rules_in(specs, rules, &[], AttackType::Sniper, &RuleEnv::default())
}

/// As [`apply_processing_rules`], with what the rules need from outside
/// (#1118): `bases` are the template's position values, `kind` decides
/// which position a set feeds, and `env` mints Collaborator payloads and
/// runs extension processors (its `base` is ignored: each set gets its
/// position's). A Sniper list whose rules use the base value becomes one
/// list per position, as a base-value generator does.
pub fn apply_processing_rules_in(
    specs: &mut [SetSpec],
    rules: &[Vec<ProcessingRule>],
    bases: &[String],
    kind: AttackType,
    env: &RuleEnv,
) -> Result<(), RuleError> {
    let mut compiled = Vec::with_capacity(specs.len());
    for (i, set_rules) in rules.iter().enumerate().take(specs.len()) {
        let on = enabled_rules(set_rules);
        let c = CompiledRules::new(&on).map_err(|(k, e)| {
            RuleError(format!(
                "Payload set {}: the rule \"{}\" has an invalid regex: {e}",
                i + 1,
                on[k].label()
            ))
        })?;
        compiled.push((!on.is_empty()).then_some(c));
    }
    for i in 0..compiled.len() {
        if compiled[i].is_none() {
            continue;
        }
        // The rules of a copy run on the list of its source.
        let listed = match &specs[i] {
            SetSpec::Copy { src, .. } => *src,
            _ => i,
        };
        if let Some(spec) = specs.get_mut(listed) {
            spec.make_list()
                .map_err(|e| RuleError(format!("Payload set {}: {}", listed + 1, e.0)))?;
        }
        let too_long = match &specs[i] {
            SetSpec::List(list) => list.len() > MAX_PAYLOADS,
            SetSpec::PerPosition(lists) => lists.iter().any(|l| l.len() > MAX_PAYLOADS),
            SetSpec::Counted(_) => true,
            SetSpec::Copy { src, .. } => match specs.get(*src) {
                Some(SetSpec::List(_)) => false,
                _ => {
                    return Err(RuleError(format!(
                        "Payload set {}: its processing rules cannot run, because the set it copies (set {}) is not a list",
                        i + 1,
                        src + 1
                    )));
                }
            },
            SetSpec::Recursive { .. } => false,
        };
        if too_long {
            return Err(RuleError(format!(
                "Payload set {}: processing rules run on at most {MAX_PAYLOADS} payloads",
                i + 1
            )));
        }
    }
    let base_of = |position: usize| bases.get(position).map_or("", String::as_str);
    let run = |c: &CompiledRules, list: &[String], set: usize, base: &str| {
        c.run_set_in(list, &RuleEnv { base, ..*env })
            .map_err(|e| RuleError(format!("Payload set {}: {}", set + 1, e.0)))
    };
    for (i, (spec, c)) in specs.iter_mut().zip(&compiled).enumerate() {
        let Some(c) = c else { continue };
        // The position set i feeds: every position in turn for Sniper,
        // position i otherwise (Battering ram puts one value everywhere:
        // the first position's base).
        let base = if kind == AttackType::BatteringRam {
            base_of(0)
        } else {
            base_of(i)
        };
        match spec {
            SetSpec::List(list)
                if kind == AttackType::Sniper && c.uses_base() && bases.len() > 1 =>
            {
                let lists = (0..bases.len())
                    .map(|k| run(c, list, i, base_of(k)))
                    .collect::<Result<Vec<_>, _>>()?;
                *spec = SetSpec::PerPosition(lists);
            }
            SetSpec::List(list) => *list = run(c, list, i, base)?,
            SetSpec::PerPosition(lists) => {
                for (k, list) in lists.iter_mut().enumerate() {
                    *list = run(c, list, i, base_of(k))?;
                }
            }
            SetSpec::Counted(_) | SetSpec::Copy { .. } | SetSpec::Recursive { .. } => {}
        }
    }
    Ok(())
}

/// The copies' own processing rules (#891), run after their sources are
/// final (their own rules and extension processor): each copy gets its own
/// processed form of each source entry, one for one (skip and Make unique
/// do not apply, since the copy has to stay in step with its source). A
/// copy's extension processor runs after this, on the copy's values.
/// [`apply_processing_rules`] has checked the rules.
pub fn apply_copy_rules(specs: &mut [SetSpec], rules: &[Vec<ProcessingRule>]) {
    apply_copy_rules_in(specs, rules, &[], &RuleEnv::default());
}

/// As [`apply_copy_rules`], with what the rules need from outside (#1118):
/// a copy's base value is the base of the position it feeds.
pub fn apply_copy_rules_in(
    specs: &mut [SetSpec],
    rules: &[Vec<ProcessingRule>],
    bases: &[String],
    env: &RuleEnv,
) {
    for position in 0..specs.len() {
        let on = rules
            .get(position)
            .map(|r| enabled_rules(r))
            .unwrap_or_default();
        if on.is_empty() {
            continue;
        }
        let SetSpec::Copy { src, .. } = &specs[position] else {
            continue;
        };
        let SetSpec::List(source) = &specs[*src] else {
            continue;
        };
        let Ok(c) = CompiledRules::new(&on) else {
            continue;
        };
        let env = RuleEnv {
            base: bases.get(position).map_or("", String::as_str),
            ..*env
        };
        let done: Vec<String> = source.iter().map(|p| c.run_one_in(p, &env)).collect();
        if let SetSpec::Copy { processed, .. } = &mut specs[position] {
            *processed = Some(done);
        }
    }
}

/// `rules` over one payload that has to stay one payload (a copy, or a
/// recursive-grep probe): skip rules and Make unique do not apply.
pub fn one_for_one(payload: &str, rules: &[Processor]) -> String {
    CompiledRules::lenient(rules).run_one(payload)
}

/// As [`one_for_one`], with the position's base value for a "Replace
/// placeholder with base value" rule (#1118).
pub fn one_for_one_in(payload: &str, rules: &[Processor], base: &str) -> String {
    CompiledRules::lenient(rules).run_one_in(
        payload,
        &RuleEnv {
            base,
            ..RuleEnv::default()
        },
    )
}

/// Burp's Hash rule hashes one byte per Java `char`, the low byte of each
/// UTF-16 code unit, not the UTF-8 (qa/intruder-hash-r1: `é` hashes as E9,
/// `日本` as E5 2C) (#907). A character outside the BMP is two code units
/// in Java, so it gives two bytes.
fn digest(op: Op, input: &str) -> String {
    let bytes = burp_bytes(input);
    decoder_ops::hash_bytes_hex(op, bytes).unwrap_or_else(|| input.to_string())
}

fn url_encode_all(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 3);
    for byte in burp_bytes(input) {
        // Lowercase hex, matching Burp's Intruder encode-all processor.
        out.push_str(&format!("%{byte:02x}"));
    }
    out
}

/// The bytes Burp's payload-processing rules see: the low byte of each UTF-16
/// unit (Java's `(byte) char`), so `é` is E9 and `日` is E5 (#907).
fn burp_bytes(s: &str) -> Vec<u8> {
    s.encode_utf16().map(|u| u as u8).collect()
}

fn hex_val(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|d| d as u8)
}

/// Burp's Intruder URL-decode (read from Burp 2026.7.1 by reflection): `+`
/// is a space, `%XX` and `%uXXXX` (lowercase `u`, low byte kept) decode,
/// anything else after `%` is kept as written.
fn burp_url_decode(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if b.get(i + 1) == Some(&b'u')
                && b.len() >= i + 6
                && b[i + 2..i + 6].iter().all(|c| hex_val(*c).is_some()) =>
            {
                out.push(hex_val(b[i + 4]).unwrap_or(0) << 4 | hex_val(b[i + 5]).unwrap_or(0));
                i += 6;
            }
            b'%' if let (Some(h), Some(l)) = (
                b.get(i + 1).copied().and_then(hex_val),
                b.get(i + 2).copied().and_then(hex_val),
            ) =>
            {
                out.push(h << 4 | l);
                i += 3;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

/// Burp's named entities: the HTML 4 Latin-1 set plus the five XML ones,
/// matched case-insensitively with the lower-case name winning (`&Agrave;`
/// decodes like `&agrave;`), and `&nbsp;` as a plain space (all observed
/// in Burp 2026.7.1). Names above 0xFF (`&euro;`, `&hellip;`) are not known.
fn burp_entity(name: &[u8]) -> Option<u8> {
    const LATIN1: [&str; 96] = [
        "nbsp", "iexcl", "cent", "pound", "curren", "yen", "brvbar", "sect", "uml", "copy", "ordf",
        "laquo", "not", "shy", "reg", "macr", "deg", "plusmn", "sup2", "sup3", "acute", "micro",
        "para", "middot", "cedil", "sup1", "ordm", "raquo", "frac14", "frac12", "frac34", "iquest",
        "agrave", "aacute", "acirc", "atilde", "auml", "aring", "aelig", "ccedil", "egrave",
        "eacute", "ecirc", "euml", "igrave", "iacute", "icirc", "iuml", "eth", "ntilde", "ograve",
        "oacute", "ocirc", "otilde", "ouml", "times", "oslash", "ugrave", "uacute", "ucirc",
        "uuml", "yacute", "thorn", "szlig", "agrave", "aacute", "acirc", "atilde", "auml", "aring",
        "aelig", "ccedil", "egrave", "eacute", "ecirc", "euml", "igrave", "iacute", "icirc",
        "iuml", "eth", "ntilde", "ograve", "oacute", "ocirc", "otilde", "ouml", "divide", "oslash",
        "ugrave", "uacute", "ucirc", "uuml", "yacute", "thorn", "yuml",
    ];
    let name = std::str::from_utf8(name).ok()?.to_ascii_lowercase();
    match name.as_str() {
        "quot" => return Some(b'"'),
        "amp" => return Some(b'&'),
        "apos" => return Some(b'\''),
        "lt" => return Some(b'<'),
        "gt" => return Some(b'>'),
        "nbsp" => return Some(b' '),
        _ => {}
    }
    // Upper-case letters (0xC0..0xDE) share their lower-case name, and Burp's
    // lookup resolves to the lower-case letter, which is the later entry.
    LATIN1
        .iter()
        .rposition(|n| *n == name)
        .map(|i| 0xA0 + i as u8)
}

/// Burp's Intruder HTML-decode: `&name;`, `&#N;` and `&#xN;` (an empty
/// number is 0, the value is cut to its low byte); anything malformed is
/// kept as written.
fn burp_html_decode(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'&'
            && let Some(len) = b[i + 1..].iter().position(|c| *c == b';')
            && let Some(byte) = entity_byte(&b[i + 1..i + 1 + len])
        {
            out.push(byte);
            i += len + 2;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

fn entity_byte(body: &[u8]) -> Option<u8> {
    let Some(num) = body.strip_prefix(b"#") else {
        return burp_entity(body);
    };
    let (digits, radix) = match num.first() {
        Some(b'x' | b'X') => (&num[1..], 16),
        _ => (num, 10),
    };
    let mut value: u64 = 0;
    for d in digits {
        value = value
            .wrapping_mul(radix)
            .wrapping_add(u64::from((*d as char).to_digit(radix as u32)?));
    }
    Some(value as u8)
}

/// Burp's Intruder Base64-decode: space, tab, CR and LF are skipped, then
/// Java's strict decoder runs (padding optional, but if present it must be
/// right). `None` where Burp's decoder throws.
fn burp_base64_decode(b: &[u8]) -> Option<Vec<u8>> {
    let s: Vec<u8> = b
        .iter()
        .copied()
        .filter(|c| !matches!(c, b' ' | b'\t' | b'\r' | b'\n'))
        .collect();
    if s.is_empty() {
        return Some(Vec::new());
    }
    if s.len() < 2 {
        return None;
    }
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    };
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut n) = (0u32, 0);
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'=' {
            let rest = &s[i..];
            let ok = (n == 2 && rest == b"==") || (n == 3 && rest == b"=");
            if !ok {
                return None;
            }
            break;
        }
        acc = acc << 6 | val(s[i])?;
        n += 1;
        if n == 4 {
            out.extend_from_slice(&[(acc >> 16) as u8, (acc >> 8) as u8, acc as u8]);
            (acc, n) = (0, 0);
        }
        i += 1;
    }
    match n {
        0 => {}
        2 => out.push((acc >> 4) as u8),
        3 => out.extend_from_slice(&[(acc >> 10) as u8, (acc >> 2) as u8]),
        _ => return None,
    }
    Some(out)
}

/// Burp's Intruder ASCII-hex decode: every pair of hex digits, read left to
/// right, becomes its byte; everything else is kept (`61ZZ3` -> `aZZ3`).
fn burp_hex_decode(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if let (Some(h), Some(l)) = (hex_val(b[i]), b.get(i + 1).copied().and_then(hex_val)) {
            out.push(h << 4 | l);
            i += 2;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    out
}

/// Burp's two "Proper name" case rules: the first character upper case, the
/// rest lower case (`lower_rest`) or unchanged. ASCII letters only.
fn proper_name_form(s: &str, lower_rest: bool) -> String {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return String::new();
    };
    let rest: String = chars.collect();
    let rest = if lower_rest {
        rest.to_ascii_lowercase()
    } else {
        rest
    };
    format!("{}{rest}", first.to_ascii_uppercase())
}

/// Every byte as `%uXXXX`, lowercase hex, as Burp's Intruder writes it.
fn url_encode_all_unicode(input: &str) -> String {
    latin1_bytes(input)
        .iter()
        .map(|b| format!("%u{b:04x}"))
        .collect()
}

#[derive(Clone, Copy)]
enum HtmlAll {
    Named,
    Decimal,
    Hex,
}

/// Burp's three "HTML-encode all characters" forms (captured 2026-12-09,
/// Burp 2026.7.3): `a<&é` -> `&#97;&lt;&amp;&#233;` / `&#97;&#60;&#38;&#233;`
/// / `&#x61;&#x3c;&#x26;&#xe9;`. One entity per byte of Burp's Latin-1 view.
fn html_encode_all(input: &str, form: HtmlAll) -> String {
    let mut out = String::with_capacity(input.len() * 6);
    for c in burp_bytes(input).into_iter().map(char::from) {
        let named = match c {
            '"' => Some("&quot;"),
            '&' => Some("&amp;"),
            '\'' => Some("&apos;"),
            '<' => Some("&lt;"),
            '>' => Some("&gt;"),
            _ => None,
        };
        match (form, named) {
            (HtmlAll::Named, Some(n)) => out.push_str(n),
            // Burp pads to two hex digits: byte 0 is `&#x00;`, newline `&#x0a;`.
            (HtmlAll::Hex, _) => out.push_str(&format!("&#x{:02x};", c as u32)),
            _ => out.push_str(&format!("&#{};", c as u32)),
        }
    }
    out
}

fn substring(input: &str, start: i64, end: i64) -> String {
    let chars: Vec<char> = input.chars().collect();
    let len = chars.len() as i64;
    let clamp = |index: i64| {
        if index < 0 {
            (len + index).max(0)
        } else {
            index.min(len)
        }
    };
    let (from, to) = (clamp(start), clamp(end));
    if from >= to {
        String::new()
    } else {
        chars[from as usize..to as usize].iter().collect()
    }
}

/// Copy the payloads an Extension set just fetched back onto the live sets.
pub fn remember_extension_payloads(live: &mut [PayloadSource], fetched: &[PayloadSource]) {
    // The attack fills a copy (`fill_extension_payloads`); without this the
    // project still saves an empty list (issue #508). A set whose provider
    // changed while the fetch ran is left as the user left it.
    for (dst, src) in live.iter_mut().zip(fetched.iter()) {
        let PayloadSource::Extension { provider, payloads } = dst else {
            continue;
        };
        let PayloadSource::Extension {
            provider: from,
            payloads: got,
        } = src
        else {
            continue;
        };
        if provider == from {
            *payloads = got.clone();
        }
    }
}

/// The payload sources an attack uses (the Payloads panel): a "Simple
/// list" takes its items from the set's text, one per line with the spaces it
/// has (`' OR 1=1-- ` needs its last one), empty lines dropped; every other type is used as configured. A set without a
/// configured type is a simple list (the panel's default).
pub fn effective_sources(set_texts: &[String], sources: &[PayloadSource]) -> Vec<PayloadSource> {
    set_texts
        .iter()
        .enumerate()
        .map(|(i, text)| match sources.get(i) {
            None | Some(PayloadSource::SimpleList { .. }) => PayloadSource::SimpleList {
                items: text
                    .lines()
                    .filter(|l| !l.is_empty())
                    .map(str::to_string)
                    .collect(),
            },
            Some(other) => other.clone(),
        })
        .collect()
}

/// Whether counting needs the sets resolved (copy, recursive grep and
/// base-value sets); plain sets count from their length.
fn needs_resolving(s: &PayloadSource) -> bool {
    matches!(
        s,
        PayloadSource::CopyOtherPayload { .. } | PayloadSource::RecursiveGrep { .. }
    ) || s.uses_position_base()
}

/// "Request count:" as Burp's Payloads panel shows it, when it can be told
/// from the set lengths alone: the count, "too many" on overflow, "-" for
/// an invalid set or request, `None` when the sets must be resolved first
/// ([`request_count_resolved`]).
pub fn request_count_fast(
    request: &str,
    kind: AttackType,
    sources: &[PayloadSource],
) -> Option<String> {
    let Ok(template) = Template::parse(request) else {
        return Some("0".into());
    };
    if template.positions() == 0
        && !matches!(sources.first(), Some(PayloadSource::NullPayloads { .. }))
    {
        return Some("0".into());
    }
    let needed = kind.sets_needed(template.positions()).max(1);
    let used = &sources[..needed.min(sources.len())];
    if used.iter().any(needs_resolving) {
        return None;
    }
    if used
        .iter()
        .enumerate()
        .any(|(i, s)| s.validate(kind, i, used).is_err())
    {
        return Some("-".into());
    }
    // Extension payloads are fetched when the attack starts.
    if used
        .iter()
        .any(|s| matches!(s, PayloadSource::Extension { .. }))
    {
        return Some("unknown".into());
    }
    let sizes = used.iter().map(PayloadSource::size);
    Some(count_text(size_of_sets(kind, template.positions(), sizes)))
}

fn count_text(size: Option<Size>) -> String {
    size.map_or_else(|| "unknown".into(), |size| size.to_string())
}

/// The count after resolving every set: "unknown" with a recursive-grep
/// set (its payloads come from responses), "-" when a set is invalid.
pub fn request_count_resolved(
    request: &str,
    kind: AttackType,
    sources: &[PayloadSource],
) -> String {
    let Ok(template) = Template::parse(request) else {
        return "0".into();
    };
    match resolve_specs(&template, kind, sources) {
        Ok(specs) => count_text(attack_size(kind, template.positions(), &specs)),
        Err(_) => "-".into(),
    }
}

/// Whether a set's enabled rules can change how many payloads it has (a
/// skip rule or Make unique, #891): only then do the counts need the
/// processed lists.
pub fn rules_change_count(rules: &[ProcessingRule]) -> bool {
    rules.iter().any(|r| {
        r.enabled
            && matches!(
                r.rule,
                Processor::SkipIfMatches { .. } | Processor::MakeUnique { .. }
            )
    })
}

/// The Payloads panel's counts after each set's processing rules (#891
/// review): each set's processed payload count (`None` for a copy or a
/// recursive set, whose count is not its own) and the "Request count:"
/// text. "-" when the sets or the rules cannot run.
pub fn processed_counts(
    request: &str,
    kind: AttackType,
    sources: &[PayloadSource],
    rules: &[Vec<ProcessingRule>],
) -> (Vec<Option<usize>>, String) {
    let Ok(template) = Template::parse(request) else {
        return (Vec::new(), "0".into());
    };
    let Ok(mut specs) = resolve_specs(&template, kind, sources) else {
        return (Vec::new(), "-".into());
    };
    if apply_processing_rules(&mut specs, rules).is_err() {
        return (Vec::new(), "-".into());
    }
    let sets = specs
        .iter()
        .map(|s| match s {
            SetSpec::List(l) => Some(l.len()),
            SetSpec::Counted(c) => match c.size() {
                Size::Of(n) => Some(n),
                Size::Endless | Size::TooMany => None,
            },
            SetSpec::PerPosition(lists) => Some(lists.iter().map(Vec::len).sum()),
            SetSpec::Copy { .. } | SetSpec::Recursive { .. } => None,
        })
        .collect();
    let text = count_text(attack_size(kind, template.positions(), &specs));
    (sets, text)
}

/// What the results table does with its row order when it is drawn
/// (`key` = row count, sort column, ascending).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OrderStep {
    /// Nothing changed.
    Keep,
    /// Rows arrived in a sorted view less than half a second after the last
    /// sort: append them unsorted, sort again soon.
    Append(std::ops::Range<usize>),
    /// Sort (or number-order) all rows now.
    Rebuild,
}

/// Decide the [`OrderStep`] for the results table: an unchanged view keeps
/// its order unless appended rows still wait for a sort; a sorted view that
/// only grew within `recent` appends; anything else rebuilds.
pub fn order_step(
    old: (usize, usize, bool),
    new: (usize, usize, bool),
    recent: bool,
    dirty: bool,
) -> OrderStep {
    if new == old && (!dirty || recent) {
        return OrderStep::Keep;
    }
    let (old_len, old_col, old_asc) = old;
    let only_grew =
        old_col == new.1 && old_asc == new.2 && new.0 > old_len && old_len != usize::MAX;
    if new.1 != usize::MAX && only_grew && recent {
        OrderStep::Append(old_len..new.0)
    } else {
        OrderStep::Rebuild
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::numbers::{burp_hex, java_number_format};

    fn brute_forcer(charset: &str, min_len: usize, max_len: usize) -> PayloadSource {
        PayloadSource::BruteForcer {
            charset: charset.into(),
            min_len,
            max_len,
        }
    }

    fn matrix_of(text: &str, kind: AttackType, sources: &[PayloadSource]) -> Matrix {
        let template = Template::parse(text).unwrap();
        let specs = resolve_specs(&template, kind, sources).unwrap();
        Matrix::new(&template, kind, &specs).unwrap()
    }

    fn payloads_of(attack: Option<Attack>) -> Vec<Option<String>> {
        attack.expect("a request with this number").payloads
    }

    /// #1808: the brute forcer's default settings.
    #[test]
    fn the_default_brute_forcer_runs_to_its_last_payload() {
        let source = brute_forcer("abcdefghijklmnopqrstuvwxyz0123456789", 4, 4);
        let all = matrix_of("a=\u{a7}1\u{a7}", AttackType::Sniper, &[source]);
        assert!(matches!(all.specs[0], SetSpec::Counted(_)));
        assert_eq!(all.total(), Some(1_679_616));
        assert_eq!(payloads_of(all.attack(0)), [Some("aaaa".into())]);
        assert_eq!(payloads_of(all.attack(1)), [Some("baaa".into())]);
        let last = all.attack(1_679_615).unwrap();
        assert_eq!(last.request, "a=9999");
        assert_eq!(all.attack(1_679_616), None);
    }

    /// A counted set makes the same requests as the same set as a list, in
    /// every attack type.
    #[test]
    fn counted_and_listed_sets_make_the_same_requests() {
        let template = Template::parse("\u{a7}1\u{a7}-\u{a7}2\u{a7}-\u{a7}3\u{a7}").unwrap();
        let numbers = PayloadSource::Numbers {
            random: false,
            from: "0.5".into(),
            to: "-1".into(),
            step: "-0.25".into(),
            how_many: 0,
            base: NumberBase::Decimal,
            min_digits: 1,
            max_int_digits: 9,
            fraction_digits: 0,
            max_fraction_digits: 2,
        };
        let sources = [brute_forcer("ab", 0, 2), numbers, brute_forcer("xyz", 1, 1)];
        let listed: Vec<Vec<String>> = sources.iter().map(PayloadSource::generate).collect();
        assert_eq!(listed[0], ["", "a", "b", "aa", "ba", "ab", "bb"]);
        assert_eq!(
            listed[1],
            ["0.5", "0.25", "0", "-0.25", "-0.5", "-0.75", "-1"]
        );
        let counted: Vec<SetSpec> = sources
            .iter()
            .map(|s| SetSpec::Counted(s.counted().unwrap().unwrap()))
            .collect();
        for kind in [
            AttackType::Sniper,
            AttackType::BatteringRam,
            AttackType::Pitchfork,
            AttackType::ClusterBomb,
        ] {
            let made: Vec<Attack> = Matrix::new(&template, kind, &counted)
                .unwrap()
                .iter()
                .collect();
            let whole = requests(&template, kind, &listed, REQUEST_LIMIT).unwrap();
            assert_eq!(made, whole, "{kind:?}");
        }
    }

    /// #1808: "Continue indefinitely" has no last request; beside a list it
    /// ends with the list.
    #[test]
    fn endless_null_payloads_do_not_end() {
        let forever = PayloadSource::NullPayloads {
            count: 3,
            indefinite: true,
        };
        let one = matrix_of(
            "a=\u{a7}1\u{a7}&b=\u{a7}2\u{a7}",
            AttackType::Sniper,
            std::slice::from_ref(&forever),
        );
        assert_eq!(one.total(), None);
        assert_eq!(payloads_of(one.attack(usize::MAX)), [Some("".into()), None]);
        let list = PayloadSource::SimpleList {
            items: vec!["x".into(), "y".into()],
        };
        let both = [list, forever];
        let pitchfork = matrix_of("\u{a7}1\u{a7}\u{a7}2\u{a7}", AttackType::Pitchfork, &both);
        assert_eq!(pitchfork.total(), Some(2));
        let bomb = matrix_of("\u{a7}1\u{a7}\u{a7}2\u{a7}", AttackType::ClusterBomb, &both);
        assert_eq!(bomb.total(), None);
        assert_eq!(payloads_of(bomb.attack(5))[0], Some("y".into()));
    }

    /// #1808: the Null payloads panel offers this.
    #[test]
    fn null_payloads_repeat_a_request_without_a_position() {
        for kind in [AttackType::Sniper, AttackType::ClusterBomb] {
            let null = |count| PayloadSource::NullPayloads {
                count,
                indefinite: false,
            };
            for count in [3, REQUEST_LIMIT + 1] {
                let same = matrix_of("GET / HTTP/1.1", kind, &[null(count)]);
                assert_eq!(same.total(), Some(count));
                assert_eq!(same.attack(count - 1).unwrap().request, "GET / HTTP/1.1");
            }
        }
        let template = Template::parse("GET / HTTP/1.1").unwrap();
        let list = [SetSpec::List(vec!["x".into()])];
        assert_eq!(
            Matrix::new(&template, AttackType::Sniper, &list).unwrap_err(),
            IntruderError::NoPositions
        );
    }

    /// A payload as the results table shows it.
    fn shown(payload: String) -> String {
        byte_text::shown(&payload).into_owned()
    }

    /// Payloads as they go out.
    fn wire(payloads: &[String]) -> Vec<Vec<u8>> {
        payloads
            .iter()
            .map(|p| byte_text::to_bytes(p).into_owned())
            .collect()
    }

    /// #1807: rules after one that made bytes read them as Burp does, and
    /// text that no rule decoded stays UTF-8.
    #[test]
    fn rules_keep_decoded_bytes_and_text_apart() {
        let sent = |payload: &str, rules: &[Processor]| {
            byte_text::to_bytes(&process(payload, rules).unwrap()).into_owned()
        };
        assert_eq!(sent("4f8=", &[Processor::Base64Decode]), b"\xe1\xff");
        assert_eq!(sent("%e9\u{e9}", &[Processor::UrlDecode]), b"\xe9\xe9");
        assert_eq!(sent("\u{e9}", &[Processor::UrlDecode]), b"\xc3\xa9");
        let then = |rule| sent("4f8=", &[Processor::Base64Decode, rule]);
        assert_eq!(then(Processor::Base64Encode), b"4f8=");
        assert_eq!(then(Processor::HexEncode), b"e1ff");
        assert_eq!(then(Processor::Reverse), b"\xff\xe1");
        assert_eq!(then(Processor::AddRaw { before: true }), b"4f8=\xe1\xff");
        assert_eq!(
            then(Processor::MatchReplace {
                regex: "\u{e1}".into(),
                replacement: "\u{e2}".into()
            }),
            b"\xe2\xff"
        );
        assert_eq!(
            process(
                "4f8=",
                &[
                    Processor::Base64Decode,
                    Processor::SkipIfMatches {
                        regex: "\u{ff}$".into()
                    }
                ]
            ),
            None
        );
    }

    /// #1807: a decode that fails ends the rules of that payload, also when a
    /// whole set runs through them.
    #[test]
    fn a_failed_base64_decode_ends_the_rules_for_that_payload() {
        let rules = [
            Processor::Base64Decode,
            Processor::AddSuffix("s".into()),
            Processor::MakeUnique { max: 0 },
            Processor::Uppercase,
        ];
        assert_eq!(process_set(&set(&["YQ==", "a!"]), &rules), ["AS", "a!"]);
        assert_eq!(one_for_one("a!", &rules), "a!");
    }

    /// #1807: `{v:?}` writes a float from 1e16 up with an exponent, which was
    /// read as 0.
    #[test]
    fn random_numbers_are_not_zero_from_1e16_up() {
        for (from, to, digits) in [
            ("10000000000000000", "90000000000000000", 17),
            (
                "1000000000000000000000000000000",
                "9000000000000000000000000000000",
                31,
            ),
            (
                "100000000000000000000000000000000000",
                "900000000000000000000000000000000000",
                36,
            ),
        ] {
            let numbers = PayloadSource::Numbers {
                random: true,
                from: from.into(),
                to: to.into(),
                step: "1".into(),
                how_many: 20,
                base: NumberBase::Decimal,
                min_digits: 0,
                max_int_digits: 127,
                fraction_digits: 0,
                max_fraction_digits: 0,
            };
            for n in numbers.generate() {
                assert_eq!(n.len(), digits, "{n} is between {from} and {to}");
            }
        }
        assert_eq!(Dec::from_f64(0.00001), Dec::parse("0.00001").unwrap());
    }

    /// #1807: the text around a position keeps the bytes of a captured binary
    /// body, before and after the payload and inside the marked value.
    #[test]
    fn an_attack_keeps_a_binary_body_around_its_positions() {
        let raw =
            b"POST /\xff HTTP/1.1\r\nHost: h\r\n\r\nname=ab&f=\x89\xff\xfePNG\xef\xbf\xbd\xc3";
        util::remember_binary_body(raw);
        let text = String::from_utf8_lossy(raw).into_owned();
        let marked = text
            .replace("ab", "\u{a7}ab\u{a7}")
            .replace("PNG", "\u{a7}PNG\u{a7}");
        let template = Template::for_attack(&marked).unwrap();
        // The request line is text: what the editor shows there is sent.
        let head = "POST /\u{fffd} HTTP/1.1\r\nHost: h\r\n\r\n".as_bytes();
        let body = |name: &[u8], png: &[u8]| {
            [
                head,
                b"name=",
                name,
                b"&f=\x89\xff\xfe",
                png,
                b"\xef\xbf\xbd\xc3",
            ]
            .concat()
        };
        assert_eq!(template.render_bytes(&[None, None]), body(b"ab", b"PNG"));
        assert_eq!(
            template.render_wire(&[Some("x y".into()), None]),
            body(b"x y", b"PNG")
        );
        assert_eq!(
            template.render_bytes(&[None, Some(b"\xfd")]),
            body(b"ab", b"\xfd")
        );
        // Without a capture the text is all there is.
        let unknown = "POST / HTTP/1.1\r\n\r\n\u{a7}a\u{a7}\u{fffd}never captured";
        assert_eq!(
            Template::for_attack(unknown).unwrap(),
            Template::parse(unknown).unwrap()
        );
    }

    fn set(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    fn reqs(attacks: &[Attack]) -> Vec<&str> {
        attacks.iter().map(|a| a.request.as_str()).collect()
    }

    #[test]
    fn hash_rules_hash_the_low_byte_of_each_character() {
        // Recorded from Burp in qa/intruder-hash-r1 (#907).
        let sha1 = |p: &str| process(p, &[Processor::Sha1]).unwrap();
        assert_eq!(sha1("é"), "1599e9fa41ec68c80230491902786bee889f5bcb");
        assert_eq!(sha1("日本"), "79de7b9d160ecc3ded72f9eba9d33b438271bd4e");
        assert_eq!(sha1(""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(
            process("é", &[Processor::Md5]).unwrap(),
            "3406877694691ddd1dfb0aca54681407"
        );
        assert_eq!(
            process("日本", &[Processor::Sha256]).unwrap(),
            "fc992e047d1d2e25eec1631a62a6bcbc45b5b69eaae71556e24f20e747bffbfc"
        );
        // ASCII is unchanged by the byte mapping.
        assert_eq!(sha1("abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
        // Outside the BMP: U+1F600 is the Java chars D83D DE00, so the
        // bytes 3D 00.
        assert_eq!(
            sha1("\u{1F600}"),
            "1fa13ca565dc9b5105d70a528d26a6fc7a57049e"
        );
    }

    #[test]
    fn parse_splits_positions_and_render_strips_markers() {
        let t = Template::parse("a§1§b§2§c").unwrap();
        assert_eq!(t.positions(), 2);
        assert_eq!(t.render(&[None, None]), "a1b2c");
        assert_eq!(t.render(&[Some("x"), None]), "axb2c");
        assert!(!t.render(&[None, None]).contains(MARK));
    }

    #[test]
    fn unbalanced_marker_is_rejected() {
        assert!(Template::parse("a§1§b§2c").is_err());
    }

    #[test]
    fn sniper_walks_each_position_with_the_others_untouched() {
        let t = Template::parse("a§1§b§2§c").unwrap();
        let out = requests(&t, AttackType::Sniper, &[set(&["x", "y"])], 100).unwrap();
        assert_eq!(reqs(&out), ["axb2c", "ayb2c", "a1bxc", "a1byc"]);
        assert_eq!(out[0].payloads, vec![Some("x".to_string()), None]);
        assert_eq!(count(AttackType::Sniper, 2, &[2]), Some(4));
    }

    #[test]
    fn battering_ram_puts_one_payload_everywhere() {
        let t = Template::parse("a§1§b§2§c").unwrap();
        let out = requests(&t, AttackType::BatteringRam, &[set(&["x", "y"])], 100).unwrap();
        assert_eq!(reqs(&out), ["axbxc", "aybyc"]);
    }

    #[test]
    fn pitchfork_walks_in_lock_step_and_stops_at_the_shortest_set() {
        let t = Template::parse("a§1§b§2§c").unwrap();
        let out = requests(
            &t,
            AttackType::Pitchfork,
            &[set(&["x", "y", "z"]), set(&["1", "2"])],
            100,
        )
        .unwrap();
        assert_eq!(reqs(&out), ["axb1c", "ayb2c"]);
    }

    #[test]
    fn cluster_bomb_tries_every_combination_first_position_fastest() {
        let t = Template::parse("a§1§b§2§c").unwrap();
        let out = requests(
            &t,
            AttackType::ClusterBomb,
            &[set(&["A", "B"]), set(&["1", "2"])],
            100,
        )
        .unwrap();
        assert_eq!(reqs(&out), ["aAb1c", "aBb1c", "aAb2c", "aBb2c"]);

        let t3 = Template::parse("§a§§b§§c§").unwrap();
        let sets = [set(&["1", "2"]), set(&["3", "4"]), set(&["5", "6"])];
        assert_eq!(
            requests(&t3, AttackType::ClusterBomb, &sets, 100)
                .unwrap()
                .len(),
            8
        );
    }

    #[test]
    fn bad_input_is_reported_not_swallowed() {
        let t = Template::parse("a§1§b§2§c").unwrap();
        assert!(
            requests(&t, AttackType::Pitchfork, &[set(&["x"])], 100).is_err(),
            "needs two sets"
        );
        assert!(
            requests(&t, AttackType::Sniper, &[set(&[])], 100).is_err(),
            "empty set"
        );
        assert!(
            requests(
                &t,
                AttackType::ClusterBomb,
                &[set(&["a", "b"]), set(&["c", "d"])],
                3
            )
            .is_err(),
            "over the limit"
        );
        assert!(
            requests(
                &Template::parse("no positions").unwrap(),
                AttackType::Sniper,
                &[set(&["x"])],
                100
            )
            .is_err()
        );
        assert_eq!(
            count(AttackType::ClusterBomb, 2, &[usize::MAX, 2]),
            None,
            "overflow"
        );
    }

    #[test]
    fn add_and_clear_markers() {
        let text = "GET /a?b=1 HTTP/1.1";
        let marked = add_marker(text, 9, 10).unwrap();
        assert_eq!(marked, "GET /a?b=§1§ HTTP/1.1");
        assert_eq!(clear_markers(&marked), text);
        assert!(
            add_marker(&marked, 9, 12).is_err(),
            "selection contains a marker"
        );
        assert!(
            add_marker(&marked, 11, 12).is_err(),
            "selection sits inside a position"
        );
        assert!(add_marker(text, 5, 99).is_err(), "out of range");
    }

    #[test]
    fn auto_mark_covers_query_cookie_form_and_json() {
        let get = "GET /p?a=1&b=2 HTTP/1.1\r\nHost: h\r\nCookie: s=abc; t=9\r\n\r\n";
        assert_eq!(
            auto_mark(get),
            "GET /p?a=§1§&b=§2§ HTTP/1.1\r\nHost: h\r\nCookie: s=§abc§; t=§9§\r\n\r\n"
        );

        let form =
            "POST /l HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nu=bob&p=pw";
        assert!(auto_mark(form).ends_with("\r\n\r\nu=§bob§&p=§pw§"));

        let json = "POST /l HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"u\":\"bob\",\"n\":5,\"ok\":true}";
        assert!(auto_mark(json).ends_with("{\"u\":\"§bob§\",\"n\":§5§,\"ok\":§true§}"));

        // Existing markers are replaced, not nested.
        assert_eq!(
            auto_mark("GET /p?a=§1§ HTTP/1.1\r\n\r\n"),
            "GET /p?a=§1§ HTTP/1.1\r\n\r\n"
        );
    }

    /// "Append to base parameter value": the position is after the value.
    #[test]
    fn auto_mark_appending_keeps_each_value_before_its_position() {
        assert_eq!(
            auto_mark_appending("GET /p?a=1&b=2 HTTP/1.1\r\nHost: h\r\n\r\n"),
            "GET /p?a=1§§&b=2§§ HTTP/1.1\r\nHost: h\r\n\r\n"
        );
    }

    // ---------- payload sources (C-03) ----------

    fn temp_file(name: &str, contents: &str) -> std::path::PathBuf {
        let path =
            std::env::temp_dir().join(format!("webprobe-intruder-{}-{name}", std::process::id()));
        std::fs::write(&path, contents).unwrap();
        path
    }

    #[test]
    fn simple_list_generates_verbatim_in_order() {
        let source = PayloadSource::SimpleList {
            items: set(&["admin", "root", ""]),
        };
        assert_eq!(source.generate(), ["admin", "root", ""]);
        assert_eq!(source.len(), 3);
    }

    #[test]
    fn runtime_file_reads_lines_keeps_blanks_and_trims_cr() {
        let path = temp_file("payloads.txt", "one\r\ntwo\n\nthree\n");
        let source = PayloadSource::RuntimeFile {
            path: path.to_string_lossy().into_owned(),
        };
        assert_eq!(source.generate(), ["one", "two", "", "three"]);
        assert_eq!(source.len(), 4);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn runtime_file_missing_is_empty_not_a_panic() {
        let path = std::env::temp_dir().join(format!(
            "webprobe-intruder-{}-missing.txt",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let source = PayloadSource::RuntimeFile {
            path: path.to_string_lossy().into_owned(),
        };
        assert!(source.generate().is_empty());
        assert_eq!(source.len(), 0);
    }

    fn numbers(
        from: &str,
        to: &str,
        step: &str,
        base: NumberBase,
        digits: (usize, usize, usize, usize),
    ) -> PayloadSource {
        PayloadSource::Numbers {
            random: false,
            from: from.into(),
            to: to.into(),
            step: step.into(),
            how_many: 0,
            base,
            min_digits: digits.0,
            max_int_digits: digits.1,
            fraction_digits: digits.2,
            max_fraction_digits: digits.3,
        }
    }

    #[test]
    fn numbers_write_like_java_number_format() {
        // JDK NumberFormat, grouping off, HALF_EVEN (qa/.../reflection/numfmt.txt):
        // (min int, max int, min frac, max frac), value, text.
        type Case = ((usize, usize, usize, usize), &'static str, &'static str);
        let cases: &[Case] = &[
            ((0, 0, 0, 0), "5", "0"),
            ((0, 0, 0, 0), "-5", "-0"),
            ((0, 127, 0, 0), "1.5", "2"),
            ((0, 127, 0, 0), "2.5", "2"),
            ((0, 127, 0, 0), "-0.4", "-0"),
            ((0, 127, 0, 0), "-100.75", "-101"),
            ((0, 127, 0, 127), "0.5", ".5"),
            ((0, 127, 0, 127), "-0.4", "-.4"),
            ((1, 127, 0, 2), "0.125", "0.12"),
            ((1, 127, 0, 2), "0.0001", "0"),
            ((3, 127, 2, 2), "0", "000.00"),
            ((3, 127, 2, 2), "-0.4", "-000.40"),
            ((0, 2, 0, 3), "12345", "45"),
            ((0, 2, 0, 3), "100", "00"),
            ((0, 2, 0, 3), "-100.75", "-00.75"),
            ((0, 2, 0, 3), "3.14159", "3.142"),
            ((4, 3, 1, 1), "12345", "2345.0"),
            ((4, 3, 1, 1), "-100.75", "-0100.8"),
            ((0, 1, 0, 0), "100", "0"),
            ((2, 2, 0, 0), "-100.75", "-01"),
        ];
        for ((min_i, max_i, min_f, max_f), value, want) in cases {
            let v = Dec::parse(value).unwrap();
            assert_eq!(
                java_number_format(v, *min_i, *max_i, *min_f, *max_f),
                *want,
                "{value} with {min_i},{max_i},{min_f},{max_f}"
            );
        }
    }

    #[test]
    fn numbers_run_like_burp() {
        let d = NumberBase::Decimal;
        assert_eq!(
            numbers("8", "10", "1", d, (3, 127, 0, 0)).generate(),
            ["008", "009", "010"]
        );
        // Decimal steps are exact.
        assert_eq!(
            numbers("0", "1", "0.25", d, (1, 127, 0, 2)).generate(),
            ["0", "0.25", "0.5", "0.75", "1"]
        );
        // Counting down needs a negative step; a step away from To gives nothing.
        assert_eq!(
            numbers("3", "1", "-1", d, (0, 127, 0, 0)).generate(),
            ["3", "2", "1"]
        );
        assert!(
            numbers("3", "1", "1", d, (0, 127, 0, 0))
                .generate()
                .is_empty()
        );
        assert!(
            numbers("1", "3", "0", d, (0, 127, 0, 0))
                .generate()
                .is_empty()
        );
        // Burp's fresh panel: blank From/To read as 0, max integer digits 0.
        let fresh = PayloadSource::defaults()
            .into_iter()
            .find(|s| matches!(s, PayloadSource::Numbers { .. }))
            .unwrap();
        assert_eq!(fresh.generate(), ["0"]);
        // Unreadable text counts as 0, as Burp's panel stores it.
        assert_eq!(
            numbers("x", "1", "1", d, (0, 127, 0, 0)).generate(),
            ["0", "1"]
        );
    }

    #[test]
    fn numbers_hex_like_burp() {
        let h = NumberBase::Hex;
        // Fields are hex text; output is lowercase, padded at the front.
        assert_eq!(
            numbers("a", "c", "1", h, (2, 127, 0, 0)).generate(),
            ["0a", "0b", "0c"]
        );
        // Burp cuts the hex text to its FIRST max digits (burp.Zccg.ZrC).
        assert_eq!(
            numbers("1ff", "1ff", "1", h, (0, 2, 0, 0)).generate(),
            ["1f"]
        );
        // A negative value is padded before its sign, as Burp's StringBuilder does.
        assert_eq!(
            numbers("-a", "-a", "1", h, (4, 127, 0, 0)).generate(),
            ["00-a"]
        );
        // A fractional step is refused in hex mode.
        assert!(
            numbers("1", "5", "0.5", h, (0, 127, 0, 0))
                .generate()
                .is_empty()
        );
    }

    #[test]
    fn numbers_random_stay_in_range() {
        let source = PayloadSource::Numbers {
            random: true,
            from: "10".into(),
            to: "20".into(),
            step: "1".into(),
            how_many: 50,
            base: NumberBase::Decimal,
            min_digits: 0,
            max_int_digits: 127,
            fraction_digits: 0,
            max_fraction_digits: 0,
        };
        let out = source.generate();
        assert_eq!(out.len(), 50);
        assert_eq!(source.len(), 50);
        assert!(
            out.iter()
                .all(|v| (10..=20).contains(&v.parse::<i64>().unwrap()))
        );
    }

    #[test]
    fn numbers_load_old_integer_projects() {
        let old = r#"{"Numbers":{"from":1,"to":3,"step":1,"base":"Decimal","min_digits":2,"fraction_digits":0}}"#;
        let source: PayloadSource = serde_json::from_str(old).unwrap();
        assert_eq!(source.generate(), ["01", "02", "03"]);
    }

    #[test]
    fn null_case_and_frobber_payloads() {
        assert_eq!(
            PayloadSource::NullPayloads {
                count: 3,
                indefinite: false
            }
            .generate(),
            vec!["", "", ""]
        );
        let c = PayloadSource::CaseModification {
            items: vec!["peTer".into()],
            no_change: true,
            lower: true,
            upper: true,
            propername: true,
            proper_name: true,
        };
        // Burp's generator order (burp.Zcc6, 2026.7.1): unchanged, ProperName,
        // Propername, upper, lower.
        assert_eq!(
            c.generate(),
            vec!["peTer", "PeTer", "Peter", "PETER", "peter"]
        );
        assert_eq!(c.len(), 5);
        let f = PayloadSource::CharacterFrobber {
            base: Some("ab1".into()),
        };
        assert_eq!(f.generate(), vec!["bb1", "ac1", "ab2"]);
    }

    #[test]
    fn brute_forcer_is_lexicographic_with_the_charset_as_given() {
        let source = PayloadSource::BruteForcer {
            charset: "ba".into(),
            min_len: 1,
            max_len: 2,
        };
        // Live Burp 2026.7.3 (and burp.Zcc1): the first character varies fastest.
        assert_eq!(source.generate(), ["b", "a", "bb", "ab", "ba", "aa"]);
        let zero = PayloadSource::BruteForcer {
            charset: "ab".into(),
            min_len: 0,
            max_len: 1,
        };
        assert_eq!(zero.generate(), ["", "a", "b"]);
        assert_eq!(source.len(), 6);
        assert!(
            PayloadSource::BruteForcer {
                charset: String::new(),
                min_len: 1,
                max_len: 2
            }
            .generate()
            .is_empty()
        );
    }

    #[test]
    fn brute_forcer_counts_all_and_lists_up_to_the_cap() {
        let source = PayloadSource::BruteForcer {
            charset: "abcdefghij".into(),
            min_len: 1,
            max_len: 7,
        };
        assert_eq!(source.len(), 11_111_110);
        assert_eq!(source.generate().len(), MAX_PAYLOADS);
    }

    fn dt(y: i32, m: u8, d: u8, h: u8) -> time::PrimitiveDateTime {
        time::PrimitiveDateTime::new(
            time::Date::from_calendar_date(y, time::Month::try_from(m).unwrap(), d).unwrap(),
            time::Time::from_hms(h, 0, 0).unwrap(),
        )
    }

    #[test]
    fn dates_format_like_java_date_time_formatter() {
        // JDK DateTimeFormatter.ofPattern, en_US (qa/.../reflection/datepat.txt).
        let at = [
            dt(2026, 1, 5, 0),
            dt(1999, 12, 31, 12),
            dt(2024, 2, 29, 0),
            dt(2026, 12, 27, 0),
        ];
        let cases: &[(&str, [&str; 4])] = &[
            ("M/d/yy", ["1/5/26", "12/31/99", "2/29/24", "12/27/26"]),
            (
                "MMM d, y",
                [
                    "Jan 5, 2026",
                    "Dec 31, 1999",
                    "Feb 29, 2024",
                    "Dec 27, 2026",
                ],
            ),
            (
                "E d/M/y",
                [
                    "Mon 5/1/2026",
                    "Fri 31/12/1999",
                    "Thu 29/2/2024",
                    "Sun 27/12/2026",
                ],
            ),
            (
                "E dd.MM.yyyy",
                [
                    "Mon 05.01.2026",
                    "Fri 31.12.1999",
                    "Thu 29.02.2024",
                    "Sun 27.12.2026",
                ],
            ),
            (
                "EEEE, MMMM d, uuuu",
                [
                    "Monday, January 5, 2026",
                    "Friday, December 31, 1999",
                    "Thursday, February 29, 2024",
                    "Sunday, December 27, 2026",
                ],
            ),
            (
                "D DD DDD",
                ["5 05 005", "365 365 365", "60 60 060", "361 361 361"],
            ),
            (
                "Q QQ QQQ QQQQ",
                [
                    "1 01 Q1 1st quarter",
                    "4 04 Q4 4th quarter",
                    "1 01 Q1 1st quarter",
                    "4 04 Q4 4th quarter",
                ],
            ),
            ("h:mm a", ["12:00 AM", "12:00 PM", "12:00 AM", "12:00 AM"]),
            ("K k", ["0 24", "0 12", "0 24", "0 24"]),
            (
                "'at' H 'o''clock'",
                [
                    "at 0 o'clock",
                    "at 12 o'clock",
                    "at 0 o'clock",
                    "at 0 o'clock",
                ],
            ),
            ("G GGGG GGGGG", ["AD Anno Domini A"; 4]),
            (
                "y yy yyy yyyy yyyyy",
                [
                    "2026 26 2026 2026 02026",
                    "1999 99 1999 1999 01999",
                    "2024 24 2024 2024 02024",
                    "2026 26 2026 2026 02026",
                ],
            ),
            (
                "M MM MMM MMMM MMMMM",
                [
                    "1 01 Jan January J",
                    "12 12 Dec December D",
                    "2 02 Feb February F",
                    "12 12 Dec December D",
                ],
            ),
            (
                "E EE EEE EEEE EEEEE",
                [
                    "Mon Mon Mon Monday M",
                    "Fri Fri Fri Friday F",
                    "Thu Thu Thu Thursday T",
                    "Sun Sun Sun Sunday S",
                ],
            ),
            (
                "e ee eee eeee",
                [
                    "2 02 Mon Monday",
                    "6 06 Fri Friday",
                    "5 05 Thu Thursday",
                    "1 01 Sun Sunday",
                ],
            ),
            ("w ww", ["2 02", "1 01", "9 09", "1 01"]),
            ("W", ["2", "5", "5", "5"]),
            ("F", ["1", "5", "5", "4"]),
            ("S SS SSS", ["0 00 000"; 4]),
            ("A", ["0", "43200000", "0", "0"]),
            ("[yyyy]", ["2026", "1999", "2024", "2026"]),
            ("''", ["'"; 4]),
            (
                "Y YYYY",
                ["2026 2026", "2000 2000", "2024 2024", "2027 2027"],
            ),
        ];
        for (pattern, want) in cases {
            for (a, w) in at.iter().zip(want) {
                assert_eq!(
                    java_date_format(pattern, *a, time::UtcOffset::UTC).as_deref(),
                    Some(*w),
                    "{pattern} at {a}"
                );
            }
        }
        for bad in ["{", "#", "b", "ddd", "'open"] {
            assert_eq!(
                java_date_format(bad, at[0], time::UtcOffset::UTC),
                None,
                "{bad}"
            );
        }
    }

    #[test]
    fn dates_step_like_java_time() {
        let run = |from: &str, to: &str, step, unit, preset, format: &str| {
            PayloadSource::Dates {
                from: DateText(from.into()),
                to: DateText(to.into()),
                step,
                unit,
                preset,
                format: format.into(),
                step_secs: None,
            }
            .generate()
        };
        // Inclusive of the To day.
        assert_eq!(
            run("2026-01-30", "2026-02-01", 1, DateUnit::Days, Some(5), ""),
            ["01/2026", "01/2026", "02/2026"]
        );
        // Months keep the day where they can, as plusMonths does (31 Jan -> 29 Feb -> 29 Mar).
        assert_eq!(
            run(
                "2024-01-31",
                "2024-04-30",
                1,
                DateUnit::Months,
                None,
                "yyyy-MM-dd"
            ),
            ["2024-01-31", "2024-02-29", "2024-03-29", "2024-04-29"]
        );
        assert_eq!(
            run(
                "2024-02-29",
                "2026-03-01",
                1,
                DateUnit::Years,
                None,
                "yyyy-MM-dd"
            ),
            ["2024-02-29", "2025-02-28", "2026-02-28"]
        );
        assert_eq!(
            run("2026-01-01", "2026-01-15", 1, DateUnit::Weeks, None, "d"),
            ["1", "8", "15"]
        );
        // A bad pattern or a zero step gives nothing.
        assert!(run("2026-01-01", "2026-01-02", 1, DateUnit::Days, None, "{").is_empty());
        assert!(run("2026-01-01", "2026-01-02", 0, DateUnit::Days, None, "d").is_empty());
    }

    #[test]
    fn dates_load_old_projects() {
        let old = r#"{"Dates":{"from":0,"to":172800,"step_secs":86400,"format":"%Y/%m/%d at %H"}}"#;
        let source: PayloadSource = serde_json::from_str(old).unwrap();
        assert_eq!(
            source.generate(),
            ["1970/01/01 at 00", "1970/01/02 at 00", "1970/01/03 at 00"]
        );
    }

    #[test]
    fn character_blocks_repeat_and_truncate_the_base() {
        let source = PayloadSource::CharacterBlocks {
            base: "ab".into(),
            min_len: 1,
            max_len: 3,
            step: 1,
        };
        assert_eq!(source.generate(), ["a", "ab", "aba"]);
        assert_eq!(source.len(), 3);
        assert!(
            PayloadSource::CharacterBlocks {
                base: String::new(),
                min_len: 1,
                max_len: 3,
                step: 1,
            }
            .generate()
            .is_empty()
        );
        // Burp's defaults: "A" from 100 to 1000 by 50 (burp.Zrvo, burp.Zccr).
        let blocks = PayloadSource::defaults()
            .into_iter()
            .find(|s| matches!(s, PayloadSource::CharacterBlocks { .. }))
            .unwrap()
            .generate();
        assert_eq!(blocks.len(), 19);
        assert_eq!(blocks[0], "A".repeat(100));
        assert_eq!(blocks[18], "A".repeat(1000));
    }

    #[test]
    fn substrings_cut_burps_byte_view() {
        // burp.Zu_r / Zwt4 on bytes: U+20AC is the single byte 0xAC to Burp.
        let cut = |rule| shown(process("a\u{20ac}bc", &[rule]).unwrap());
        assert_eq!(
            cut(Processor::SubstringLen {
                offset: 1,
                length: 2
            }),
            "\u{ac}b"
        );
        assert_eq!(
            cut(Processor::SubstringLen {
                offset: 9,
                length: 2
            }),
            ""
        );
        assert_eq!(
            cut(Processor::ReverseSubstring {
                offset: 1,
                length: 2
            }),
            "\u{ac}b"
        );
        assert_eq!(
            cut(Processor::ReverseSubstring {
                offset: 0,
                length: 9
            }),
            "a\u{ac}bc"
        );
    }

    #[test]
    fn frobber_and_null_follow_burp() {
        // Bytes, not characters: 0xff wraps to 0x00 (burp.Zcc0 byte++).
        let f = PayloadSource::CharacterFrobber {
            base: Some("a\u{ff}".into()),
        };
        assert_eq!(wire(&f.generate()), [&b"b\xff"[..], b"a\0"]);
        // Burp's default operates on each position's base value.
        let base_value = PayloadSource::CharacterFrobber { base: None };
        assert!(base_value.uses_position_base());
        assert_eq!(base_value.generate_for_base("az"), ["bz", "a{"]);
        let forever = PayloadSource::NullPayloads {
            count: 3,
            indefinite: true,
        };
        assert_eq!(forever.size(), Size::Endless);
        // Older projects kept the frobber's base as a plain string.
        let old: PayloadSource =
            serde_json::from_str(r#"{"CharacterFrobber":{"base":"ab"}}"#).unwrap();
        assert_eq!(old.generate(), ["bb", "ac"]);
    }

    #[test]
    fn resolve_sets_turns_each_source_into_its_list() {
        let sources = [
            PayloadSource::SimpleList {
                items: set(&["x", "y"]),
            },
            PayloadSource::Numbers {
                random: false,
                from: NumText::from(1),
                to: NumText::from(2),
                step: NumText::from(1),
                how_many: 0,
                base: NumberBase::Decimal,
                min_digits: 1,
                fraction_digits: 0,
                max_int_digits: 127,
                max_fraction_digits: 127,
            },
        ];
        assert_eq!(
            resolve_sets(&sources),
            vec![set(&["x", "y"]), set(&["1", "2"])]
        );
    }

    // ---------- payload processing (C-04) ----------

    #[test]
    fn prefix_and_suffix_wrap_the_payload() {
        let rules = [
            Processor::AddPrefix("pre".into()),
            Processor::AddSuffix("post".into()),
        ];
        assert_eq!(process("x", &rules).unwrap(), "prexpost");
    }

    #[test]
    fn match_replace_uses_capture_groups() {
        let rules = [Processor::MatchReplace {
            regex: r"(\w+)=(\d+)".into(),
            replacement: "$2=$1".into(),
        }];
        assert_eq!(process("user=123", &rules).unwrap(), "123=user");
        assert_eq!(process("nothing", &rules).unwrap(), "nothing");
    }

    /// #919 (a)-(c), from the Burp captures in qa/intruder-matchreplace-r1.
    #[test]
    fn match_replace_follows_burps_replacement_syntax() {
        let run = |regex: &str, replacement: &str, payload: &str| {
            let rules = [Processor::MatchReplace {
                regex: regex.into(),
                replacement: replacement.into(),
            }];
            process(payload, &rules).unwrap()
        };
        // Captured: whole match, group, replace-all, case sensitivity, empty matches.
        assert_eq!(run("l+", "L", "hello"), "heLo");
        assert_eq!(run("(l+)", "[$1]", "hello"), "he[ll]o");
        assert_eq!(run("l+", "[$0]", "hello"), "he[ll]o");
        assert_eq!(run("L", "X", "hello"), "hello");
        assert_eq!(run("x*", "-", "hello"), "-h-e-l-l-o-");
        // (a) captured: a lone $ or \ makes no substitution.
        assert_eq!(run("l+", "$", "hello"), "hello");
        assert_eq!(run("l+", "\\", "hello"), "hello");
        // Java reads a trailing text after a group number as text (b), and a
        // second digit only while it is still a group.
        assert_eq!(run("(l+)", "$1x", "hello"), "hellxo");
        assert_eq!(run("(l+)", "$1abc", "hello"), "hellabco");
        assert_eq!(run("(l+)", "$12", "hello"), "hell2o");
        // A named group, an escaped dollar, a group that did not take part.
        assert_eq!(run("(?P<w>l+)", "<${w}>", "hello"), "he<ll>o");
        assert_eq!(run("l+", "\\$", "hello"), "he$o");
        assert_eq!(run("(x)?l+", "[$1]", "hello"), "he[]o");
        // An unknown group or name, or a bad reference: unchanged, like a lone $.
        assert_eq!(run("l+", "$1", "hello"), "hello");
        assert_eq!(run("(l+)", "${nope}", "hello"), "hello");
        assert_eq!(run("(l+)", "$x", "hello"), "hello");
        // No match: the replacement is never read, so it is never an error.
        assert_eq!(run("z", "$", "hello"), "hello");
        // A named group that exists but took no part adds nothing; an unknown
        // name is an error (the payload stays).
        assert_eq!(run("(?P<a>x)?(l+)", "[${a}]", "hello"), "he[]o");
        assert_eq!(run("(?P<a>x)?(l+)", "[${zz}]", "hello"), "hello");
    }

    #[test]
    fn check_regex_refuses_what_the_engine_cannot_compile() {
        assert!(check_regex("l+").is_ok());
        assert!(check_regex("[").is_err());
        assert!(check_regex("(").is_err());
    }

    #[test]
    fn invalid_regex_is_skipped_not_fatal() {
        let rules = [
            Processor::MatchReplace {
                regex: "(".into(),
                replacement: "x".into(),
            },
            Processor::SkipIfMatches { regex: "[".into() },
        ];
        assert_eq!(process("keep", &rules).unwrap(), "keep");
    }

    #[test]
    fn substring_counts_from_the_end_and_clamps() {
        assert_eq!(substring("abcdef", -3, -1), "de");
        assert_eq!(substring("abcdef", 0, 3), "abc");
        assert_eq!(substring("abcdef", 2, -1), "cde");
        assert_eq!(substring("abcdef", -100, 2), "ab");
        assert_eq!(substring("abcdef", 10, 20), "");
        assert_eq!(
            process("abcdef", &[Processor::Substring { start: -1, end: 6 }]).unwrap(),
            "f"
        );
    }

    #[test]
    fn case_and_reverse_transform_the_whole_payload() {
        assert_eq!(process("aBc", &[Processor::Reverse]).unwrap(), "cBa");
        assert_eq!(process("aBc", &[Processor::Lowercase]).unwrap(), "abc");
        assert_eq!(process("aBc", &[Processor::Uppercase]).unwrap(), "ABC");
    }

    #[test]
    fn base64_encodes_and_decodes_and_survives_bad_input() {
        assert_eq!(process("hi", &[Processor::Base64Encode]).unwrap(), "aGk=");
        assert_eq!(process("aGk=", &[Processor::Base64Decode]).unwrap(), "hi");
        assert_eq!(process("!!!", &[Processor::Base64Decode]).unwrap(), "!!!");
    }

    #[test]
    fn url_encode_all_differs_from_key_encoding() {
        // Burp's Intruder URL-encode-all processor writes lowercase hex
        // (capture 08, qa/intruder-rules-r1: "a b/c" -> "%61%20%62%2f%63").
        assert_eq!(
            process("a b/c", &[Processor::UrlEncodeAll]).unwrap(),
            "%61%20%62%2f%63"
        );
        // Burp, same session (#894): key characters only, a space as `+`.
        assert_eq!(process("a b", &[Processor::UrlEncodeKey]).unwrap(), "a+b");
        assert_eq!(
            process(
                "!\"#$%&'()*+,-./09:;<=>?@AZ[\\]^_`az{|}~",
                &[Processor::UrlEncodeKey]
            )
            .unwrap(),
            "!\"%23$%25%26'()*%2b,-./09%3a%3b<%3d>%3f%40AZ[\\]^_`az{|}~"
        );
    }

    #[test]
    fn html_and_hex_encoding() {
        assert_eq!(
            process("<a&b>", &[Processor::HtmlEncode]).unwrap(),
            "&lt;a&amp;b&gt;"
        );
        assert_eq!(process("hi", &[Processor::HexEncode]).unwrap(), "6869");
        // #1118: Decode, Modify case and Hash, as Burp's own functions return
        // them (called by reflection, Burp 2026.7.1).
        let one = |v: &str, p: Processor| process(v, &[p]).map(shown);
        assert_eq!(
            one("%61%3c%26%e9+x", Processor::UrlDecode).unwrap(),
            "a<&\u{e9} x"
        );
        assert_eq!(one("a%2Bb%zz%4", Processor::UrlDecode).unwrap(), "a+b%zz%4");
        assert_eq!(
            one("%%41%u0041%u20ac%U0041", Processor::UrlDecode).unwrap(),
            "%AA\u{ac}%U0041"
        );
        assert_eq!(
            one(
                "&#97;&lt;&amp;&#xe9;&quot;&apos;&gt;&nbsp;&bogus;&#x;",
                Processor::HtmlDecode
            )
            .unwrap(),
            "a<&\u{e9}\"'> &bogus;\0"
        );
        assert_eq!(
            one("&#65&#x42;&#0;&#300;&AMP;&lt", Processor::HtmlDecode).unwrap(),
            "&#65B\0,&&lt"
        );
        assert_eq!(
            one("&copy;&Agrave;&euro;&#99999999999;", Processor::HtmlDecode).unwrap(),
            "\u{a9}\u{e0}&euro;\u{ff}"
        );
        assert_eq!(one("YTwm6Q", Processor::Base64Decode).unwrap(), "a<&\u{e9}");
        assert_eq!(one("YW Jj\nZA==", Processor::Base64Decode).unwrap(), "abcd");
        assert_eq!(
            one("613c26e9", Processor::Base64Decode).unwrap(),
            "\u{eb}]\u{dc}\u{db}\u{a7}\u{bd}"
        );
        // A Base64 decode that fails ends the pipeline with the value so far.
        assert_eq!(
            process(
                "YW-_",
                &[
                    Processor::AddPrefix("p".into()),
                    Processor::Base64Decode,
                    Processor::AddSuffix("s".into())
                ]
            )
            .unwrap(),
            "pYW-_"
        );
        assert_eq!(one("YQ=", Processor::Base64Decode).unwrap(), "YQ=");
        assert_eq!(one("613c26e9", Processor::HexDecode).unwrap(), "a<&\u{e9}");
        assert_eq!(one("61ZZ3", Processor::HexDecode).unwrap(), "aZZ3");
        assert_eq!(
            one("\u{c9}COLE \u{e9}te", Processor::Lowercase).unwrap(),
            "\u{c9}cole \u{e9}te"
        );
        assert_eq!(
            one("x1 y2-Z3_q", Processor::Propername).unwrap(),
            "X1 y2-z3_q"
        );
        assert_eq!(
            one("hello World aBc", Processor::ProperNameKeep).unwrap(),
            "Hello World aBc"
        );
        assert_eq!(
            one("abc", Processor::Hash("MD2".into())).unwrap(),
            "da853b0d3f88d99b30283a69e6ded6bb"
        );
        assert_eq!(
            one("abc", Processor::Hash("SHAKE128-256".into())).unwrap(),
            "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8"
        );
        assert_eq!(
            one("abc", Processor::Hash("SHA-512/224".into())).unwrap(),
            "4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa"
        );
        // #1118: the Encode types captured from Burp 2026.7.3.
        // Burp encodes the Latin-1 bytes (é is 0xE9, not UTF-8's C3 A9).
        assert_eq!(
            process("a<&é", &[Processor::Base64Encode]).unwrap(),
            "YTwm6Q=="
        );
        assert_eq!(
            process("a<&é", &[Processor::HexEncode]).unwrap(),
            "613c26e9"
        );
        assert_eq!(
            process("a<&é", &[Processor::UrlEncodeAll]).unwrap(),
            "%61%3c%26%e9"
        );
        assert_eq!(
            process("a<&é", &[Processor::UrlEncodeAllUnicode]).unwrap(),
            "%u0061%u003c%u0026%u00e9"
        );
        assert_eq!(
            process("A z9'\"", &[Processor::UrlEncodeAllUnicode]).unwrap(),
            "%u0041%u0020%u007a%u0039%u0027%u0022"
        );
        assert_eq!(
            process("a<&é", &[Processor::HtmlEncodeAll]).unwrap(),
            "&#97;&lt;&amp;&#233;"
        );
        assert_eq!(
            process("A z9'\"", &[Processor::HtmlEncodeAll]).unwrap(),
            "&#65;&#32;&#122;&#57;&apos;&quot;"
        );
        assert_eq!(
            process("a<&é", &[Processor::HtmlEncodeAllNumeric]).unwrap(),
            "&#97;&#60;&#38;&#233;"
        );
        assert_eq!(
            process("A z9'\"", &[Processor::HtmlEncodeAllNumeric]).unwrap(),
            "&#65;&#32;&#122;&#57;&#39;&#34;"
        );
        // Low bytes, read from Burp's own encoders by reflection (2026.7.1).
        assert_eq!(
            process("\0\n", &[Processor::HtmlEncodeAllHex]).unwrap(),
            "&#x00;&#x0a;"
        );
        assert_eq!(
            process("\0\n", &[Processor::HtmlEncodeAll]).unwrap(),
            "&#0;&#10;"
        );
        assert_eq!(
            process("\0\n", &[Processor::UrlEncodeAllUnicode]).unwrap(),
            "%u0000%u000a"
        );
        assert_eq!(
            process("\0", &[Processor::Constructed(Platform::MySql)]).unwrap(),
            "concat(char(0))"
        );
        assert_eq!(
            process("a<&é", &[Processor::HtmlEncodeAllHex]).unwrap(),
            "&#x61;&#x3c;&#x26;&#xe9;"
        );
        assert_eq!(
            process("A z9'\"", &[Processor::HtmlEncodeAllHex]).unwrap(),
            "&#x41;&#x20;&#x7a;&#x39;&#x27;&#x22;"
        );
        let built = |p| process("abc", &[Processor::Constructed(p)]).unwrap();
        assert_eq!(built(Platform::JavaScript), "String.fromCharCode(97,98,99)");
        assert_eq!(built(Platform::SqlServer), "char(97)+char(98)+char(99)");
        assert_eq!(built(Platform::Oracle), "chr(97)||chr(98)||chr(99)");
        assert_eq!(built(Platform::MySql), "concat(char(97),char(98),char(99))");
        assert_eq!(
            process("A z9'\"<", &[Processor::Constructed(Platform::Oracle)]).unwrap(),
            "chr(65)||chr(32)||chr(122)||chr(57)||chr(39)||chr(34)||chr(60)"
        );
        assert_eq!(
            process("A z9'\"<", &[Processor::Constructed(Platform::JavaScript)]).unwrap(),
            "String.fromCharCode(65,32,122,57,39,34,60)"
        );
    }

    #[test]
    fn hashes_match_known_vectors() {
        assert_eq!(
            process("abc", &[Processor::Md5]).unwrap(),
            "900150983cd24fb0d6963f7d28e17f72"
        );
        assert_eq!(
            process("abc", &[Processor::Sha1]).unwrap(),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            process("abc", &[Processor::Sha256]).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn skip_rule_drops_the_payload() {
        let rules = [Processor::SkipIfMatches {
            regex: r"\d+".into(),
        }];
        assert_eq!(process("abc123", &rules), None);
        assert_eq!(process("abc", &rules).as_deref(), Some("abc"));
    }

    #[test]
    fn pipeline_order_is_respected() {
        let encode_then_prefix = [Processor::Base64Encode, Processor::AddPrefix("x".into())];
        let prefix_then_encode = [Processor::AddPrefix("x".into()), Processor::Base64Encode];
        assert_eq!(process("hi", &encode_then_prefix).unwrap(), "xaGk=");
        assert_eq!(process("hi", &prefix_then_encode).unwrap(), "eGhp");
        assert_ne!(
            process("hi", &encode_then_prefix).unwrap(),
            process("hi", &prefix_then_encode).unwrap()
        );
    }

    #[test]
    fn make_unique_dedupes_and_caps_the_set() {
        let set = set(&["a", "a", "b", "a", "c"]);
        assert_eq!(
            process_set(&set, &[Processor::MakeUnique { max: 0 }]),
            ["a", "b", "c"]
        );
        assert_eq!(
            process_set(&set, &[Processor::MakeUnique { max: 2 }]),
            ["a", "b"]
        );
    }

    #[test]
    fn process_set_without_make_unique_keeps_duplicates() {
        assert_eq!(process_set(&set(&["a", "a", "b"]), &[]), ["a", "a", "b"]);
    }

    /// #891: each set runs its own enabled rules, in order; a copy gets its
    /// own processed form of each final source entry, one for one.
    #[test]
    fn processing_rules_apply_per_set_and_skip_disabled_ones() {
        let mut specs = vec![
            SetSpec::List(set(&["7", "8", "x9"])),
            SetSpec::Copy {
                src: 0,
                processed: None,
            },
            SetSpec::PerPosition(vec![set(&["a"]), set(&["b"])]),
        ];
        let off = ProcessingRule {
            enabled: false,
            rule: Processor::Reverse,
        };
        let rules = vec![
            vec![
                ProcessingRule::new(Processor::SkipIfMatches { regex: "^x".into() }),
                ProcessingRule::new(Processor::AddPrefix("PRE-".into())),
                off.clone(),
                ProcessingRule::new(Processor::AddSuffix("-SUF".into())),
            ],
            vec![
                ProcessingRule::new(Processor::SkipIfMatches { regex: "7".into() }),
                ProcessingRule::new(Processor::Reverse),
                ProcessingRule::new(Processor::Lowercase),
            ],
            vec![ProcessingRule::new(Processor::Base64Encode)],
        ];
        apply_processing_rules(&mut specs, &rules).unwrap();
        assert_eq!(specs[0], SetSpec::List(set(&["PRE-7-SUF", "PRE-8-SUF"])));
        assert_eq!(
            specs[1],
            SetSpec::Copy {
                src: 0,
                processed: None,
            },
            "copies wait until their source is final"
        );
        apply_copy_rules(&mut specs, &rules);
        assert_eq!(
            specs[1],
            SetSpec::Copy {
                src: 0,
                processed: Some(set(&["fus-7-erp", "fus-8-erp"])),
            },
            "the copy runs its own rules on the processed source, one value per \
             entry; its skip rule does not drop"
        );
        assert_eq!(
            specs[2],
            SetSpec::PerPosition(vec![set(&["YQ=="]), set(&["Yg=="])])
        );
        // No rules (or none on): nothing changes, a copy stays unprocessed.
        let mut plain = vec![
            SetSpec::List(set(&["a"])),
            SetSpec::Copy {
                src: 0,
                processed: None,
            },
        ];
        let none_on = [vec![], vec![off]];
        apply_processing_rules(&mut plain, &none_on).unwrap();
        apply_copy_rules(&mut plain, &none_on);
        assert_eq!(
            plain[1],
            SetSpec::Copy {
                src: 0,
                processed: None
            }
        );
    }

    /// #891 review: Make unique dedupes the values it sees at its place in
    /// the list, so a rule after it can merge entries again, and one before
    /// it can make them distinct first.
    #[test]
    fn make_unique_dedupes_at_its_position_in_the_list() {
        let run = |rules: Vec<Processor>| {
            let mut specs = vec![SetSpec::List(set(&["a", "A", "b"]))];
            let rules = vec![rules.into_iter().map(ProcessingRule::new).collect()];
            apply_processing_rules(&mut specs, &rules).unwrap();
            specs.remove(0)
        };
        assert_eq!(
            run(vec![Processor::Lowercase, Processor::MakeUnique { max: 0 }]),
            SetSpec::List(set(&["a", "b"]))
        );
        assert_eq!(
            run(vec![Processor::MakeUnique { max: 0 }, Processor::Lowercase]),
            SetSpec::List(set(&["a", "a", "b"])),
            "deduped before the case change, so both a and A survive it"
        );
        assert_eq!(
            run(vec![Processor::MakeUnique { max: 2 }]),
            SetSpec::List(set(&["a", "A"]))
        );
    }

    /// #891 review: a saved rule with a bad regex, or rules that could not
    /// run, refuse the attack instead of being skipped quietly.
    #[test]
    fn rules_that_cannot_run_refuse_the_attack() {
        let mut specs = vec![SetSpec::List(set(&["a"]))];
        let bad = vec![vec![ProcessingRule::new(Processor::SkipIfMatches {
            regex: "(".into(),
        })]];
        let err = apply_processing_rules(&mut specs, &bad)
            .unwrap_err()
            .to_string();
        assert!(
            err.starts_with("Payload set 1: the rule \"Skip if matches regex: (\""),
            "{err}"
        );
        assert_eq!(
            specs[0],
            SetSpec::List(set(&["a"])),
            "nothing was processed"
        );
        // A disabled bad rule is not checked.
        let off = vec![vec![ProcessingRule {
            enabled: false,
            rule: Processor::SkipIfMatches { regex: "(".into() },
        }]];
        apply_processing_rules(&mut specs, &off).unwrap();

        let mut copy_of_copy = vec![
            SetSpec::PerPosition(vec![set(&["a"])]),
            SetSpec::Copy {
                src: 0,
                processed: None,
            },
        ];
        let err = apply_processing_rules(
            &mut copy_of_copy,
            &[vec![], vec![ProcessingRule::new(Processor::Reverse)]],
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("set 1) is not a list"), "{err}");

        let mut long = vec![SetSpec::List(vec!["x".to_string(); MAX_PAYLOADS + 1])];
        let err =
            apply_processing_rules(&mut long, &[vec![ProcessingRule::new(Processor::Reverse)]])
                .unwrap_err()
                .to_string();
        assert!(err.contains("at most"), "{err}");
    }

    /// #891 review: the counts follow skip rules and Make unique; other
    /// rules leave them to the raw lists.
    #[test]
    fn counts_follow_rules_that_change_how_many_payloads_there_are() {
        let request = "GET /?a=§1§&b=§2§ HTTP/1.1\r\nHost: x\r\n\r\n";
        let sources = [
            PayloadSource::SimpleList {
                items: set(&["a", "a", "b", "skip"]),
            },
            PayloadSource::SimpleList {
                items: set(&["1", "2"]),
            },
        ];
        let rules = vec![
            vec![
                ProcessingRule::new(Processor::SkipIfMatches {
                    regex: "^skip$".into(),
                }),
                ProcessingRule::new(Processor::MakeUnique { max: 0 }),
            ],
            vec![ProcessingRule::new(Processor::Reverse)],
        ];
        assert!(rules_change_count(&rules[0]) && !rules_change_count(&rules[1]));
        let (sets, text) = processed_counts(request, AttackType::ClusterBomb, &sources, &rules);
        assert_eq!(sets, [Some(2), Some(2)]);
        assert_eq!(text, "4");
        let bad = vec![vec![ProcessingRule::new(Processor::SkipIfMatches {
            regex: "(".into(),
        })]];
        assert_eq!(
            processed_counts(request, AttackType::ClusterBomb, &sources, &bad).1,
            "-"
        );
    }

    #[test]
    fn process_set_drops_skipped_payloads() {
        let rules = [
            Processor::SkipIfMatches {
                regex: r"^\d".into(),
            },
            Processor::AddPrefix("u_".into()),
        ];
        assert_eq!(
            process_set(&set(&["bob", "1eve", "eve"]), &rules),
            ["u_bob", "u_eve"]
        );
    }

    #[test]
    fn open_ended_number_ranges_are_counted_not_listed() {
        let source = PayloadSource::Numbers {
            random: false,
            from: NumText::from(0),
            to: NumText::from(i64::MAX),
            step: NumText::from(1),
            how_many: 0,
            base: NumberBase::Decimal,
            min_digits: 1,
            fraction_digits: 0,
            max_int_digits: 127,
            max_fraction_digits: 127,
        };
        let counted = source.counted().unwrap().unwrap();
        assert_eq!(counted.size(), Size::Of(1 << 63));
        assert_eq!(
            counted.get((1 << 63) - 1).as_deref(),
            Some("9223372036854775807")
        );
        assert_eq!(counted.get(1 << 63), None);
    }

    #[test]
    fn skip_rules_see_the_value_after_earlier_rules() {
        let rules = [
            Processor::Base64Encode,
            Processor::SkipIfMatches {
                regex: "^aG".into(),
            },
        ];
        assert_eq!(process("hi", &rules), None, "skipped after encoding");
        assert_eq!(
            process(
                "hi",
                &[
                    Processor::SkipIfMatches {
                        regex: "^aG".into()
                    },
                    Processor::Base64Encode
                ]
            )
            .as_deref(),
            Some("aGk="),
            "skip runs before the encoding when listed first"
        );
    }

    #[test]
    fn processed_sets_feed_the_attack_matrix() {
        let template = Template::parse("u=§a§&p=§b§").unwrap();
        let sources = [
            PayloadSource::Numbers {
                random: false,
                from: NumText::from(1),
                to: NumText::from(3),
                step: NumText::from(1),
                how_many: 0,
                base: NumberBase::Decimal,
                min_digits: 2,
                fraction_digits: 0,
                max_int_digits: 127,
                max_fraction_digits: 127,
            },
            PayloadSource::SimpleList {
                items: set(&["x", "y"]),
            },
        ];
        let rules = [Processor::AddPrefix("v".into())];
        let sets: Vec<Vec<String>> = resolve_sets(&sources)
            .iter()
            .map(|set| process_set(set, &rules))
            .collect();
        assert_eq!(sets, vec![set(&["v01", "v02", "v03"]), set(&["vx", "vy"])]);

        let attacks = requests(&template, AttackType::ClusterBomb, &sets, 100).unwrap();
        assert_eq!(attacks.len(), 6);
        assert_eq!(attacks[0].request, "u=v01&p=vx");
        assert_eq!(attacks[5].request, "u=v03&p=vy");
        assert_eq!(count(AttackType::ClusterBomb, 2, &[3, 2]), Some(6));
    }

    // ---------- C-03 remaining payload types ----------

    fn lists8(parts: &[&[&str]]) -> Vec<Vec<String>> {
        let mut v: Vec<Vec<String>> = parts.iter().map(|p| set(p)).collect();
        v.resize(8, Vec::new());
        v
    }

    #[test]
    fn custom_iterator_varies_position_one_fastest_with_separators() {
        let mut seps = vec![String::new(); 8];
        seps[0] = "-".into();
        let src = PayloadSource::CustomIterator {
            lists: lists8(&[&["a", "b"], &["1", "2"]]),
            separators: seps.clone(),
        };
        assert_eq!(src.generate(), ["a-1", "b-1", "a-2", "b-2"]);
        assert_eq!(src.len(), 4);
        // An empty first position is skipped without losing position 2's
        // first item (Burp's odometer starts at -1 and would skip "x").
        let src = PayloadSource::CustomIterator {
            lists: lists8(&[&[], &["x", "y"]]),
            separators: seps,
        };
        assert_eq!(src.generate(), ["-x", "-y"]);
        assert_eq!(src.len(), 2);
        let none = PayloadSource::CustomIterator {
            lists: lists8(&[]),
            separators: vec![String::new(); 8],
        };
        assert!(none.generate().is_empty());
        assert_eq!(none.len(), 0);
    }

    #[test]
    fn character_substitution_uses_burps_table_and_bit_order() {
        assert_eq!(
            default_substitutions()[..9]
                .iter()
                .map(|(f, t)| format!("{f}{t}"))
                .collect::<Vec<_>>(),
            ["a4", "b8", "e3", "g6", "i1", "o0", "s5", "t7", "z2"]
        );
        assert_eq!(default_substitutions().len(), 16);
        let src = PayloadSource::CharacterSubstitution {
            items: set(&["ab", "", "Be", "xyz"]),
            rules: default_substitutions(),
            case_sensitive: false,
        };
        assert_eq!(
            src.generate(),
            ["ab", "4b", "a8", "48", "Be", "8e", "B3", "83", "xyz", "xy2"]
        );
        assert_eq!(src.len(), 10);
        let cs = PayloadSource::CharacterSubstitution {
            items: set(&["Be"]),
            rules: default_substitutions(),
            case_sensitive: true,
        };
        assert_eq!(cs.generate(), ["Be", "B3"]);
        assert_eq!(cs.len(), 2);
    }

    #[test]
    fn bit_flipper_flips_each_selected_bit_of_each_byte() {
        let all = PayloadSource::BitFlipper {
            base: Some("A".into()),
            hex: false,
            mask: 0xFF,
        };
        assert_eq!(
            wire(&all.generate()),
            [b"@", b"C", b"E", b"I", b"Q", b"a", b"\x01", b"\xC1"]
        );
        assert_eq!(all.len(), 8);
        let two = PayloadSource::BitFlipper {
            base: Some("AB".into()),
            hex: false,
            mask: 0b11,
        };
        assert_eq!(two.generate(), ["@B", "CB", "AC", "A@"]);
        let hex = PayloadSource::BitFlipper {
            base: Some("41ff".into()),
            hex: true,
            mask: 0b11,
        };
        assert_eq!(hex.generate(), ["40ff", "43ff", "41fe", "41fd"]);
        assert_eq!(hex.len(), 4);
        // Non-hex pairs are skipped.
        let bad = PayloadSource::BitFlipper {
            base: Some("zz41".into()),
            hex: true,
            mask: 1,
        };
        assert_eq!(bad.generate(), ["zz40"]);
        // Base value of the payload position.
        let pos = PayloadSource::BitFlipper {
            base: None,
            hex: false,
            mask: 1,
        };
        assert_eq!(pos.generate_for_base("ab"), ["`b", "ac"]);
        assert_eq!(
            pos.validate(AttackType::BatteringRam, 0, std::slice::from_ref(&pos))
                .unwrap_err(),
            IntruderError::BitFlipperBaseUnsupported
        );
        let none = PayloadSource::BitFlipper {
            base: None,
            hex: false,
            mask: 0,
        };
        assert_eq!(
            none.validate(AttackType::Sniper, 0, std::slice::from_ref(&none)),
            Err(IntruderError::NoBitsSelected)
        );
    }

    #[test]
    fn username_generator_follows_burps_scheme_state_machine() {
        let src = PayloadSource::UsernameGenerator {
            items: set(&["Peter Wiener"]),
            max_per_item: 14,
        };
        assert_eq!(
            src.generate(),
            [
                "PeterWiener",
                "Peter.Wiener",
                "WienerPeter",
                "Wiener.Peter",
                "Peter",
                "Wiener",
                "PeterW",
                "Peter.W",
                "WPeter",
                "W.Peter",
                "PWiener",
                "P.Wiener",
                "WienerP",
                "Wiener.P",
            ]
        );
        let mail = PayloadSource::UsernameGenerator {
            items: set(&["john.smith@example.org"]),
            max_per_item: 2,
        };
        assert_eq!(
            mail.generate(),
            ["johnsmith@example.org", "john.smith@example.org"]
        );
        let single = PayloadSource::UsernameGenerator {
            items: set(&["admin", "  "]),
            max_per_item: 0,
        };
        assert_eq!(single.generate(), ["admin", "a", "ad", "adm", "admi"]);
        // The default cap is 50 per item and the whole scheme ends on its own.
        let full = PayloadSource::UsernameGenerator {
            items: set(&["Peter Wiener"]),
            max_per_item: 50,
        };
        assert_eq!(full.len(), 50);
        let empty = PayloadSource::UsernameGenerator {
            items: Vec::new(),
            max_per_item: 50,
        };
        assert_eq!(
            empty.validate(AttackType::Sniper, 0, &[]),
            Err(IntruderError::NoListItems)
        );
    }

    #[test]
    fn ecb_block_shuffler_inserts_sorted_distinct_blocks_at_each_boundary() {
        let src = PayloadSource::EcbBlockShuffler {
            base: Some("AABBAA".into()),
            hex: false,
            block_size: 2,
            extra: Vec::new(),
        };
        assert_eq!(
            src.generate(),
            [
                "AAAABBAA", "BBAABBAA", "AAAABBAA", "AABBBBAA", "AABBAAAA", "AABBBBAA", "AABBAAAA",
                "AABBAABB"
            ]
        );
        assert_eq!(src.len(), 8);
        let hex = PayloadSource::EcbBlockShuffler {
            base: Some("0011".into()),
            hex: true,
            block_size: 1,
            extra: set(&["22"]),
        };
        assert_eq!(
            hex.generate(),
            [
                "000011", "110011", "220011", "000011", "001111", "002211", "001100", "001111",
                "001122"
            ]
        );
        let src = PayloadSource::EcbBlockShuffler {
            base: None,
            hex: true,
            block_size: 8,
            extra: Vec::new(),
        };
        assert_eq!(
            src.validate(AttackType::BatteringRam, 0, &[]),
            Err(IntruderError::BatteringRamUnsupported)
        );
        let zero = PayloadSource::EcbBlockShuffler {
            base: None,
            hex: true,
            block_size: 0,
            extra: Vec::new(),
        };
        assert_eq!(
            zero.validate(AttackType::Sniper, 0, &[]),
            Err(IntruderError::InvalidBlockSize)
        );
    }

    #[test]
    fn new_types_sit_at_their_burp_positions() {
        let labels: Vec<&str> = PayloadSource::defaults()
            .iter()
            .map(PayloadSource::label)
            .collect();
        assert_eq!(
            labels,
            [
                "Simple list",
                "Runtime file",
                "Custom iterator",
                "Character substitution",
                "Case modification",
                "Recursive grep",
                "Illegal Unicode",
                "Character blocks",
                "Numbers",
                "Dates",
                "Brute forcer",
                "Null payloads",
                "Character frobber",
                "Bit flipper",
                "Username generator",
                "ECB block shuffler",
                "Extension-generated",
                "Copy other payload",
                "Collaborator payloads",
            ]
        );
    }

    #[test]
    fn processed_copy_keeps_its_own_value_and_the_source_keeps_its_own() {
        let template = Template::parse("a=§1§&b=§2§").unwrap();
        let sources = [
            PayloadSource::SimpleList {
                items: set(&["x", "y"]),
            },
            PayloadSource::CopyOtherPayload { from_position: 1 },
        ];
        let mut specs = resolve_specs(&template, AttackType::Pitchfork, &sources).unwrap();
        // No processor: the map is empty and the copy is the source value.
        let plain = requests_specs(&template, AttackType::Pitchfork, &specs, 100).unwrap();
        assert_eq!(reqs(&plain), ["a=x&b=x", "a=y&b=y"]);
        specs[1] = SetSpec::Copy {
            src: 0,
            processed: Some(vec!["X!".into(), "Y!".into()]),
        };
        let r = requests_specs(&template, AttackType::Pitchfork, &specs, 100).unwrap();
        assert_eq!(reqs(&r), ["a=x&b=X!", "a=y&b=Y!"]);

        let template = Template::parse("§a§§b§§c§").unwrap();
        let sources = [
            PayloadSource::SimpleList {
                items: set(&["x", "y"]),
            },
            PayloadSource::CopyOtherPayload { from_position: 1 },
            PayloadSource::SimpleList {
                items: set(&["1", "2"]),
            },
        ];
        let mut specs = resolve_specs(&template, AttackType::ClusterBomb, &sources).unwrap();
        specs[1] = SetSpec::Copy {
            src: 0,
            processed: Some(vec!["X".into(), "Y".into()]),
        };
        let r = requests_specs(&template, AttackType::ClusterBomb, &specs, 100).unwrap();
        assert_eq!(reqs(&r), ["xX1", "yY1", "xX2", "yY2"]);
    }

    #[test]
    fn copy_other_payload_follows_its_source_without_multiplying() {
        let template = Template::parse("a=§1§&b=§2§").unwrap();
        let sources = [
            PayloadSource::SimpleList {
                items: set(&["x", "y"]),
            },
            PayloadSource::CopyOtherPayload { from_position: 1 },
        ];
        let specs = resolve_specs(&template, AttackType::Pitchfork, &sources).unwrap();
        assert_eq!(count_specs(AttackType::Pitchfork, 2, &specs), Some(2));
        let r = requests_specs(&template, AttackType::Pitchfork, &specs, 100).unwrap();
        assert_eq!(reqs(&r), ["a=x&b=x", "a=y&b=y"]);

        let template = Template::parse("§a§§b§§c§").unwrap();
        let sources = [
            PayloadSource::SimpleList {
                items: set(&["x", "y"]),
            },
            PayloadSource::CopyOtherPayload { from_position: 1 },
            PayloadSource::SimpleList {
                items: set(&["1", "2"]),
            },
        ];
        let specs = resolve_specs(&template, AttackType::ClusterBomb, &sources).unwrap();
        assert_eq!(count_specs(AttackType::ClusterBomb, 3, &specs), Some(4));
        let r = requests_specs(&template, AttackType::ClusterBomb, &specs, 100).unwrap();
        assert_eq!(
            reqs(&r),
            ["xx1", "yy1", "xx2", "yy2"],
            "position 1 fastest, the copy follows it"
        );
        assert_eq!(
            r[0].payloads,
            vec![
                Some("x".to_string()),
                Some("x".to_string()),
                Some("1".to_string())
            ]
        );

        let one = Template::parse("§a§").unwrap();
        let copy = [PayloadSource::CopyOtherPayload { from_position: 1 }];
        assert_eq!(
            resolve_specs(&one, AttackType::Sniper, &copy),
            Err(IntruderError::CopyPayloadWrongAttack)
        );
        let two = Template::parse("§a§§b§").unwrap();
        let same = [
            PayloadSource::SimpleList { items: set(&["x"]) },
            PayloadSource::CopyOtherPayload { from_position: 2 },
        ];
        assert_eq!(
            resolve_specs(&two, AttackType::Pitchfork, &same),
            Err(IntruderError::CopyPayloadSamePosition)
        );
        let bad = [
            PayloadSource::SimpleList { items: set(&["x"]) },
            PayloadSource::CopyOtherPayload { from_position: 3 },
        ];
        assert_eq!(
            resolve_specs(&two, AttackType::Pitchfork, &bad),
            Err(IntruderError::CopyPayloadInvalidPosition)
        );
        let dep = [
            PayloadSource::CopyOtherPayload { from_position: 2 },
            PayloadSource::CopyOtherPayload { from_position: 1 },
        ];
        assert_eq!(
            resolve_specs(&two, AttackType::Pitchfork, &dep),
            Err(IntruderError::CopyPayloadDependent)
        );
    }

    #[test]
    fn sniper_runs_base_value_generators_per_position() {
        let template = Template::parse("x=§A§&y=§b§").unwrap();
        let sources = [PayloadSource::BitFlipper {
            base: None,
            hex: false,
            mask: 1,
        }];
        let specs = resolve_specs(&template, AttackType::Sniper, &sources).unwrap();
        assert_eq!(count_specs(AttackType::Sniper, 2, &specs), Some(2));
        let r = requests_specs(&template, AttackType::Sniper, &specs, 100).unwrap();
        assert_eq!(reqs(&r), ["x=@&y=b", "x=A&y=c"]);
    }

    #[test]
    fn recursive_walk_processor_changes_the_sent_payload_not_the_walk_state() {
        let template = Template::parse("t=§a§&u=§b§").unwrap();
        let sources = [PayloadSource::RecursiveGrep {
            initial: "i0".into(),
            extract_index: 0,
            stop_on_duplicate: true,
        }];
        let specs = resolve_specs(&template, AttackType::Sniper, &sources).unwrap();
        let mut walk = RecursiveWalk::new(AttackType::Sniper, &specs).unwrap();
        let mut seen: Vec<(String, usize)> = Vec::new();
        let mut upper = |p: &str, at: usize| {
            seen.push((p.to_string(), at));
            Ok(p.to_uppercase())
        };
        let first = walk
            .next_attack_with(&template, &mut upper)
            .unwrap()
            .unwrap();
        assert_eq!(first.payloads, vec![Some("I0".to_string()), None]);
        walk.feed(&[Some("t1".into())]);
        let second = walk
            .next_attack_with(&template, &mut upper)
            .unwrap()
            .unwrap();
        assert_eq!(
            second.payloads,
            vec![Some("T1".to_string()), None],
            "the processed payload is sent"
        );
        // The duplicate check compares the raw extracted value, so a
        // processor that changes the payload does not hide a repeat.
        walk.feed(&[Some("t1".into())]);
        let third = walk
            .next_attack_with(&template, &mut upper)
            .unwrap()
            .unwrap();
        assert_eq!(
            third.payloads,
            vec![None, Some("I0".to_string())],
            "sniper moves to position 2"
        );
        assert_eq!(seen[0], ("i0".to_string(), 0));
        assert_eq!(seen[1], ("t1".to_string(), 0));
        assert_eq!(seen[2], ("i0".to_string(), 1));
    }

    #[test]
    fn recursive_walk_processor_error_ends_the_attack_without_advancing() {
        let template = Template::parse("t=§a§").unwrap();
        let sources = [PayloadSource::RecursiveGrep {
            initial: "i0".into(),
            extract_index: 0,
            stop_on_duplicate: true,
        }];
        let specs = resolve_specs(&template, AttackType::Sniper, &sources).unwrap();
        let mut walk = RecursiveWalk::new(AttackType::Sniper, &specs).unwrap();
        let mut fail = |_: &str, _: usize| Err(PayloadProcessError("boom".into()));
        let mut probe = walk.clone();
        let err = probe.next_attack_with(&template, &mut fail).unwrap_err();
        assert_eq!(err.to_string(), "boom");
        // The caller keeps the walk it had: the first payload is still next.
        assert_eq!(walk.next_attack(&template).unwrap().request, "t=i0");
    }

    /// #708 item 3: when a list beside the recursive set has run out, the
    /// processor is not called for a payload that will not be sent.
    #[test]
    fn a_pitchfork_processor_never_sees_a_payload_that_is_not_sent() {
        let template = Template::parse("a=§1§&t=§2§").unwrap();
        let sources = [
            PayloadSource::SimpleList {
                items: vec!["only".into()],
            },
            PayloadSource::RecursiveGrep {
                initial: "i0".into(),
                extract_index: 0,
                stop_on_duplicate: false,
            },
        ];
        let specs = resolve_specs(&template, AttackType::Pitchfork, &sources).unwrap();
        let mut walk = RecursiveWalk::new(AttackType::Pitchfork, &specs).unwrap();
        let mut seen: Vec<String> = Vec::new();
        let mut record = |p: &str, _: usize| {
            seen.push(p.to_string());
            Ok(p.to_string())
        };
        let first = walk
            .next_attack_with(&template, &mut record)
            .unwrap()
            .unwrap();
        assert_eq!(first.request, "a=only&t=i0");
        // The response gave a next value, but the list has no second item.
        walk.feed(&[Some("i1".into())]);
        assert!(
            walk.next_attack_with(&template, &mut record)
                .unwrap()
                .is_none()
        );
        assert_eq!(seen, vec!["i0".to_string()], "i1 was never processed");
    }

    #[test]
    fn recursive_grep_feeds_each_extract_into_the_next_request() {
        let template = Template::parse("t=§a§").unwrap();
        let sources = [PayloadSource::RecursiveGrep {
            initial: "i0".into(),
            extract_index: 0,
            stop_on_duplicate: true,
        }];
        let specs = resolve_specs(&template, AttackType::Sniper, &sources).unwrap();
        assert_eq!(count_specs(AttackType::Sniper, 1, &specs), None);
        assert!(requests_specs(&template, AttackType::Sniper, &specs, 100).is_err());
        let mut walk = RecursiveWalk::new(AttackType::Sniper, &specs).unwrap();
        assert_eq!(walk.next_attack(&template).unwrap().request, "t=i0");
        walk.feed(&[Some("t1".into())]);
        assert_eq!(walk.next_attack(&template).unwrap().request, "t=t1");
        walk.feed(&[Some("t1".into())]);
        assert!(
            walk.next_attack(&template).is_none(),
            "duplicate stops the walk"
        );

        // No match ends it too.
        let mut walk = RecursiveWalk::new(AttackType::Sniper, &specs).unwrap();
        walk.next_attack(&template).unwrap();
        walk.feed(&[None]);
        assert!(walk.next_attack(&template).is_none());

        // Pitchfork: a CSRF token walk paired with a password list.
        let template = Template::parse("csrf=§c§&pw=§p§").unwrap();
        let sources = [
            PayloadSource::RecursiveGrep {
                initial: String::new(),
                extract_index: 1,
                stop_on_duplicate: false,
            },
            PayloadSource::SimpleList {
                items: set(&["p1", "p2"]),
            },
        ];
        let specs = resolve_specs(&template, AttackType::Pitchfork, &sources).unwrap();
        let mut walk = RecursiveWalk::new(AttackType::Pitchfork, &specs).unwrap();
        assert_eq!(walk.next_attack(&template).unwrap().request, "csrf=&pw=p1");
        walk.feed(&[None, Some("T1".into())]);
        assert_eq!(
            walk.next_attack(&template).unwrap().request,
            "csrf=T1&pw=p2"
        );
        walk.feed(&[None, Some("T2".into())]);
        assert!(
            walk.next_attack(&template).is_none(),
            "the password list ran out"
        );
        assert!(resolve_specs(&template, AttackType::ClusterBomb, &sources).is_err());
    }

    fn illegal(
        max_bytes: u8,
        utf8: bool,
        utf8_permute: bool,
        hex: bool,
        hex_permute: bool,
        lower: bool,
    ) -> PayloadSource {
        PayloadSource::IllegalUnicode {
            items: set(&["..*etc*", "no-match"]),
            match_char: "*".into(),
            replace_char: "/".into(),
            max_bytes,
            max_encodings: 1000,
            illegal_utf8: utf8,
            utf8_permute,
            illegal_hex: hex,
            hex_permute,
            percent_prefix: true,
            lowercase: lower,
        }
    }

    #[test]
    fn illegal_unicode_follows_burps_encoding_table() {
        // Defaults: the byte and its 2-byte overlong form, items without '*' skipped.
        let d = PayloadSource::defaults()
            .into_iter()
            .find(|s| s.label() == "Illegal Unicode")
            .unwrap();
        assert_eq!(d.illegal_encodings(), ["%2f", "%c0%af"]);
        assert_eq!(
            illegal(2, false, false, false, false, true).generate(),
            ["..%2fetc%2f", "..%c0%afetc%c0%af"]
        );
        assert_eq!(
            illegal(3, false, false, false, false, false).illegal_encodings(),
            ["%2F", "%C0%AF", "%E0%80%AF"]
        );
        // From 0x40 up a character has bits above the low six, and keeps them.
        let mut backslash = illegal(3, false, false, false, false, true);
        if let PayloadSource::IllegalUnicode { replace_char, .. } = &mut backslash {
            *replace_char = "\\".into();
        }
        assert_eq!(
            backslash.illegal_encodings(),
            ["%5c", "%c1%9c", "%e0%81%9c"]
        );
        // Illegal continuation bytes: 00xxxxxx, 01xxxxxx, 11xxxxxx forms.
        assert_eq!(
            illegal(2, true, false, false, false, true).illegal_encodings(),
            ["%2f", "%c0%af", "%c0%2f", "%c0%6f", "%c0%ef"]
        );
        // Maximized permutations also yield the unchanged form, deduplicated.
        assert_eq!(
            illegal(2, true, true, false, false, true).illegal_encodings(),
            ["%2f", "%c0%af", "%c0%2f", "%c0%6f", "%c0%ef"]
        );
        assert_eq!(
            illegal(3, true, true, false, false, true)
                .illegal_encodings()
                .len(),
            3 + 3 + 15
        );
        // Illegal hex: every [0-9a-z] pair whose 16*hi+lo wraps to 0x2f.
        assert_eq!(
            illegal(1, false, false, true, false, true).illegal_encodings(),
            ["%1v", "%2f", "%hv", "%if", "%xv", "%yf"]
        );
        assert_eq!(illegal_hex_pairs(0x2F).len(), 6);
        let permuted = illegal(2, false, false, true, true, true).illegal_encodings();
        assert_eq!(
            permuted.len(),
            6 + illegal_hex_pairs(0xC0).len() * illegal_hex_pairs(0xAF).len()
        );
        assert_eq!(&permuted[6..8], ["%aw%9v", "%aw%af"]);
        let mut capped = illegal(2, false, false, true, true, true);
        if let PayloadSource::IllegalUnicode { max_encodings, .. } = &mut capped {
            *max_encodings = 4;
        }
        assert_eq!(capped.illegal_encodings().len(), 4);
        assert_eq!(capped.len(), 4);
    }

    #[test]
    fn remember_extension_payloads_keeps_the_fetched_list() {
        let mut live = vec![
            PayloadSource::Extension {
                provider: "gen".into(),
                payloads: vec![],
            },
            PayloadSource::SimpleList {
                items: vec!["keep".into()],
            },
            PayloadSource::Extension {
                provider: "now".into(),
                payloads: vec!["old".into()],
            },
        ];
        let fetched = vec![
            PayloadSource::Extension {
                provider: "gen".into(),
                payloads: vec!["a".into(), "b".into()],
            },
            PayloadSource::Extension {
                provider: "other".into(),
                payloads: vec!["no".into()],
            },
            PayloadSource::Extension {
                provider: "then".into(),
                payloads: vec!["new".into()],
            },
        ];
        remember_extension_payloads(&mut live, &fetched);
        assert_eq!(
            live[0],
            PayloadSource::Extension {
                provider: "gen".into(),
                payloads: vec!["a".into(), "b".into()],
            }
        );
        assert_eq!(
            live[1],
            PayloadSource::SimpleList {
                items: vec!["keep".into()]
            }
        );
        assert_eq!(
            live[2],
            PayloadSource::Extension {
                provider: "now".into(),
                payloads: vec!["old".into()],
            },
            "a provider the user changed is not overwritten"
        );
    }

    #[test]
    fn effective_sources_take_simple_lists_from_the_set_text() {
        let texts = vec![
            " a \n\n b\r\n".to_string(),
            "ignored".to_string(),
            "x\ny".to_string(),
        ];
        let srcs = vec![
            PayloadSource::SimpleList {
                items: vec!["stale".into()],
            },
            PayloadSource::NullPayloads {
                count: 3,
                indefinite: false,
            },
        ];
        let v = effective_sources(&texts, &srcs);
        assert_eq!(
            v[0],
            PayloadSource::SimpleList {
                items: vec![" a ".into(), " b".into()]
            }
        );
        assert_eq!(
            v[1],
            PayloadSource::NullPayloads {
                count: 3,
                indefinite: false
            }
        );
        // A set the panel never configured is a simple list, not dropped.
        assert_eq!(
            v[2],
            PayloadSource::SimpleList {
                items: vec!["x".into(), "y".into()]
            }
        );
    }

    #[test]
    fn request_count_matches_each_attack_type() {
        let req = "GET /?a=§1§&b=§2§ HTTP/1.1\r\nHost: h\r\n\r\n";
        let list = |n: usize| PayloadSource::SimpleList {
            items: (0..n).map(|i| i.to_string()).collect(),
        };
        let two = [list(3), list(4)];
        assert_eq!(
            request_count_fast(req, AttackType::Sniper, &two).as_deref(),
            Some("6"),
            "3 payloads x 2 positions"
        );
        assert_eq!(
            request_count_fast(req, AttackType::BatteringRam, &two).as_deref(),
            Some("3")
        );
        assert_eq!(
            request_count_fast(req, AttackType::Pitchfork, &two).as_deref(),
            Some("3"),
            "shortest set"
        );
        assert_eq!(
            request_count_fast(req, AttackType::ClusterBomb, &two).as_deref(),
            Some("12")
        );
        assert_eq!(
            request_count_fast("GET /§x HTTP/1.1\r\n\r\n", AttackType::Sniper, &two).as_deref(),
            Some("0"),
            "unbalanced markers"
        );
        // Copy and recursive sets need resolving.
        let copy = [
            list(3),
            PayloadSource::CopyOtherPayload { from_position: 1 },
        ];
        assert_eq!(request_count_fast(req, AttackType::Pitchfork, &copy), None);
        assert_eq!(
            request_count_resolved(req, AttackType::Pitchfork, &copy),
            "3"
        );
        let rec = [PayloadSource::RecursiveGrep {
            initial: "x".into(),
            extract_index: 0,
            stop_on_duplicate: false,
        }];
        assert_eq!(
            request_count_resolved(req, AttackType::Sniper, &rec),
            "unknown"
        );
    }

    #[test]
    fn results_order_appends_while_sorted_rows_stream_in() {
        let none = (usize::MAX, usize::MAX, false);
        assert_eq!(
            order_step(none, (5, usize::MAX, true), false, false),
            OrderStep::Rebuild,
            "first draw"
        );
        assert_eq!(
            order_step((5, 2, true), (5, 2, true), true, false),
            OrderStep::Keep
        );
        assert_eq!(
            order_step((5, 2, true), (8, 2, true), true, false),
            OrderStep::Append(5..8),
            "sorted view, just sorted"
        );
        assert_eq!(
            order_step((5, 2, true), (8, 2, true), false, false),
            OrderStep::Rebuild,
            "sort again after half a second"
        );
        assert_eq!(
            order_step((8, 2, true), (8, 2, true), false, true),
            OrderStep::Rebuild,
            "appended rows still to sort"
        );
        assert_eq!(
            order_step((8, 2, true), (8, 2, true), true, true),
            OrderStep::Keep
        );
        assert_eq!(
            order_step((5, 2, true), (5, 3, true), true, false),
            OrderStep::Rebuild,
            "another column"
        );
        assert_eq!(
            order_step((5, usize::MAX, true), (8, usize::MAX, true), true, false),
            OrderStep::Rebuild,
            "unsorted view numbers rows"
        );
    }

    #[test]
    fn collaborator_payloads_expand_to_unique_minted_ids() {
        let mint = |n: usize| {
            Ok((0..n)
                .map(|i| (format!("id{i}"), format!("id{i}.oob.example")))
                .collect::<Vec<_>>())
        };
        let src = [PayloadSource::CollaboratorPayloads {
            include_location: false,
            count: 3,
        }];
        let out = expand_runtime(&src, &mint).unwrap();
        assert_eq!(
            out[0],
            PayloadSource::SimpleList {
                items: vec!["id0".into(), "id1".into(), "id2".into()]
            }
        );
        let src = [PayloadSource::CollaboratorPayloads {
            include_location: true,
            count: 2,
        }];
        let out = expand_runtime(&src, &mint).unwrap();
        assert_eq!(
            out[0],
            PayloadSource::SimpleList {
                items: vec!["id0.oob.example".into(), "id1.oob.example".into()]
            }
        );
        // A short pool is an error, never a silently shortened attack.
        let short = |_: usize| Ok(Vec::new());
        assert!(expand_runtime(&src, &short).is_err());
        // resolving an unexpanded Collaborator source is an error, not an
        // empty attack
        let t = Template::parse("GET /?a=§x§ HTTP/1.1\r\nHost: h\r\n\r\n").unwrap();
        let r = resolve_specs(
            &t,
            AttackType::Sniper,
            &[PayloadSource::CollaboratorPayloads {
                include_location: false,
                count: 3,
            }],
        );
        assert!(r.unwrap_err().to_string().contains("expand_runtime"));
        // Every other source passes through unchanged.
        let plain = [PayloadSource::SimpleList {
            items: vec!["a".into()],
        }];
        assert_eq!(expand_runtime(&plain, &mint).unwrap(), plain);
        // Zero count is rejected at validation.
        assert!(
            PayloadSource::CollaboratorPayloads {
                include_location: false,
                count: 0
            }
            .validate(AttackType::Sniper, 0, &[])
            .is_err()
        );
    }

    /// #1118: Burp's Substring and Reverse substring (offset and length),
    /// Add raw payload, and the URL, HTML and ASCII-hex decoders.
    #[test]
    fn burp_processing_rules_of_1118() {
        let p = |payload: &str, rules: &[Processor]| process(payload, rules).unwrap();
        let sub = |offset, length| Processor::SubstringLen { offset, length };
        let rev = |offset, length| Processor::ReverseSubstring { offset, length };
        assert_eq!(p("abcdef", &[sub(1, 3)]), "bcd");
        assert_eq!(p("abcdef", &[sub(4, 10)]), "ef", "clamped");
        assert_eq!(p("abcdef", &[sub(9, 2)]), "");
        assert_eq!(p("abcdef", &[rev(1, 3)]), "cde");
        assert_eq!(p("abcdef", &[rev(0, 2)]), "ef");
        assert_eq!(p("abcdef", &[rev(2, 10)]), "abcd", "clamped");
        assert_eq!(p("abcdef", &[rev(9, 2)]), "");
        // Burp works on bytes: net.portswigger.Zhs.Zq("日本語") is e5 2c 9e and
        // Substring(1, 1) is 0x2c (reflection, qa/.../reflection/SubProbe.java).
        assert_eq!(
            p("日本語", &[sub(1, 1)]),
            ",",
            "Burp's bytes, not characters"
        );
        let raw_after = [Processor::Md5, Processor::AddRaw { before: false }];
        assert_eq!(p("a", &raw_after), "0cc175b9c0f1b6a831c399e269772661a");
        assert_eq!(
            p(
                "a",
                &[Processor::Uppercase, Processor::AddRaw { before: true }]
            ),
            "aA"
        );
        assert_eq!(p("a%20b%2B", &[Processor::UrlDecode]), "a b+");
        assert_eq!(p("&lt;x&gt;&amp;", &[Processor::HtmlDecode]), "<x>&");
        assert_eq!(p("616263", &[Processor::HexDecode]), "abc");
        assert_eq!(p("zz", &[Processor::HexDecode]), "zz", "undecodable stays");
        // The set pipeline keeps the raw value across Make unique.
        let set = vec!["a".to_string(), "b".to_string()];
        let rules = [
            Processor::Uppercase,
            Processor::MakeUnique { max: 0 },
            Processor::AddRaw { before: false },
        ];
        assert_eq!(process_set(&set, &rules), vec!["Aa", "Bb"]);
        assert_eq!(
            CompiledRules::new(&rules).unwrap().run_one("c"),
            "Cc",
            "one payload too"
        );
        // Labels name the Burp rule.
        assert_eq!(sub(1, 2).label(), "Substring: offset 1, length 2");
        assert_eq!(
            Processor::AddRaw { before: true }.label(),
            "Add raw payload: before"
        );
    }

    /// #1118 part 2: {base}, Collaborator placeholders and Invoke Burp
    /// extension at its place in the list.
    #[test]
    fn rules_that_reach_outside_the_payload() {
        let template =
            Template::parse("GET /?a=§one§&b=§two§ HTTP/1.1\r\nHost: t\r\n\r\n").unwrap();
        let bases = template.position_values().to_vec();
        let rule = |p| ProcessingRule::new(p);
        // Sniper: one list per position, each with its own base value.
        let mut specs = vec![SetSpec::List(vec!["x-{base}".into()])];
        apply_processing_rules_in(
            &mut specs,
            &[vec![
                rule(Processor::ReplaceBase),
                rule(Processor::Uppercase),
            ]],
            &bases,
            AttackType::Sniper,
            &RuleEnv::default(),
        )
        .unwrap();
        assert_eq!(
            specs[0],
            SetSpec::PerPosition(vec![vec!["X-ONE".into()], vec!["X-TWO".into()]])
        );
        // Pitchfork: set i takes position i's base.
        let mut specs = vec![
            SetSpec::List(vec!["{base}1".into()]),
            SetSpec::List(vec!["{base}2".into()]),
        ];
        let base_rules = vec![vec![rule(Processor::ReplaceBase)]; 2];
        apply_processing_rules_in(
            &mut specs,
            &base_rules,
            &bases,
            AttackType::Pitchfork,
            &RuleEnv::default(),
        )
        .unwrap();
        assert_eq!(specs[1], SetSpec::List(vec!["two2".into()]));
        // Collaborator: every match gets its own payload, minted in one batch.
        let calls = std::cell::Cell::new(0);
        let mint = |n: usize| -> Result<Vec<(String, String)>, RuleError> {
            calls.set(calls.get() + 1);
            Ok((0..n)
                .map(|i| (format!("id{i}"), format!("id{i}.oast.test")))
                .collect())
        };
        let env = RuleEnv {
            mint: Some(&mint),
            ..RuleEnv::default()
        };
        let collab = |include_location| {
            CompiledRules::new(&[Processor::ReplaceCollaborator {
                regex: "COLLAB".into(),
                include_location,
            }])
            .unwrap()
        };
        let set = vec!["a=COLLAB&b=COLLAB".to_string(), "none".into()];
        assert_eq!(
            collab(false).run_set_in(&set, &env).unwrap(),
            vec!["a=id0&b=id1", "none"]
        );
        assert_eq!(calls.get(), 1, "one batch");
        assert_eq!(
            collab(true).run_set_in(&set[1..], &env).unwrap(),
            vec!["none"]
        );
        let short = |_: usize| -> Result<Vec<(String, String)>, RuleError> { Ok(Vec::new()) };
        let dry = RuleEnv {
            mint: Some(&short),
            ..RuleEnv::default()
        };
        assert!(
            collab(true).run_set_in(&set, &dry).is_err(),
            "a dry pool fails the attack"
        );
        // Invoke Burp extension runs at its place: after Uppercase, before
        // Add suffix, with the base value; it may skip payloads.
        let ext = |name: &str, p: &[String], base: &str| -> Result<Vec<String>, RuleError> {
            assert_eq!(name, "rev");
            Ok(p.iter()
                .filter(|v| v.as_str() != "SKIP")
                .map(|v| format!("{}@{base}", v.chars().rev().collect::<String>()))
                .collect())
        };
        let env = RuleEnv {
            base: "B",
            extension: Some(&ext),
            ..RuleEnv::default()
        };
        let c = CompiledRules::new(&[
            Processor::Uppercase,
            Processor::InvokeExtension {
                processor: "rev".into(),
            },
            Processor::AddSuffix("!".into()),
        ])
        .unwrap();
        assert_eq!(
            c.run_set_in(&["ab".into(), "skip".into()], &env).unwrap(),
            vec!["BA@B!"]
        );
        // A saved separate extension processor becomes the last rule.
        let mut rules = vec![vec![rule(Processor::Reverse)]];
        let mut procs = vec![String::new(), "p".into()];
        fold_extension_processors(&mut rules, &mut procs);
        assert_eq!(rules.len(), 2);
        assert_eq!(
            rules[1][0].rule,
            Processor::InvokeExtension {
                processor: "p".into()
            }
        );
        assert!(procs.iter().all(String::is_empty));
    }

    /// Lengths typed with a few zeros too many are counted and built
    /// within the caps, and the count agrees with what is built.
    #[test]
    fn oversized_generator_lengths_stay_within_the_caps() {
        let brute = |charset: &str, min_len, max_len| PayloadSource::BruteForcer {
            charset: charset.into(),
            min_len,
            max_len,
        };
        assert_eq!(brute("ab", 1, usize::MAX).size(), Size::TooMany);
        assert_eq!(brute("ab", 4_294_967_296, 4_294_967_296).len(), 0);
        assert!(
            brute("a", 2_000_000_000, 2_000_000_000)
                .generate()
                .is_empty()
        );
        assert_eq!(brute("ab", 0, 0).len(), 0);
        let small = brute("ab", 0, 2);
        assert_eq!(small.len(), small.generate().len());
        let blocks = PayloadSource::CharacterBlocks {
            base: "A".into(),
            min_len: 4_000_000_000,
            max_len: 4_000_000_000,
            step: 1,
        };
        assert_eq!(blocks.len(), 0);
        let blocks = PayloadSource::CharacterBlocks {
            base: "A".into(),
            min_len: MAX_GENERATED_LEN,
            max_len: usize::MAX,
            step: 1,
        };
        assert_eq!(blocks.generate().len(), 1);
        assert!(burp_hex(1, usize::MAX, usize::MAX).len() <= 512);
    }
}
