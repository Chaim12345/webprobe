//! Comparer: word-, byte- and character-level differences between two items,
//! as in Burp's "Compare ... Words / Bytes" window, where each side is shown
//! with its modified, deleted and added runs highlighted.
//!
//! The diff itself is the `similar` crate's Myers implementation over
//! tokens. It is given a time budget (`DIFF_BUDGET`): past it, `similar`
//! reports the rest approximately instead of spending unbounded time.

use crate::util::html_encode;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unit {
    /// Words and the runs of whitespace and punctuation between them.
    Words,
    Bytes,
    /// Unicode characters.
    Chars,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Same,
    /// Present on this side only, with a counterpart on the other side
    /// (a replacement): Burp's "Modified".
    Modified,
    /// Present on the left side only.
    Deleted,
    /// Present on the right side only.
    Added,
    /// Another one each time the same request is sent ([`masked`]).
    Varies,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Span {
    /// The run as text (lossy when the bytes are not UTF-8).
    pub text: String,
    /// The run's bytes, exactly: what the hex view and the lengths use.
    pub raw: Vec<u8>,
    pub kind: Kind,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Comparison {
    pub left: Vec<Span>,
    pub right: Vec<Span>,
    /// Number of changed runs (a replacement counts once).
    pub differences: usize,
    /// True when the inputs were too different to diff exactly.
    pub capped: bool,
}

/// How long the exact diff may run before the remainder is approximated.
pub const DIFF_BUDGET: std::time::Duration = std::time::Duration::from_secs(2);

/// Split bytes into tokens for `unit`. Every token is a non-empty slice and
/// their concatenation is the input.
pub fn tokens(data: &[u8], unit: Unit) -> Vec<&[u8]> {
    match unit {
        Unit::Bytes => data.chunks(1).collect(),
        Unit::Chars => {
            let mut out = Vec::new();
            let mut i = 0;
            while i < data.len() {
                let len = utf8_len(data[i]).min(data.len() - i).max(1);
                // An invalid sequence is split byte by byte.
                let len = if std::str::from_utf8(&data[i..i + len]).is_ok() {
                    len
                } else {
                    1
                };
                out.push(&data[i..i + len]);
                i += len;
            }
            out
        }
        Unit::Words => {
            let class = |b: u8| -> u8 {
                if b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80 {
                    0
                } else if b.is_ascii_whitespace() {
                    1
                } else {
                    2
                }
            };
            let mut out = Vec::new();
            let mut start = 0;
            for i in 1..=data.len() {
                // Punctuation is one token per character; words and
                // whitespace runs are one token each.
                let boundary =
                    i == data.len() || class(data[i]) != class(data[i - 1]) || class(data[i]) == 2;
                if boundary {
                    out.push(&data[start..i]);
                    start = i;
                }
            }
            out
        }
    }
}

fn utf8_len(b: u8) -> usize {
    match b {
        0x00..=0x7f => 1,
        0xc0..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf7 => 4,
        _ => 1,
    }
}

/// Add bytes to the last run, or start one. The run's text is not set yet:
/// [`decode`] does that once all its bytes are there.
fn push(spans: &mut Vec<Span>, bytes: &[u8], kind: Kind) {
    if bytes.is_empty() {
        return;
    }
    match spans.last_mut() {
        Some(last) if last.kind == kind => last.raw.extend_from_slice(bytes),
        _ => spans.push(Span {
            text: String::new(),
            raw: bytes.to_vec(),
            kind,
        }),
    }
}

/// Set each run's text from all of its bytes: a character split across two
/// tokens is one character, not two replacement marks.
fn decode(spans: &mut [Span]) {
    for span in spans {
        span.text = String::from_utf8_lossy(&span.raw).into_owned();
    }
}

/// One aligned token: in both items, only the left, or only the right.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Same(usize, usize),
    Del(usize),
    Ins(usize),
}

/// Largest LCS table (cells) [`burp_steps`] fills; bigger pairs use Myers.
const LCS_CELL_LIMIT: usize = 2_000_000;

/// Burp's byte alignment (#989), fitted to 33 Byte compare results captured
/// from Burp Suite Professional 2026.7.3 and reproducing every one: the
/// common prefix and suffix are equal, and the middle is walked from the
/// front over an LCS table, taking a match whenever the tokens are equal and
/// an insertion when skipping either side keeps the same LCS. It differs
/// from Myers only in which of several equally long alignments it picks
/// (`case=gamma&org=gamma` vs `case=delta&org=delta`: Burp 3, Myers 2).
/// `None` when the middle is too large for the table.
fn burp_steps(a: &[&[u8]], b: &[&[u8]]) -> Option<Vec<Step>> {
    let mut pre = 0;
    while pre < a.len() && pre < b.len() && a[pre] == b[pre] {
        pre += 1;
    }
    let mut suf = 0;
    while suf < a.len() - pre && suf < b.len() - pre && a[a.len() - 1 - suf] == b[b.len() - 1 - suf]
    {
        suf += 1;
    }
    let (ma, mb) = (&a[pre..a.len() - suf], &b[pre..b.len() - suf]);
    let (n, m) = (ma.len(), mb.len());
    let cells = (n + 1).checked_mul(m + 1)?;
    if cells > LCS_CELL_LIMIT {
        return None;
    }
    // l[i * w + j]: LCS of ma[i..] and mb[j..]. It is at most min(n, m),
    // which the cell limit keeps far below u16::MAX.
    let w = m + 1;
    let mut l = vec![0u16; cells];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            l[i * w + j] = if ma[i] == mb[j] {
                l[(i + 1) * w + j + 1] + 1
            } else {
                l[(i + 1) * w + j].max(l[i * w + j + 1])
            };
        }
    }
    let mut steps: Vec<Step> = (0..pre).map(|k| Step::Same(k, k)).collect();
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if ma[i] == mb[j] {
            steps.push(Step::Same(pre + i, pre + j));
            i += 1;
            j += 1;
        } else if l[(i + 1) * w + j] > l[i * w + j + 1] {
            steps.push(Step::Del(pre + i));
            i += 1;
        } else {
            steps.push(Step::Ins(pre + j));
            j += 1;
        }
    }
    steps.extend((i..n).map(|k| Step::Del(pre + k)));
    steps.extend((j..m).map(|k| Step::Ins(pre + k)));
    steps.extend((0..suf).map(|k| Step::Same(a.len() - suf + k, b.len() - suf + k)));
    Some(steps)
}

fn myers_steps(a: &[&[u8]], b: &[&[u8]], deadline: std::time::Instant) -> Vec<Step> {
    use similar::DiffOp;
    let ops =
        similar::capture_diff_slices_deadline(similar::Algorithm::Myers, a, b, Some(deadline));
    let mut steps = Vec::new();
    for op in ops {
        match op {
            DiffOp::Equal {
                old_index,
                new_index,
                len,
            } => steps.extend((0..len).map(|k| Step::Same(old_index + k, new_index + k))),
            DiffOp::Delete {
                old_index, old_len, ..
            } => steps.extend((old_index..old_index + old_len).map(Step::Del)),
            DiffOp::Insert {
                new_index, new_len, ..
            } => steps.extend((new_index..new_index + new_len).map(Step::Ins)),
            DiffOp::Replace {
                old_index,
                old_len,
                new_index,
                new_len,
            } => {
                steps.extend((old_index..old_index + old_len).map(Step::Del));
                steps.extend((new_index..new_index + new_len).map(Step::Ins));
            }
        }
    }
    steps
}

/// What a run of a text is, next to the texts it is compared with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Against {
    /// All the others have the same something else here.
    Modified,
    /// None of the others has it, nor anything else in its place.
    Added,
    /// All the others have the same text here, and this one nothing.
    Deleted,
    /// The others do not agree here (a date, a token): it varies anyway.
    Varies,
}

/// A run of the text that [`mark_against`] looked at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Marked {
    /// In bytes; empty for [`Against::Deleted`].
    pub range: std::ops::Range<usize>,
    pub kind: Against,
    /// What the others have here; empty for `Added` and `Varies`.
    pub other: String,
}

/// What the comparisons said of one place so far.
#[derive(Clone, Copy, Default)]
struct Said {
    /// In how many of them it was changed.
    changed: u32,
    /// Which change the first of them was.
    first: u32,
    /// Another one was another change.
    disagree: bool,
}

impl Said {
    fn add(&mut self, change: u32) {
        if self.changed == 0 {
            self.first = change;
        }
        self.disagree |= self.first != change;
        self.changed += 1;
    }
}

/// The marks of a text, in their order, and whether a comparison was cut
/// short by the time it may take.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Marks {
    pub marks: Vec<Marked>,
    pub capped: bool,
}

/// Compare `here`, word by word, with each of `others`: what differs from
/// all of them in the same way is a difference, what differs between them
/// only varies. `budget` is for all of it, and `stop` is asked between two.
pub fn mark_against(
    here: &str,
    others: impl Iterator<Item = String>,
    budget: std::time::Duration,
    stop: &dyn Fn() -> bool,
) -> Marks {
    let deadline = std::time::Instant::now() + budget;
    let words = tokens(here.as_bytes(), Unit::Words);
    let mut said = vec![Said::default(); words.len()];
    // Where something is missing: before the word of this number.
    let mut gaps = std::collections::BTreeMap::<usize, Said>::new();
    // Each change once: which words it takes, and what the other has there.
    let mut changes: Vec<String> = Vec::new();
    let mut numbers = std::collections::HashMap::<(usize, usize, Vec<u8>), u32>::new();
    let mut count = 0;
    for other in others {
        if stop() {
            return Marks::default();
        }
        count += 1;
        let theirs = tokens(other.as_bytes(), Unit::Words);
        let mut from = 0;
        let mut to = 0;
        let mut gone: Vec<u8> = Vec::new();
        let mut flush = |from: usize, to: usize, gone: &mut Vec<u8>| {
            if from == to && gone.is_empty() {
                return;
            }
            let next = changes.len() as u32;
            let change = *(numbers.entry((from, to, std::mem::take(gone)))).or_insert_with_key(
                |(_, _, gone)| {
                    changes.push(String::from_utf8_lossy(gone).into_owned());
                    next
                },
            );
            if from == to {
                gaps.entry(from).or_default().add(change);
            }
            said[from..to].iter_mut().for_each(|s| s.add(change));
        };
        for step in myers_steps(&theirs, &words, deadline) {
            match step {
                Step::Same(_, j) => {
                    flush(from, to, &mut gone);
                    (from, to) = (j + 1, j + 1);
                }
                Step::Del(i) => gone.extend_from_slice(theirs[i]),
                Step::Ins(j) => to = j + 1,
            }
        }
        flush(from, to, &mut gone);
    }
    let mut out: Vec<Marked> = Vec::new();
    let mut last = None;
    let mut at = 0;
    let mut gaps = gaps
        .into_iter()
        .filter(|(_, s)| s.changed == count && !s.disagree)
        .peekable();
    for n in 0..=words.len() {
        if let Some((_, s)) = gaps.next_if(|(word, _)| *word == n) {
            out.push(Marked {
                range: at..at,
                kind: Against::Deleted,
                other: changes[s.first as usize].clone(),
            });
            last = None;
        }
        let (Some(word), Some(s)) = (words.get(n), said.get(n)) else {
            break;
        };
        let end = at + word.len();
        let what = if s.changed == 0 {
            None
        } else if s.changed == count && !s.disagree {
            Some(Some(s.first))
        } else {
            Some(None)
        };
        match (what, out.last_mut()) {
            (None, _) => {}
            (Some(_), Some(run)) if last == what => run.range.end = end,
            (Some(change), _) => {
                let other = change.map_or("", |c| &changes[c as usize]).to_string();
                let kind = match change {
                    None => Against::Varies,
                    Some(_) if other.is_empty() => Against::Added,
                    Some(_) => Against::Modified,
                };
                out.push(Marked {
                    range: at..end,
                    kind,
                    other,
                });
            }
        }
        last = what;
        at = end;
    }
    Marks {
        marks: out,
        capped: std::time::Instant::now() >= deadline,
    }
}

/// Which bytes of `here` are not in each of `others` at their place.
fn varying(here: &[u8], others: &[Vec<u8>], deadline: std::time::Instant) -> Vec<bool> {
    let words = tokens(here, Unit::Words);
    let mut varies = vec![false; words.len()];
    for other in others {
        let theirs = tokens(other, Unit::Words);
        for step in myers_steps(&theirs, &words, deadline) {
            if let Step::Ins(j) = step {
                varies[j] = true;
            }
        }
    }
    let each = words.iter().zip(varies);
    each.flat_map(|(word, varies)| std::iter::repeat_n(varies, word.len()))
        .collect()
}

/// Compare the first of `left` with the first of `right`, word by word. The
/// others on each side are further answers to the same request: what differs
/// between those (a date, a token) is no difference, it only varies.
pub fn masked(left: &[Vec<u8>], right: &[Vec<u8>]) -> Comparison {
    let ([a, more_a @ ..], [b, more_b @ ..]) = (left, right) else {
        return Comparison::default();
    };
    let mut made = compare(a, b, Unit::Words);
    let deadline = std::time::Instant::now() + DIFF_BUDGET;
    let sides = [
        mask(&made.left, &varying(a, more_a, deadline)),
        mask(&made.right, &varying(b, more_b, deadline)),
    ];
    [made.left, made.right] = sides;
    made.differences = count_differences(&made);
    made.capped |= std::time::Instant::now() >= deadline;
    made
}

/// `spans` with the changed bytes that vary as runs of their own.
fn mask(spans: &[Span], varies: &[bool]) -> Vec<Span> {
    let mut out = Vec::new();
    let mut at = 0;
    for span in spans {
        let here = &varies[at..at + span.raw.len()];
        at += span.raw.len();
        for (byte, varies) in span.raw.chunks(1).zip(here) {
            let varies = *varies && span.kind != Kind::Same;
            push(
                &mut out,
                byte,
                if varies { Kind::Varies } else { span.kind },
            );
        }
    }
    decode(&mut out);
    out
}

/// One place of a comparison in both items.
enum Pair<'a> {
    Same(&'a [u8]),
    /// The runs of the left and of the right item between two equal ones.
    Changed(&'a [Span], &'a [Span]),
}

/// The two sides walked together. An equal run is cut where the other side
/// has a change in it.
fn pairs(c: &Comparison) -> Vec<Pair<'_>> {
    fn changed(spans: &[Span]) -> (&[Span], &[Span]) {
        let end = spans.iter().position(|s| s.kind == Kind::Same);
        spans.split_at(end.unwrap_or(spans.len()))
    }
    let (mut left, mut right) = (&c.left[..], &c.right[..]);
    // How much of the first run of each is done, when it is an equal one.
    let (mut l, mut r) = (0, 0);
    let mut out = Vec::new();
    loop {
        let (mut a, mut b) = (&left[..0], &right[..0]);
        if l == 0 {
            (a, left) = changed(left);
        }
        if r == 0 {
            (b, right) = changed(right);
        }
        if !a.is_empty() || !b.is_empty() {
            out.push(Pair::Changed(a, b));
        }
        let (Some(x), Some(y)) = (left.first(), right.first()) else {
            return out;
        };
        let n = (x.raw.len() - l).min(y.raw.len() - r);
        out.push(Pair::Same(&x.raw[l..l + n]));
        (l, r) = (l + n, r + n);
        if l == x.raw.len() {
            (left, l) = (&left[1..], 0);
        }
        if r == y.raw.len() {
            (right, r) = (&right[1..], 0);
        }
    }
}

/// The changes that have something else than what varies.
fn count_differences(c: &Comparison) -> usize {
    let real = |spans: &[Span]| spans.iter().any(|s| s.kind != Kind::Varies);
    let changed = |pair: &Pair<'_>| match pair {
        Pair::Same(_) => false,
        Pair::Changed(a, b) => real(a) || real(b),
    };
    pairs(c).iter().filter(|pair| changed(pair)).count()
}

/// The comparison as one text: at each change what the left item has, as
/// deleted, and then what the right one has, as added. What varies is shown
/// once, as the right item has it.
pub fn inline(c: &Comparison) -> Vec<Span> {
    let mut out = Vec::new();
    for pair in pairs(c) {
        match pair {
            Pair::Same(bytes) => push(&mut out, bytes, Kind::Same),
            Pair::Changed(a, b) => {
                let varies = |s: &&Span| s.kind == Kind::Varies;
                for span in a.iter().filter(|s| !varies(s)) {
                    push(&mut out, &span.raw, Kind::Deleted);
                }
                let once = if b.iter().any(|s| varies(&s)) { b } else { a };
                for span in once.iter().filter(varies) {
                    push(&mut out, &span.raw, Kind::Varies);
                }
                for span in b.iter().filter(|s| !varies(s)) {
                    push(&mut out, &span.raw, Kind::Added);
                }
            }
        }
    }
    decode(&mut out);
    out
}

/// Compare two items.
pub fn compare(left: &[u8], right: &[u8], unit: Unit) -> Comparison {
    let a = tokens(left, unit);
    let b = tokens(right, unit);
    let deadline = std::time::Instant::now() + DIFF_BUDGET;
    let burp = if unit == Unit::Bytes {
        burp_steps(&a, &b)
    } else {
        None
    };
    let steps = match burp {
        Some(steps) => steps,
        None => myers_steps(&a, &b, deadline),
    };
    let mut out = Comparison {
        capped: std::time::Instant::now() >= deadline,
        ..Default::default()
    };
    // Consecutive edits are one difference; a run with both deletions and
    // insertions is a modification on both sides.
    let (mut dels, mut ins): (Vec<u8>, Vec<u8>) = (Vec::new(), Vec::new());
    let flush = |out: &mut Comparison, dels: &mut Vec<u8>, ins: &mut Vec<u8>| {
        if dels.is_empty() && ins.is_empty() {
            return;
        }
        let both = !dels.is_empty() && !ins.is_empty();
        push(
            &mut out.left,
            dels,
            if both { Kind::Modified } else { Kind::Deleted },
        );
        push(
            &mut out.right,
            ins,
            if both { Kind::Modified } else { Kind::Added },
        );
        out.differences += 1;
        dels.clear();
        ins.clear();
    };
    for step in steps {
        match step {
            Step::Same(i, j) => {
                flush(&mut out, &mut dels, &mut ins);
                push(&mut out.left, a[i], Kind::Same);
                push(&mut out.right, b[j], Kind::Same);
            }
            Step::Del(i) => dels.extend_from_slice(a[i]),
            Step::Ins(j) => ins.extend_from_slice(b[j]),
        }
    }
    flush(&mut out, &mut dels, &mut ins);
    decode(&mut out.left);
    decode(&mut out.right);
    out
}

/// A self-contained HTML page showing both sides with the differences
/// highlighted (Comparer's export).
pub fn export_html(c: &Comparison, title: &str) -> String {
    let side = |spans: &[Span]| {
        let mut s = String::new();
        for sp in spans {
            let class = match sp.kind {
                Kind::Same => "",
                Kind::Modified => " class=\"mod\"",
                Kind::Deleted => " class=\"del\"",
                Kind::Added => " class=\"add\"",
                Kind::Varies => " class=\"var\"",
            };
            s.push_str(&format!("<span{class}>{}</span>", html_encode(&sp.text)));
        }
        s
    };
    format!(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>{t}</title><style>body{{font-family:sans-serif}}pre{{white-space:pre-wrap;word-break:break-all;font-family:monospace;font-size:12px;margin:0}}td{{vertical-align:top;width:50%;border:1px solid #ccc;padding:6px}}.mod{{background:#9FBBD4}}.del{{background:#EE95A1}}.add{{background:#9BCF88}}.var{{color:#999}}</style></head><body><h1>{t}</h1><p>{n} difference(s){cap}. Key: <span class=\"mod\">Modified</span> <span class=\"del\">Deleted</span> <span class=\"add\">Added</span></p><table><tr><td><pre>{l}</pre></td><td><pre>{r}</pre></td></tr></table></body></html>",
        t = html_encode(title),
        n = c.differences,
        cap = if c.capped {
            " (inputs too different: the middle is shown as one block)"
        } else {
            ""
        },
        l = side(&c.left),
        r = side(&c.right),
    )
}

/// One side of a comparison as Burp's Hex view: lines of
/// `offset  b0 b1 ... b15`, each byte keeping the kind of the span it came
/// from, so the highlights land on the bytes that differ.
pub fn hex_spans(spans: &[Span]) -> Vec<Span> {
    let mut out: Vec<Span> = Vec::new();
    let mut push = |text: String, kind: Kind| match out.last_mut() {
        Some(last) if last.kind == kind => {
            last.raw.extend_from_slice(text.as_bytes());
            last.text.push_str(&text);
        }
        _ => out.push(Span {
            raw: text.as_bytes().to_vec(),
            text,
            kind,
        }),
    };
    let mut off = 0usize;
    for sp in spans {
        for &b in &sp.raw {
            if off.is_multiple_of(16) {
                push(
                    format!("{}{:08x}  ", if off == 0 { "" } else { "\n" }, off),
                    Kind::Same,
                );
            } else {
                push(" ".into(), Kind::Same);
            }
            push(format!("{b:02x}"), sp.kind);
            off += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {

    #[test]
    fn hex_view_keeps_kinds_on_bytes() {
        let spans = vec![
            Span {
                text: "ab".into(),
                raw: b"ab".to_vec(),
                kind: Kind::Same,
            },
            Span {
                text: "Z".into(),
                raw: b"Z".to_vec(),
                kind: Kind::Added,
            },
        ];
        let h = hex_spans(&spans);
        let text: String = h.iter().map(|s| s.text.as_str()).collect();
        assert_eq!(text, "00000000  61 62 5a");
        assert_eq!(
            h.last().unwrap(),
            &Span {
                text: "5a".into(),
                raw: b"5a".to_vec(),
                kind: Kind::Added
            }
        );
        let long: Vec<Span> = vec![Span {
            text: "x".repeat(17),
            raw: vec![b'x'; 17],
            kind: Kind::Same,
        }];
        // Bytes that are not UTF-8 are shown as themselves, not as the
        // bytes of their replacement character.
        let c = compare(b"a\x00\xfe\xff", b"a\x00\xfd\xff", Unit::Bytes);
        assert_eq!(c.differences, 1);
        let l: String = hex_spans(&c.left).iter().map(|s| s.text.as_str()).collect();
        let r: String = hex_spans(&c.right)
            .iter()
            .map(|s| s.text.as_str())
            .collect();
        assert_eq!(l, "00000000  61 00 fe ff");
        assert_eq!(r, "00000000  61 00 fd ff");
        let t: String = hex_spans(&long).iter().map(|s| s.text.as_str()).collect();
        assert!(t.contains("\n00000010  78"), "{t}");
    }
    use super::*;

    fn runs(spans: &[Span]) -> Vec<(Kind, &str)> {
        spans.iter().map(|s| (s.kind, s.text.as_str())).collect()
    }

    #[test]
    fn inline_has_both_texts_in_their_order() {
        use Kind::{Added, Deleted, Same};
        let made = compare(b"one two three four", b"zero one 2 three", Unit::Words);
        assert_eq!(
            runs(&inline(&made)),
            [
                (Added, "zero "),
                (Same, "one "),
                (Deleted, "two"),
                (Added, "2"),
                (Same, " three"),
                (Deleted, " four"),
            ]
        );
        // Without what one side adds it is the other item, in every unit.
        let pairs = [
            ("a b c", "a x c"),
            ("", "x"),
            ("x", ""),
            ("é1", "è1"),
            ("", ""),
        ];
        for (a, b) in pairs {
            for unit in [Unit::Words, Unit::Bytes, Unit::Chars] {
                let spans = inline(&compare(a.as_bytes(), b.as_bytes(), unit));
                let without = |kind| -> Vec<u8> {
                    let kept = spans.iter().filter(|s| s.kind != kind);
                    kept.flat_map(|s| s.raw.clone()).collect()
                };
                assert_eq!(without(Added), a.as_bytes(), "{unit:?}");
                assert_eq!(without(Deleted), b.as_bytes(), "{unit:?}");
            }
        }
    }

    #[test]
    fn masked_answers_differ_only_where_they_always_do() {
        use Kind::{Added, Deleted, Same, Varies};
        let page = |date: &str, role: &str| format!("Date {date} role {role} end").into_bytes();
        let left = [page("d1", "user"), page("d2", "user"), page("d3", "user")];
        let right = [page("d4", "admin"), page("d5", "admin")];
        let made = masked(&left, &right);
        assert_eq!(made.differences, 1);
        assert_eq!(runs(&made.left)[1], (Varies, "d1"));
        assert_eq!(runs(&made.right)[1], (Varies, "d4"));
        assert_eq!(
            runs(&inline(&made)),
            [
                (Same, "Date "),
                (Varies, "d4"),
                (Same, " role "),
                (Deleted, "user"),
                (Added, "admin"),
                (Same, " end"),
            ]
        );
        // One answer each: nothing is known to vary.
        assert_eq!(masked(&left[..1], &right[..1]).differences, 2);
        assert_eq!(masked(&[], &right), Comparison::default());
        // Bytes that are no text, and a side that has more.
        let made = masked(&[b"\xff a".to_vec()], &[b"\xff a b".to_vec()]);
        assert_eq!(made.differences, 1);
    }

    /// Each mark as its kind, its text and what the others have.
    fn marks_of(here: &str, others: &[&str]) -> Vec<(Against, String, String)> {
        let others = others.iter().map(|o| o.to_string());
        let found = mark_against(here, others, DIFF_BUDGET, &|| false);
        assert!(!found.capped);
        (found.marks.into_iter())
            .map(|m| (m.kind, here[m.range].to_string(), m.other))
            .collect()
    }

    #[test]
    fn a_text_is_marked_against_one_other() {
        let mark = |kind, here: &str, other: &str| (kind, here.to_string(), other.to_string());
        assert!(marks_of("a b c", &["a b c"]).is_empty());
        assert!(marks_of("a b c", &[]).is_empty());
        assert_eq!(
            marks_of("role=admin id=7", &["role=user id=7"]),
            [mark(Against::Modified, "admin", "user")]
        );
        assert_eq!(
            marks_of("one two", &["one"]),
            [mark(Against::Added, " two", "")]
        );
        assert_eq!(
            marks_of("one", &["one two"]),
            [mark(Against::Deleted, "", " two")]
        );
        assert_eq!(marks_of("", &["x"]), [mark(Against::Deleted, "", "x")]);
        assert_eq!(marks_of("x", &[""]), [mark(Against::Added, "x", "")]);
    }

    /// What the others do not agree on varies; what they do is a difference.
    #[test]
    fn what_differs_between_the_others_only_varies() {
        let page = |date: &str, role: &str| format!("Date {date}; role {role}; end");
        let others = [page("d1", "user"), page("d2", "user"), page("d3", "user")];
        let others: Vec<&str> = others.iter().map(String::as_str).collect();
        let marks = marks_of(&page("d4", "admin"), &others);
        assert_eq!(
            marks,
            [
                (Against::Varies, "d4".into(), String::new()),
                (Against::Modified, "admin".into(), "user".into()),
            ]
        );
        // The same as one of the others, and not as the rest.
        let marks = marks_of(&page("d1", "user"), &others);
        assert_eq!(marks, [(Against::Varies, "d1".into(), String::new())]);
        // Missing here in all of them, or in one only.
        let marks = marks_of("a c", &["a b c", "a b c"]);
        assert_eq!(marks.len(), 1);
        assert_eq!(marks[0].0, Against::Deleted);
        assert!(marks_of("a c", &["a b c", "a c"]).is_empty());
    }

    #[test]
    fn marking_ends_when_it_is_stopped_or_out_of_time() {
        let others = || ["b".to_string()].into_iter();
        let none = mark_against("a", others(), DIFF_BUDGET, &|| true);
        assert_eq!(none, Marks::default());
        let late = mark_against("a", others(), std::time::Duration::ZERO, &|| false);
        assert!(late.capped);
    }

    /// #1789: a run was decoded again for each of its bytes, which took
    /// minutes for two messages of this size.
    #[test]
    fn a_megabyte_of_equal_bytes_is_one_run() {
        let left = "aé".repeat(350_000).into_bytes();
        let mut right = left.clone();
        right.push(b'!');
        let c = compare(&left, &right, Unit::Bytes);
        assert_eq!(c.differences, 1);
        assert_eq!(c.left.len(), 1);
        assert_eq!(c.left[0].raw, left);
        assert_eq!(c.left[0].text.as_bytes(), left);
        assert_eq!(c.right.len(), 2);
        assert_eq!(c.right[1].text, "!");
    }

    /// #989: Byte compare counts differences as Burp Suite Professional
    /// 2026.7.3 does. Each row is (item 1, item 2, Burp's "(N differences)")
    /// read from Burp's Byte compare window title
    /// (qa/burp-captures-2026-12-09/989-*).
    #[test]
    fn byte_compare_counts_match_burp() {
        let burp: &[(&str, &str, usize)] = &[
            ("abxc", "abc", 1),
            ("hello world", "aaaa", 1),
            ("hello there world", "abc", 1),
            ("bbbb", "abcdef", 2),
            ("abcdef", "ab", 1),
            ("abc", "same", 2),
            ("ba", "12345", 1),
            ("same", "abcd", 2),
            ("1x3y5", "abXYZd", 1),
            ("abXYZd", "abcd", 1),
            ("abc", "abd", 1),
            ("abc", "abc", 0),
            ("gamma", "abc", 2),
            ("case=gamma&org=gamma", "abc", 2),
            ("abcdef", "abc", 1),
            ("hello world", "abc", 1),
            ("aaaa", "abc", 1),
            ("ab", "gamma", 2),
            ("same", "case=gamma&org=gamma", 3),
            ("12345", "abcdef", 1),
            ("abcd", "abc", 1),
            ("abc", "xbc", 1),
            ("gamma", "delta", 1),
            ("case=gamma&org=gamma", "case=delta&org=delta", 3),
            ("abcdef", "abXYef", 1),
            ("abc", "abxc", 1),
            ("hello world", "hello there world", 1),
            ("aaaa", "bbbb", 1),
            ("abc", "abcdef", 1),
            ("ab", "ba", 2),
            ("same", "same", 0),
            ("12345", "1x3y5", 2),
            ("abcd", "abXYZd", 1),
        ];
        for (l, r, n) in burp {
            let c = compare(l.as_bytes(), r.as_bytes(), Unit::Bytes);
            assert_eq!(c.differences, *n, "{l:?} vs {r:?}");
            let left: Vec<u8> = c.left.iter().flat_map(|s| s.raw.clone()).collect();
            let right: Vec<u8> = c.right.iter().flat_map(|s| s.raw.clone()).collect();
            assert_eq!(
                (left.as_slice(), right.as_slice()),
                (l.as_bytes(), r.as_bytes())
            );
        }
        // Burp's highlighting of the issue's pair: g modified, a same, mma
        // deleted on the left.
        let c = compare(
            b"case=gamma&org=gamma",
            b"case=delta&org=delta",
            Unit::Bytes,
        );
        let kinds: Vec<(&str, Kind)> = c.left.iter().map(|s| (s.text.as_str(), s.kind)).collect();
        assert_eq!(
            &kinds[..4],
            &[
                ("case=", Kind::Same),
                ("g", Kind::Modified),
                ("a", Kind::Same),
                ("mma", Kind::Deleted)
            ]
        );
    }

    /// Past the table limit the byte compare still completes (Myers).
    #[test]
    fn a_large_byte_compare_falls_back_to_myers() {
        let a = vec![b'a'; 3000];
        let mut b = vec![b'b'; 3000];
        b[1500] = b'a';
        let c = compare(&a, &b, Unit::Bytes);
        assert!(c.differences >= 1);
    }

    fn kinds(spans: &[Span]) -> Vec<(String, Kind)> {
        spans.iter().map(|s| (s.text.clone(), s.kind)).collect()
    }

    #[test]
    fn tokens_cover_the_input() {
        let s = "GET /a?b=1 HTTP/1.1\r\nHost: x".as_bytes();
        for unit in [Unit::Words, Unit::Bytes, Unit::Chars] {
            assert_eq!(tokens(s, unit).concat(), s);
            assert!(tokens(s, unit).iter().all(|t| !t.is_empty()));
        }
        let w: Vec<String> = tokens(b"user=ann  smith!", Unit::Words)
            .iter()
            .map(|t| String::from_utf8_lossy(t).into_owned())
            .collect();
        assert_eq!(w, ["user", "=", "ann", "  ", "smith", "!"]);
        let c = tokens("a\u{e9}\u{20ac}".as_bytes(), Unit::Chars);
        assert_eq!(c.len(), 3);
        // An invalid byte is a token of its own.
        assert_eq!(tokens(&[b'a', 0xff, b'b'], Unit::Chars).len(), 3);
    }

    #[test]
    fn words_marks_modified_deleted_and_added() {
        let c = compare(
            b"session=abc; role=user; theme=dark",
            b"session=xyz; role=user; theme=dark; lang=en",
            Unit::Words,
        );
        assert_eq!(c.differences, 2);
        assert_eq!(
            kinds(&c.left),
            vec![
                ("session=".into(), Kind::Same),
                ("abc".into(), Kind::Modified),
                ("; role=user; theme=dark".into(), Kind::Same)
            ]
        );
        assert_eq!(
            kinds(&c.right),
            vec![
                ("session=".into(), Kind::Same),
                ("xyz".into(), Kind::Modified),
                ("; role=user; theme=dark".into(), Kind::Same),
                ("; lang=en".into(), Kind::Added)
            ]
        );
        let d = compare(b"a b c", b"a c", Unit::Words);
        assert_eq!(
            kinds(&d.left)
                .iter()
                .filter(|(_, k)| *k == Kind::Deleted)
                .count(),
            1
        );
        assert!(d.right.iter().all(|s| s.kind == Kind::Same));
    }

    #[test]
    fn bytes_and_chars_find_single_changes() {
        let c = compare(
            b"Content-Length: 1234\r\n",
            b"Content-Length: 1284\r\n",
            Unit::Bytes,
        );
        assert_eq!(c.differences, 1);
        assert_eq!(
            c.left
                .iter()
                .find(|s| s.kind == Kind::Modified)
                .unwrap()
                .text,
            "3"
        );
        let e = compare("caf\u{e9}".as_bytes(), "cafe".as_bytes(), Unit::Chars);
        assert_eq!(e.left.last().unwrap().text, "\u{e9}");
        assert_eq!(e.right.last().unwrap().text, "e");
        // Identical inputs: one Same span each, no differences.
        let same = compare(b"x y", b"x y", Unit::Words);
        assert_eq!(
            (same.differences, same.left.len(), same.right.len()),
            (0, 1, 1)
        );
        let empty = compare(b"", b"abc", Unit::Bytes);
        assert_eq!(empty.right[0].kind, Kind::Added);
    }

    /// Inputs with nothing in common still give a complete result: every
    /// byte of both sides, as one replaced block.
    #[test]
    fn very_different_inputs_are_one_replaced_block() {
        let a: Vec<u8> = (0..20_000u32).map(|i| (i % 7) as u8 + b'a').collect();
        let b: Vec<u8> = (0..20_000u32).map(|i| (i % 5) as u8 + b'k').collect();
        let c = compare(&a, &b, Unit::Bytes);
        assert_eq!(c.differences, 1);
        assert_eq!(c.left.iter().map(|s| s.raw.len()).sum::<usize>(), a.len());
        assert_eq!(c.right.iter().map(|s| s.raw.len()).sum::<usize>(), b.len());
        assert_eq!(c.left[0].kind, Kind::Modified);
    }

    /// Wall-clock guard for a hard case (many small scattered changes);
    /// ignored in the suite, where load makes time meaningless.
    #[test]
    #[ignore = "wall-clock bound; meaningless under suite load"]
    fn scattered_changes_finish_within_the_budget() {
        let a: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let b: Vec<u8> = (0..200_000u32).map(|i| (i % 241) as u8).collect();
        let t = std::time::Instant::now();
        let c = compare(&a, &b, Unit::Bytes);
        assert!(
            t.elapsed() < DIFF_BUDGET + std::time::Duration::from_secs(3),
            "{:?}",
            t.elapsed()
        );
        assert_eq!(c.left.iter().map(|s| s.raw.len()).sum::<usize>(), a.len());
    }

    #[test]
    fn export_is_an_escaped_html_page() {
        let c = compare(b"<a>1</a>", b"<a>2</a>", Unit::Words);
        let html = export_html(&c, "Word compare of #1 and #2");
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(
            html.contains("<span class=\"mod\">1</span>")
                && html.contains("<span class=\"mod\">2</span>")
        );
        assert!(html.contains("&lt;a&gt;") && !html.contains("<a>"));
        assert!(html.contains("1 difference(s)"));
    }
}
