//! Operations on text for Decoder, its recipes and the conversion tags:
//! compression, string escapes, invisible Unicode, JSON, character sets, Unix
//! time and JSON Web Tokens. The table in [`arg_ops`] lists them.

use std::io::Read;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::decoder_ops::{DecodeError, MAX_OUTPUT};

type Done = Result<Vec<u8>, DecodeError>;

fn refused(reason: impl Into<String>) -> DecodeError {
    DecodeError(reason.into())
}

fn too_large() -> DecodeError {
    refused(format!(
        "the result would be over the {} MiB limit",
        MAX_OUTPUT >> 20
    ))
}

/// The argument as a word in lower case; `usual` when it is not given or empty.
fn word(args: &[&[u8]], at: usize, usual: &str) -> String {
    let given = args.get(at).copied().unwrap_or_default();
    let given = String::from_utf8_lossy(given).trim().to_ascii_lowercase();
    if given.is_empty() {
        usual.to_string()
    } else {
        given
    }
}

// ----- Compression -----

fn unknown_format(name: &str) -> DecodeError {
    refused(format!(
        "the format is gzip, zlib, deflate, br or zstd, not {name:?}"
    ))
}

pub(crate) fn compress(args: &[&[u8]], text: &[u8]) -> Done {
    use flate2::Compression;
    let level = Compression::default();
    let mut out = Vec::new();
    let format = word(args, 0, "gzip");
    let made = match format.as_str() {
        "gzip" => flate2::bufread::GzEncoder::new(text, level).read_to_end(&mut out),
        "zlib" => flate2::bufread::ZlibEncoder::new(text, level).read_to_end(&mut out),
        "deflate" => flate2::bufread::DeflateEncoder::new(text, level).read_to_end(&mut out),
        "br" | "brotli" => brotli::CompressorReader::new(text, 4096, 9, 22).read_to_end(&mut out),
        "zstd" => {
            let level = ruzstd::encoding::CompressionLevel::Fastest;
            return Ok(ruzstd::encoding::compress_to_vec(text, level));
        }
        other => return Err(unknown_format(other)),
    };
    made.map_err(|e| refused(format!("{format}: {e}")))?;
    Ok(out)
}

/// flate2's readers end without a word where the data does; here that is an
/// error.
fn inflate(text: &[u8], zlib: bool) -> Done {
    use flate2::{Decompress, FlushDecompress, Status};
    let name = if zlib { "zlib" } else { "raw DEFLATE" };
    let mut stream = Decompress::new(zlib);
    let mut out = Vec::new();
    loop {
        out.reserve(64 * 1024);
        let (read, made) = (stream.total_in(), out.len());
        let status = stream
            .decompress_vec(&text[read as usize..], &mut out, FlushDecompress::None)
            .map_err(|e| refused(format!("this is not {name}: {e}")))?;
        if out.len() > MAX_OUTPUT {
            return Err(too_large());
        }
        if status == Status::StreamEnd {
            return Ok(out);
        }
        if stream.total_in() == read && out.len() == made {
            return Err(refused(format!("the {name} data is cut short")));
        }
    }
}

pub(crate) fn decompress(args: &[&[u8]], text: &[u8]) -> Done {
    // A small text can hold a huge one: one byte more than is allowed tells.
    fn read(from: impl Read, format: &str) -> Done {
        let mut out = Vec::new();
        from.take(MAX_OUTPUT as u64 + 1)
            .read_to_end(&mut out)
            .map_err(|e| refused(format!("this is not {format}, or it is cut short: {e}")))?;
        if out.len() > MAX_OUTPUT {
            return Err(too_large());
        }
        Ok(out)
    }
    let format = word(args, 0, "gzip");
    match format.as_str() {
        "gzip" => read(flate2::bufread::MultiGzDecoder::new(text), "gzip"),
        "zlib" => inflate(text, true),
        "deflate" => inflate(text, false),
        "br" | "brotli" => read(brotli::Decompressor::new(text, 4096), "Brotli"),
        "zstd" => {
            let frame = ruzstd::decoding::StreamingDecoder::new(text)
                .map_err(|e| refused(format!("this is not zstd: {e}")))?;
            read(frame, "zstd")
        }
        other => Err(unknown_format(other)),
    }
}

// ----- String escapes -----

fn push_unicode_escape(c: char, out: &mut String) {
    for unit in c.encode_utf16(&mut [0; 2]) {
        out.push_str(&format!("\\u{unit:04x}"));
    }
}

/// `js`: for a string in any quotes in a script; `json`: for a JSON string;
/// `unicode`: what is not ASCII as `\uXXXX`; `unicode-all`: everything.
pub(crate) fn escape(args: &[&[u8]], text: &[u8]) -> Done {
    let style = word(args, 0, "js");
    let text = String::from_utf8_lossy(text);
    if style == "json" {
        let quoted = serde_json::to_string(&text).map_err(|e| refused(e.to_string()))?;
        return Ok(quoted.as_bytes()[1..quoted.len() - 1].to_vec());
    }
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match style.as_str() {
            "js" => match c {
                '\\' | '\'' | '"' | '`' => out.extend(['\\', c]),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                // Line ends in a script, though not in JSON.
                '\u{2028}' | '\u{2029}' => push_unicode_escape(c, &mut out),
                c if c.is_ascii_control() => out.push_str(&format!("\\x{:02x}", c as u32)),
                c => out.push(c),
            },
            "unicode" if c.is_ascii() => out.push(c),
            "unicode" | "unicode-all" => push_unicode_escape(c, &mut out),
            other => {
                return Err(refused(format!(
                    "the style is js, json, unicode or unicode-all, not {other:?}"
                )));
            }
        }
    }
    Ok(out.into_bytes())
}

/// The escapes of a script's or a JSON string undone. One that is not complete
/// stays as it is.
pub(crate) fn unescape(_: &[&[u8]], text: &[u8]) -> Done {
    let text = String::from_utf8_lossy(text);
    let mut out = String::with_capacity(text.len());
    // The code units of `\uXXXX` escapes in a row: two can be one character.
    let mut units: Vec<u16> = Vec::new();
    let flush = |units: &mut Vec<u16>, out: &mut String| {
        out.push_str(&String::from_utf16_lossy(units));
        units.clear();
    };
    let hex = |digits: Option<&str>| {
        digits
            .filter(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_hexdigit()))
            .and_then(|d| u32::from_str_radix(d, 16).ok())
    };
    let mut rest: &str = &text;
    while let Some(at) = rest.find('\\') {
        if at > 0 {
            flush(&mut units, &mut out);
            out.push_str(&rest[..at]);
        }
        let tail = &rest[at + 1..];
        if let Some(unit) = tail.strip_prefix('u').and_then(|t| hex(t.get(..4))) {
            units.push(unit as u16);
            rest = &tail[5..];
            continue;
        }
        flush(&mut units, &mut out);
        let Some(kind) = tail.chars().next() else {
            rest = "\\";
            break;
        };
        let after = &tail[kind.len_utf8()..];
        let braced = after
            .strip_prefix('{')
            .and_then(|t| t.split_once('}'))
            .filter(|_| kind == 'u');
        let octal = tail
            .bytes()
            .take(if kind <= '3' { 3 } else { 2 })
            .take_while(|b| matches!(b, b'0'..=b'7'))
            .count();
        let (made, left) = match kind {
            'n' => (Some('\n'), after),
            'r' => (Some('\r'), after),
            't' => (Some('\t'), after),
            'b' => (Some('\u{8}'), after),
            'f' => (Some('\u{c}'), after),
            'v' => (Some('\u{b}'), after),
            'x' => match hex(after.get(..2)) {
                Some(code) => (char::from_u32(code), &after[2..]),
                None => (None, after),
            },
            'u' => match braced {
                Some((digits, left)) => (hex(Some(digits)).and_then(char::from_u32), left),
                None => (None, after),
            },
            '0'..='7' => (
                u32::from_str_radix(&tail[..octal], 8)
                    .ok()
                    .and_then(char::from_u32),
                &tail[octal..],
            ),
            // A line that goes on in the next one.
            '\n' => {
                rest = after;
                continue;
            }
            other => (Some(other), after),
        };
        match made {
            Some(c) => {
                out.push(c);
                rest = left;
            }
            None => {
                out.push('\\');
                rest = tail;
            }
        }
    }
    flush(&mut units, &mut out);
    out.push_str(rest);
    Ok(out.into_bytes())
}

// ----- URL and HTML -----

/// Only what has a meaning in a URL, as in Intruder.
pub(crate) fn url_encode_key(_: &[&[u8]], text: &[u8]) -> Done {
    let text = String::from_utf8_lossy(text);
    Ok(webprobe_support::util::url_encode_key(&text).into_bytes())
}

/// The form that JavaScript's old `escape` and IIS know.
pub(crate) fn url_encode_unicode(_: &[&[u8]], text: &[u8]) -> Done {
    let text = String::from_utf8_lossy(text);
    let units = text.encode_utf16().map(|unit| format!("%u{unit:04x}"));
    Ok(units.collect::<String>().into_bytes())
}

/// Percent escapes only: a plus sign stays, as in a path.
pub(crate) fn url_decode_path(_: &[&[u8]], text: &[u8]) -> Done {
    let digit = |at: usize| (*text.get(at)? as char).to_digit(16);
    let mut out = Vec::with_capacity(text.len());
    let mut at = 0;
    while at < text.len() {
        match (digit(at + 1), digit(at + 2)) {
            (Some(high), Some(low)) if text[at] == b'%' => {
                out.push((high * 16 + low) as u8);
                at += 3;
            }
            _ => {
                out.push(text[at]);
                at += 1;
            }
        }
    }
    Ok(out)
}

/// Every character as a numeric reference.
pub(crate) fn html_encode_all(args: &[&[u8]], text: &[u8]) -> Done {
    let form: fn(u32) -> String = match word(args, 0, "hex").as_str() {
        "hex" => |c| format!("&#x{c:x};"),
        "decimal" => |c| format!("&#{c};"),
        other => {
            return Err(refused(format!(
                "the form is hex or decimal, not {other:?}"
            )));
        }
    };
    let text = String::from_utf8_lossy(text);
    Ok(text
        .chars()
        .map(|c| form(c as u32))
        .collect::<String>()
        .into_bytes())
}

// ----- Invisible Unicode -----

/// The tag characters: U+E0000 and the ASCII code of what each stands for.
const TAGS: u32 = 0xE0000;
const LANGUAGE_TAG: char = '\u{E0001}';
const CANCEL_TAG: char = '\u{E007F}';

/// Text that no screen shows and a language model still reads.
pub(crate) fn hide(args: &[&[u8]], text: &[u8]) -> Done {
    let ends = match word(args, 0, "tagged").as_str() {
        "tagged" => true,
        "bare" => false,
        other => {
            return Err(refused(format!(
                "the ends are tagged or bare, not {other:?}"
            )));
        }
    };
    let mut out = String::with_capacity(text.len() * 4 + 8);
    out.extend(ends.then_some(LANGUAGE_TAG));
    for c in String::from_utf8_lossy(text).chars() {
        let hidden = matches!(c, ' '..='~').then(|| char::from_u32(TAGS + c as u32));
        out.push(hidden.flatten().ok_or_else(|| {
            refused(format!(
                "only printable ASCII can be hidden, not U+{:04X}",
                c as u32
            ))
        })?);
    }
    out.extend(ends.then_some(CANCEL_TAG));
    Ok(out.into_bytes())
}

pub(crate) fn reveal(_: &[&[u8]], text: &[u8]) -> Done {
    let text = String::from_utf8_lossy(text);
    let shown = text
        .chars()
        .filter(|c| !matches!(*c, LANGUAGE_TAG | CANCEL_TAG))
        .map(|c| match (c as u32).checked_sub(TAGS) {
            Some(code @ 0x20..=0x7E) => char::from_u32(code).unwrap_or(c),
            _ => c,
        });
    Ok(shown.collect::<String>().into_bytes())
}

// ----- JSON -----

/// `text` with its own order, numbers and repeated names; only the white space
/// between the values changes.
fn json(text: &[u8], indent: bool) -> Done {
    serde_json::from_slice::<serde::de::IgnoredAny>(text)
        .map_err(|e| refused(format!("this is not JSON: {e}")))?;
    let mut out = Vec::with_capacity(text.len());
    let mut depth = 0usize;
    let line = |out: &mut Vec<u8>, depth: usize| {
        if indent {
            out.push(b'\n');
            out.resize(out.len() + depth * 2, b' ');
        }
    };
    let mut bytes = text.iter().copied().enumerate().peekable();
    while let Some((at, b)) = bytes.next() {
        if out.len() > MAX_OUTPUT {
            return Err(too_large());
        }
        match b {
            b' ' | b'\t' | b'\r' | b'\n' => {}
            b'"' => {
                out.push(b);
                let mut escaped = false;
                for (_, b) in bytes.by_ref() {
                    out.push(b);
                    if b == b'"' && !escaped {
                        break;
                    }
                    escaped = b == b'\\' && !escaped;
                }
            }
            b'{' | b'[' => {
                out.push(b);
                let next = text[at + 1..].iter().find(|b| !b.is_ascii_whitespace());
                if matches!(next, Some(b'}' | b']')) {
                    while bytes.next_if(|(_, b)| b.is_ascii_whitespace()).is_some() {}
                    out.extend(bytes.next().map(|(_, b)| b));
                } else {
                    depth += 1;
                    line(&mut out, depth);
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                line(&mut out, depth);
                out.push(b);
            }
            b',' => {
                out.push(b);
                line(&mut out, depth);
            }
            b':' if indent => out.extend(b": "),
            b => out.push(b),
        }
    }
    Ok(out)
}

pub(crate) fn json_indent(_: &[&[u8]], text: &[u8]) -> Done {
    json(text, true)
}

pub(crate) fn json_minify(_: &[&[u8]], text: &[u8]) -> Done {
    json(text, false)
}

// ----- Character sets -----

fn wide(text: &str, big: bool) -> Vec<u8> {
    text.encode_utf16()
        .flat_map(|u| {
            if big {
                u.to_be_bytes()
            } else {
                u.to_le_bytes()
            }
        })
        .collect()
}

fn from_wide(bytes: &[u8], big: bool) -> Option<String> {
    let (units, []) = bytes.as_chunks::<2>() else {
        return None;
    };
    let units = units.iter().map(|u| {
        if big {
            u16::from_be_bytes(*u)
        } else {
            u16::from_le_bytes(*u)
        }
    });
    char::decode_utf16(units).collect::<Result<_, _>>().ok()
}

fn named(name: &str) -> Result<&'static encoding_rs::Encoding, DecodeError> {
    encoding_rs::Encoding::for_label(name.as_bytes())
        .ok_or_else(|| refused(format!("no character set is called {name:?}")))
}

fn charset_to_text(name: &str, bytes: &[u8]) -> Result<Option<String>, DecodeError> {
    Ok(match name {
        "utf-8" | "utf8" => String::from_utf8(bytes.to_vec()).ok(),
        "us-ascii" | "ascii" => bytes
            .is_ascii()
            .then(|| bytes.iter().map(|b| char::from(*b)).collect()),
        // The standard for the web reads these names as Windows-1252.
        "iso-8859-1" | "latin1" | "latin-1" => Some(bytes.iter().map(|b| char::from(*b)).collect()),
        "utf-16be" => from_wide(bytes, true),
        "utf-16le" => from_wide(bytes, false),
        "utf-16" => match bytes {
            [0xFF, 0xFE, rest @ ..] => from_wide(rest, false),
            [0xFE, 0xFF, rest @ ..] => from_wide(rest, true),
            _ => from_wide(bytes, true),
        },
        "utf-32" => {
            let (units, rest) = bytes.as_chunks::<4>();
            let chars = units.iter().map(|u| char::from_u32(u32::from_be_bytes(*u)));
            rest.is_empty().then(|| chars.collect()).flatten()
        }
        other => named(other)?
            .decode_without_bom_handling_and_without_replacement(bytes)
            .map(std::borrow::Cow::into_owned),
    })
}

fn text_to_charset(name: &str, text: &str) -> Result<Option<Vec<u8>>, DecodeError> {
    Ok(match name {
        "utf-8" | "utf8" => Some(text.as_bytes().to_vec()),
        "us-ascii" | "ascii" => text.is_ascii().then(|| text.as_bytes().to_vec()),
        "iso-8859-1" | "latin1" | "latin-1" => {
            text.chars().map(|c| u8::try_from(c as u32).ok()).collect()
        }
        "utf-16be" => Some(wide(text, true)),
        "utf-16le" => Some(wide(text, false)),
        "utf-16" => Some([&[0xFE, 0xFF][..], &wide(text, true)].concat()),
        "utf-32" => Some(
            text.chars()
                .flat_map(|c| (c as u32).to_be_bytes())
                .collect(),
        ),
        other => {
            let (bytes, _, unmappable) = named(other)?.encode(text);
            (!unmappable).then(|| bytes.into_owned())
        }
    })
}

/// The text of one character set in the bytes of another. A character that
/// one of them does not have is an error, not a question mark.
pub(crate) fn charset(args: &[&[u8]], bytes: &[u8]) -> Done {
    let (from, to) = (word(args, 0, "utf-8"), word(args, 1, "utf-16le"));
    let text =
        charset_to_text(&from, bytes)?.ok_or_else(|| refused(format!("the text is not {from}")))?;
    text_to_charset(&to, &text)?
        .ok_or_else(|| refused(format!("{to} does not have every character of the text")))
}

// ----- Unix time -----

/// The days from 1970-01-01 to a date of the Gregorian calendar.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let of_era = year.rem_euclid(400);
    let of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let days = days + 719_468;
    let era = days.div_euclid(146_097);
    let of_era = days.rem_euclid(146_097);
    let year = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year + year / 4 - year / 100);
    let month = (5 * of_year + 2) / 153;
    let day = of_year - (153 * month + 2) / 5 + 1;
    let month = if month < 10 { month + 3 } else { month - 9 };
    (year + era * 400 + i64::from(month <= 2), month, day)
}

/// From this on, a number is read as milliseconds: as seconds it would be
/// after the year 5000.
const MILLIS_FROM: u64 = 100_000_000_000;

fn date_of(millis: i64) -> String {
    let (seconds, part) = (millis.div_euclid(1000), millis.rem_euclid(1000));
    let (year, month, day) = civil_from_days(seconds.div_euclid(86_400));
    let clock = seconds.rem_euclid(86_400);
    let part = if part == 0 {
        String::new()
    } else {
        format!(".{part:03}")
    };
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}{part}Z",
        clock / 3600,
        clock / 60 % 60,
        clock % 60
    )
}

/// The milliseconds of `2026-12-30`, `2026-12-30T10:15`, `2026-12-30 10:15:00.5Z`
/// or `…+02:00`; UTC when no zone is given.
fn millis_of(date: &str) -> Option<i64> {
    fn number(text: &str, digits: usize, in_range: std::ops::RangeInclusive<i64>) -> Option<i64> {
        let whole = text.len() == digits && text.bytes().all(|b| b.is_ascii_digit());
        let n = whole.then(|| text.parse().ok()).flatten()?;
        in_range.contains(&n).then_some(n)
    }
    let (day, clock) = match date.split_once(['T', 't', ' ']) {
        Some((day, clock)) => (day, clock.trim()),
        None => (date, "00:00Z"),
    };
    let mut parts = day.split('-');
    let year = number(parts.next()?, 4, 0..=9999)?;
    let month = number(parts.next()?, 2, 1..=12)?;
    let mday = number(parts.next()?, 2, 1..=31)?;
    let days = days_from_civil(year, month, mday);
    // The 31st of a month that has fewer days is no date.
    if parts.next().is_some() || civil_from_days(days) != (year, month, mday) {
        return None;
    }
    let (clock, offset) = match clock.find(['Z', 'z', '+', '-']) {
        Some(at) if clock[at..].eq_ignore_ascii_case("z") => (&clock[..at], 0),
        Some(at) => {
            let (hours, minutes) = clock[at + 1..].split_once(':')?;
            let minutes = number(hours, 2, 0..=23)? * 60 + number(minutes, 2, 0..=59)?;
            let sign = if clock[at..].starts_with('-') { -1 } else { 1 };
            (&clock[..at], sign * minutes)
        }
        None => (clock, 0),
    };
    let mut parts = clock.split(':');
    let hour = number(parts.next()?, 2, 0..=23)?;
    let minute = number(parts.next()?, 2, 0..=59)?;
    let (second, part) = match parts.next() {
        None => (0, 0),
        Some(text) => {
            let (second, part) = text.split_once('.').unwrap_or((text, "0"));
            let part = format!("{:0<3}", part.get(..3).unwrap_or(part));
            (number(second, 2, 0..=59)?, number(&part, 3, 0..=999)?)
        }
    };
    if parts.next().is_some() {
        return None;
    }
    let minutes = days * 1440 + hour * 60 + minute - offset;
    Some((minutes * 60 + second) * 1000 + part)
}

/// A Unix time as a date, and a date as a Unix time in seconds, or in the unit
/// that is asked for.
pub(crate) fn unix_time(args: &[&[u8]], text: &[u8]) -> Done {
    let unit = word(args, 0, "");
    let millis = match unit.as_str() {
        "" => None,
        "s" | "seconds" => Some(false),
        "ms" | "milliseconds" => Some(true),
        other => {
            return Err(refused(format!(
                "the unit is seconds or milliseconds, not {other:?}"
            )));
        }
    };
    let text = String::from_utf8_lossy(text);
    let text = text.trim();
    if let Ok(n) = text.parse::<i64>() {
        let millis = if millis.unwrap_or(n.unsigned_abs() >= MILLIS_FROM) {
            Some(n)
        } else {
            n.checked_mul(1000)
        };
        // The years that have four digits.
        let range =
            days_from_civil(0, 1, 1) * 86_400_000..days_from_civil(10_000, 1, 1) * 86_400_000;
        return millis
            .filter(|m| range.contains(m))
            .map(|m| date_of(m).into_bytes())
            .ok_or_else(|| refused("that time is outside the years 0 to 9999"));
    }
    let at = millis_of(text).ok_or_else(|| {
        refused("this is neither a number nor a date such as 2026-12-30T10:15:00Z")
    })?;
    let n = if millis == Some(true) {
        at
    } else {
        at.div_euclid(1000)
    };
    Ok(n.to_string().into_bytes())
}

// ----- Base64url and JSON Web Tokens -----

pub(crate) fn base64url_encode(_: &[&[u8]], text: &[u8]) -> Done {
    Ok(URL_SAFE_NO_PAD.encode(text).into_bytes())
}

/// Either alphabet, with or without padding.
pub(crate) fn base64url_decode(_: &[&[u8]], text: &[u8]) -> Done {
    let plain: Vec<u8> = text
        .iter()
        .filter(|b| !b.is_ascii_whitespace())
        .map(|b| match b {
            b'+' => b'-',
            b'/' => b'_',
            b => *b,
        })
        .collect();
    let end = plain.iter().rposition(|b| *b != b'=').map_or(0, |i| i + 1);
    // Tokens in the wild have stray bits at the end; a decoder is to show them.
    let lenient = base64::engine::GeneralPurpose::new(
        &base64::alphabet::URL_SAFE,
        base64::engine::GeneralPurposeConfig::new()
            .with_decode_allow_trailing_bits(true)
            .with_decode_padding_mode(base64::engine::DecodePaddingMode::RequireNone),
    );
    lenient
        .decode(&plain[..end])
        .map_err(|e| refused(format!("this is not Base64: {e}")))
}

/// The header and the claims of a signed token as JSON, and its signature as
/// it is written. The signature is not checked.
pub(crate) fn jwt_decode(_: &[&[u8]], text: &[u8]) -> Done {
    let text = String::from_utf8_lossy(text);
    let token = text.trim();
    let token = match token.split_once(' ') {
        Some((scheme, token)) if scheme.eq_ignore_ascii_case("bearer") => token.trim(),
        _ => token,
    };
    let parts: Vec<&str> = token.split('.').collect();
    let [header, claims, signature] = parts[..] else {
        return Err(refused(match parts.len() {
            5 => "this token is encrypted: only its header can be read without the key".into(),
            n => format!("a signed token has three parts between dots, not {n}"),
        }));
    };
    let mut out = b"{\"header\":".to_vec();
    for (part, what, next) in [
        (header, "header", &b",\"payload\":"[..]),
        (claims, "payload", &b",\"signature\":"[..]),
    ] {
        let part = base64url_decode(&[], part.as_bytes())
            .and_then(|json| json_minify(&[], &json))
            .map_err(|e| refused(format!("the {what}: {}", e.0)))?;
        out.extend(part);
        out.extend(next);
    }
    out.extend(serde_json::json!(signature).to_string().into_bytes());
    out.push(b'}');
    json(&out, true)
}

#[cfg(test)]
mod tests {
    use crate::steps::Step;

    fn run(op: &str, args: &[&str], text: impl AsRef<[u8]>) -> Result<Vec<u8>, String> {
        let step = Step {
            op: op.into(),
            args: args.iter().map(|a| (*a).to_string()).collect(),
        };
        step.run(text.as_ref()).map_err(|e| e.0)
    }

    fn text(op: &str, args: &[&str], input: impl AsRef<[u8]>) -> String {
        String::from_utf8(run(op, args, input).unwrap()).unwrap()
    }

    #[test]
    fn every_format_is_undone_and_only_by_its_own_name() {
        let raw = b"some text \xff ".repeat(50);
        let formats = ["gzip", "zlib", "deflate", "br", "zstd"];
        for format in formats {
            let small = run("compress", &[format], &raw).unwrap();
            assert!(small.len() < raw.len(), "{format}");
            assert_eq!(run("decompress", &[format], &small).unwrap(), raw);
            let half = &small[..small.len() / 2];
            assert!(run("decompress", &[format], half).is_err(), "{format}");
        }
        let gzip = run("compress", &[], &raw).unwrap();
        assert_eq!(run("decompress", &[], &gzip).unwrap(), raw);
        assert!(run("decompress", &["zlib"], &gzip).is_err());
        assert!(run("compress", &["zip"], &raw).is_err());
    }

    #[test]
    fn a_small_text_that_holds_a_huge_one_is_refused() {
        let zeros = vec![0; super::MAX_OUTPUT + 1];
        for format in ["gzip", "zlib"] {
            let small = run("compress", &[format], &zeros).unwrap();
            let error = run("decompress", &[format], small).unwrap_err();
            assert!(error.contains("16 MiB"), "{error}");
        }
    }

    #[test]
    fn strings_are_escaped_for_where_they_go() {
        let input = "a'\"\\\n\u{1}é😀";
        assert_eq!(text("escape", &[], input), "a\\'\\\"\\\\\\n\\x01é😀");
        assert_eq!(text("escape", &["json"], input), "a'\\\"\\\\\\n\\u0001é😀");
        assert_eq!(
            text("escape", &["unicode"], "aé😀"),
            "a\\u00e9\\ud83d\\ude00"
        );
        assert_eq!(text("escape", &["unicode-all"], "a<"), "\\u0061\\u003c");
        assert!(run("escape", &["c"], input).is_err());
        for style in ["js", "json", "unicode-all"] {
            assert_eq!(
                text("unescape", &[], text("escape", &[style], input)),
                input
            );
        }
    }

    #[test]
    fn urls_and_html_are_encoded_in_the_form_that_is_asked_for() {
        assert_eq!(text("url-encode-unicode", &[], "a<é"), "%u0061%u003c%u00e9");
        let key = text("url-encode-key", &[], "a/b&c");
        assert!(key.starts_with('a') && !key.contains('&'), "{key}");
        assert_eq!(text("url-decode-path", &[], "a+b%2Bc%zz%4"), "a+b+c%zz%4");
        assert_eq!(text("html-encode-all", &[], "a<"), "&#x61;&#x3c;");
        assert_eq!(text("html-encode-all", &["decimal"], "a<"), "&#97;&#60;");
        for form in ["hex", "decimal"] {
            let there = text("html-encode-all", &[form], "é<b>");
            assert_eq!(text("html-decode", &[], there), "é<b>");
        }
        assert!(run("html-encode-all", &["octal"], "a").is_err());
    }

    #[test]
    fn escapes_are_undone_and_what_is_none_stays() {
        assert_eq!(
            text("unescape", &[], r"\x41\u{1F600}\101\0\/\q"),
            "A😀A\0/q"
        );
        assert_eq!(text("unescape", &[], r"\uD83D\uDE00!"), "😀!");
        for whole in [r"\xZZ", r"\u12", r"\u{zz}", r"\u{110000}", "end\\", "é"] {
            assert_eq!(text("unescape", &[], whole), whole);
        }
    }

    #[test]
    fn hidden_text_is_invisible_and_comes_back() {
        let hidden = text("hide", &[], "Ignore this");
        assert!(
            hidden
                .chars()
                .all(|c| ('\u{E0001}'..='\u{E007F}').contains(&c))
        );
        assert_eq!(hidden.chars().count(), 13);
        assert_eq!(
            text("reveal", &[], format!("seen{hidden}é")),
            "seenIgnore thisé"
        );
        assert_eq!(text("hide", &["bare"], "ab").chars().count(), 2);
        assert!(run("hide", &[], "é").is_err());
    }

    /// Order, long numbers and repeated names are what a parser would lose.
    #[test]
    fn json_changes_its_white_space_only() {
        let input = r#" {"b" : 12345678901234567890.10, "a":[ ],"a":[1,{"x":"a, \"b\" : {"}] } "#;
        let small = r#"{"b":12345678901234567890.10,"a":[],"a":[1,{"x":"a, \"b\" : {"}]}"#;
        assert_eq!(text("json-minify", &[], input), small);
        let indented = "{\n  \"b\": 12345678901234567890.10,\n  \"a\": [],\n  \"a\": [\n    1,\n    {\n      \"x\": \"a, \\\"b\\\" : {\"\n    }\n  ]\n}";
        assert_eq!(text("json-indent", &[], input), indented);
        assert_eq!(text("json-minify", &[], indented), small);
        for broken in ["", "{", "{'a':1}", "[1,]"] {
            assert!(run("json-indent", &[], broken).is_err(), "{broken}");
        }
    }

    #[test]
    fn a_text_goes_from_one_character_set_to_another() {
        assert_eq!(
            run("charset", &["utf-8", "utf-16le"], "é").unwrap(),
            [0xE9, 0]
        );
        assert_eq!(run("charset", &["utf-8", "latin1"], "é").unwrap(), [0xE9]);
        assert_eq!(
            run("charset", &["utf-8", "windows-1252"], "€").unwrap(),
            [0x80]
        );
        assert_eq!(text("charset", &["shift_jis", "utf-8"], [0x82, 0xA0]), "あ");
        for set in ["utf-16", "utf-16be", "utf-16le", "utf-32"] {
            let there = run("charset", &["utf-8", set], "a€😀").unwrap();
            assert_eq!(text("charset", &[set, "utf-8"], there), "a€😀", "{set}");
        }
        assert!(run("charset", &["utf-8", "latin1"], "€").is_err());
        assert!(run("charset", &["utf-8", "utf-16"], [0xFF]).is_err());
        assert!(run("charset", &["utf-16le", "utf-8"], [1]).is_err());
        assert!(run("charset", &["klingon", "utf-8"], "a").is_err());
    }

    #[test]
    fn a_unix_time_is_a_date_and_back() {
        for (n, date) in [
            ("0", "1970-01-01T00:00:00Z"),
            ("951782400", "2000-02-29T00:00:00Z"),
            ("-1", "1969-12-31T23:59:59Z"),
            ("1798625700", "2026-12-30T10:15:00Z"),
        ] {
            assert_eq!(text("unix-time", &[], n), date);
            assert_eq!(text("unix-time", &[], date), n);
        }
        // Milliseconds are told by their size, or by the argument.
        assert_eq!(
            text("unix-time", &[], "1798625700250"),
            "2026-12-30T10:15:00.250Z"
        );
        assert_eq!(
            text("unix-time", &["ms"], "250"),
            "1970-01-01T00:00:00.250Z"
        );
        assert_eq!(
            text("unix-time", &["ms"], "2026-12-30 12:15:00.25+02:00"),
            "1798625700250"
        );
        assert_eq!(text("unix-time", &[], " 2026-12-30 "), "1798588800");
        for wrong in [
            "",
            "soon",
            "2026-02-30",
            "2026-13-01",
            "2026-12-30T25:00",
            "9223372036854775807",
            "-9223372036854775808",
        ] {
            assert!(run("unix-time", &[], wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn a_token_is_read_without_its_key() {
        let claims = r#"{"sub":"é>?","exp":1}"#;
        let token = text("jwt", &["HS256", "fixture"], claims);
        let read = text("jwt-decode", &[], format!("Bearer {token}"));
        assert!(read.contains("\"alg\": \"HS256\""), "{read}");
        assert!(read.contains("\"sub\": \"é>?\""), "{read}");
        let signature = token.rsplit('.').next().unwrap();
        assert!(
            read.contains(&format!("\"signature\": \"{signature}\"")),
            "{read}"
        );
        for wrong in ["a.b", "a.b.c", "a.b.c.d.e"] {
            assert!(run("jwt-decode", &[], wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn base64url_takes_either_alphabet() {
        let bytes = [0xFB, 0xFF, 0xFE, 1];
        assert_eq!(text("base64url-encode", &[], bytes), "-__-AQ");
        for form in ["-__-AQ", "+//+AQ==", "-__- AQ=\n"] {
            assert_eq!(run("base64url-decode", &[], form).unwrap(), bytes, "{form}");
        }
        assert!(run("base64url-decode", &[], "a*").is_err());
    }
}
