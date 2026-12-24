//! Exact decimals and how Burp's Numbers payloads write them.

/// The most leading zeros a number is padded to.
const MAX_PAD_DIGITS: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, Hash)]
pub enum NumberBase {
    Decimal,
    Hex,
}

/// An exact decimal: `mant` x 10^-`scale`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dec {
    mant: i128,
    scale: u32,
}

impl Dec {
    pub(crate) const ZERO: Dec = Dec { mant: 0, scale: 0 };

    /// Plain decimal text ("-12", "0.25", ".5"); anything else is None.
    pub(crate) fn parse(text: &str) -> Option<Dec> {
        let t = text.trim();
        let (neg, body) = match t.strip_prefix('-') {
            Some(b) => (true, b),
            None => (false, t.strip_prefix('+').unwrap_or(t)),
        };
        let (int, frac) = body.split_once('.').unwrap_or((body, ""));
        if int.is_empty() && frac.is_empty()
            || !int.bytes().chain(frac.bytes()).all(|b| b.is_ascii_digit())
            || int.len() + frac.len() > 36
        {
            return None;
        }
        let mant: i128 = format!("{int}{frac}").parse().ok()?;
        Some(Dec {
            mant: if neg { -mant } else { mant },
            scale: frac.len() as u32,
        })
    }

    /// Hex text as Burp reads it in hex mode (BigInteger(text, 16)).
    pub(crate) fn parse_hex(text: &str) -> Option<Dec> {
        let t = text.trim();
        let (neg, body) = match t.strip_prefix('-') {
            Some(b) => (true, b),
            None => (false, t.strip_prefix('+').unwrap_or(t)),
        };
        let v = i128::from_str_radix(body, 16).ok()?;
        if body.is_empty() || body.starts_with(['+', '-']) {
            return None;
        }
        Some(Dec {
            mant: if neg { -v } else { v },
            scale: 0,
        })
    }

    pub(crate) fn rescale(self, scale: u32) -> Option<i128> {
        self.mant
            .checked_mul(10i128.checked_pow(scale.checked_sub(self.scale)?)?)
    }

    pub(crate) fn align(a: Dec, b: Dec) -> Option<(i128, i128, u32)> {
        let s = a.scale.max(b.scale);
        Some((a.rescale(s)?, b.rescale(s)?, s))
    }

    /// `self` + `step` x `i`.
    pub(crate) fn plus_times(self, step: Dec, i: usize) -> Option<Dec> {
        let (from, step, scale) = Dec::align(self, step)?;
        Some(Dec {
            mant: from.checked_add(step.checked_mul(i as i128)?)?,
            scale,
        })
    }

    /// How many numbers from `self` by `step` do not pass `to`; `step` points
    /// at `to` and is not zero. One when they do not fit an exact decimal.
    pub(crate) fn steps_to(self, to: Dec, step: Dec) -> usize {
        let steps = || {
            let scale = self.scale.max(to.scale).max(step.scale);
            let way = to.rescale(scale)?.checked_sub(self.rescale(scale)?)?;
            usize::try_from(way.checked_div(step.rescale(scale)?)?).ok()
        };
        steps().map_or(1, |n| n.saturating_add(1))
    }

    pub(crate) fn cmp(self, o: Dec) -> std::cmp::Ordering {
        match Dec::align(self, o) {
            Some((a, b, _)) => a.cmp(&b),
            None => self.to_f64().total_cmp(&o.to_f64()),
        }
    }

    pub(crate) fn signum(self) -> i128 {
        self.mant.signum()
    }

    pub(crate) fn to_f64(self) -> f64 {
        self.mant as f64 / 10f64.powi(self.scale as i32)
    }

    /// Integer part, cut toward zero (BigDecimal.toBigInteger).
    pub(crate) fn trunc(self) -> i128 {
        self.mant / 10i128.pow(self.scale.min(38))
    }

    pub(crate) fn is_integer(self) -> bool {
        self.mant % 10i128.pow(self.scale.min(38)) == 0
    }

    pub(crate) fn from_f64(v: f64) -> Dec {
        // Shortest text that reads back as v, like BigDecimal.valueOf, and
        // without an exponent (`{v:?}` writes 1e16), which parse does not read.
        // Text too long for parse is a whole number of 37 digits or more, or
        // a fraction that rounds to zero in any format.
        Dec::parse(&v.to_string()).unwrap_or(Dec {
            mant: v as i128,
            scale: 0,
        })
    }
}

/// java.text.NumberFormat with grouping off and the given digit limits,
/// rounding HALF_EVEN (the JDK default Burp keeps).
pub(crate) fn java_number_format(
    v: Dec,
    min_int: usize,
    max_int: usize,
    min_frac: usize,
    max_frac: usize,
) -> String {
    let min_int = min_int.min(MAX_PAD_DIGITS);
    let min_frac = min_frac.min(MAX_PAD_DIGITS);
    // NumberFormat raises a maximum to a larger minimum set after it.
    let max_int = max_int.max(min_int);
    let max_frac = max_frac.max(min_frac);
    let neg = v.mant < 0;
    let mag = v.mant.unsigned_abs();
    let max_frac = max_frac.min(38) as u32;
    // Round to max_frac fraction digits.
    let (digits, scale) = if v.scale > max_frac {
        let cut = 10u128.pow(v.scale - max_frac);
        let (q, r) = (mag / cut, mag % cut);
        let half = cut / 2;
        let up = r > half || (r == half && q % 2 == 1);
        (q + up as u128, max_frac)
    } else {
        (mag, v.scale)
    };
    let mut text = digits.to_string();
    if text.len() <= scale as usize {
        text = format!("{}{text}", "0".repeat(scale as usize + 1 - text.len()));
    }
    let (int_part, frac_part) = text.split_at(text.len() - scale as usize);
    let mut frac = frac_part.trim_end_matches('0').to_string();
    while frac.len() < min_frac {
        frac.push('0');
    }
    let mut int = int_part.trim_start_matches('0').to_string();
    if int.len() > max_int {
        int = int[int.len() - max_int..].to_string();
    }
    while int.len() < min_int {
        int.insert(0, '0');
    }
    let mut out = String::new();
    if neg {
        out.push('-');
    }
    if int.is_empty() && frac.is_empty() {
        out.push('0');
        return out;
    }
    out.push_str(&int);
    if !frac.is_empty() {
        out.push('.');
        out.push_str(&frac);
    }
    out
}

/// Burp's hex payload text (burp.Zccg.ZrC): lowercase BigInteger hex, zeros
/// inserted at the very front up to `min`, then cut to its first `max`
/// characters.
pub(crate) fn burp_hex(v: i128, min: usize, max: usize) -> String {
    let mut s = if v < 0 {
        format!("-{:x}", v.unsigned_abs())
    } else {
        format!("{v:x}")
    };
    let min = min.min(MAX_PAD_DIGITS);
    if s.len() < min {
        s.insert_str(0, &"0".repeat(min - s.len()));
    }
    s.truncate(max);
    s
}

/// How Numbers writes a value: decimal with four digit limits, or hex.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NumberFormat {
    pub(crate) base: NumberBase,
    pub(crate) min_int: usize,
    pub(crate) max_int: usize,
    pub(crate) min_frac: usize,
    pub(crate) max_frac: usize,
}

impl NumberFormat {
    pub(crate) fn write(&self, v: Dec) -> String {
        match self.base {
            NumberBase::Hex => burp_hex(v.trunc(), self.min_int, self.max_int),
            NumberBase::Decimal => {
                java_number_format(v, self.min_int, self.max_int, self.min_frac, self.max_frac)
            }
        }
    }
}
