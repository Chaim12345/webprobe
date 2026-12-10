//! Number and character formatting for the Sequencer's result texts.

/// A probability as Burp prints it in an anomaly: "less than 0.0001%" at or
/// below 1e-6, otherwise the percentage cut (not rounded) to two significant
/// digits, a trailing zero kept, as in "0.0054%" or "0.0030%".
pub(crate) fn probability(p: f64) -> String {
    if p <= 1.0e-6 {
        return "less than 0.0001%".to_string();
    }
    format!("{}%", two_significant_digits(p * 100.0))
}

/// `x` (positive) truncated to two significant digits and written without
/// an exponent: the digits stop at the second significant one ("0.0030"),
/// or at the units when that one lies left of the point ("120").
fn two_significant_digits(x: f64) -> String {
    // The exact decimal expansion, far past the digits that matter.
    let exact = format!("{x:.60}");
    let (int, frac) = exact.split_once('.').unwrap_or((&exact, ""));
    let mut out = String::with_capacity(24);
    let mut significant = 0;
    for ch in int.chars() {
        if significant >= 2 {
            out.push('0');
        } else {
            if ch != '0' || significant > 0 {
                significant += 1;
            }
            out.push(ch);
        }
    }
    if significant >= 2 {
        return out;
    }
    out.push('.');
    for ch in frac.chars() {
        if ch != '0' || significant > 0 {
            significant += 1;
        }
        out.push(ch);
        if significant >= 2 {
            break;
        }
    }
    out
}

/// A number in the pattern "#,##0.##": thousands separated by commas, at
/// most two decimals (half-even on the exact binary value), no trailing
/// zeros.
pub fn decimal(x: f64) -> String {
    let fixed = format!("{:.2}", x.abs());
    let (int, frac) = fixed.split_once('.').unwrap_or((&fixed, ""));
    let mut grouped = String::with_capacity(int.len() + int.len() / 3 + 4);
    for (i, ch) in int.chars().enumerate() {
        if i > 0 && (int.len() - i) % 3 == 0 {
            grouped.push(',');
        }
        grouped.push(ch);
    }
    let frac = frac.trim_end_matches('0');
    let body = if frac.is_empty() {
        grouped
    } else {
        format!("{grouped}.{frac}")
    };
    if x < 0.0 && body.chars().any(|c| c.is_ascii_digit() && c != '0') {
        format!("-{body}")
    } else {
        body
    }
}

/// A token character in a result text: printable ASCII as itself, any
/// other byte in hex.
pub(crate) fn character(c: u8) -> String {
    if c.is_ascii_graphic() || c == b' ' {
        char::from(c).to_string()
    } else {
        format!("0x{c:02x}")
    }
}
