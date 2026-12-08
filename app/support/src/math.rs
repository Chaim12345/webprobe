//! Statistical helpers shared by the analysis logic: the regularized
//! upper incomplete gamma function Q (series and continued-fraction
//! forms) and the chi-square survival function built on it. Kept in
//! webprobe-support so both webprobe-analysis and the sequencer bit
//! tests (seq_bits) can use them without a support <-> analysis
//! dependency cycle (phase 1 crate split).

/// Upper tail of the chi-square distribution: the regularised incomplete
/// gamma function Q(df/2, statistic/2), computed with the standard series /
/// continued-fraction pair.
pub fn chi_square_survival(statistic: f64, shape: f64) -> f64 {
    let x = statistic / 2.0;
    regularized_gamma_q(shape, x)
}

pub fn regularized_gamma_q(shape: f64, x: f64) -> f64 {
    if !shape.is_finite() || !x.is_finite() || shape <= 0.0 || x < 0.0 {
        return f64::NAN;
    }
    if x == 0.0 {
        return 1.0;
    }
    if x < shape + 1.0 {
        1.0 - gamma_series(shape, x)
    } else {
        gamma_continued_fraction(shape, x)
    }
}

fn gamma_series(shape: f64, x: f64) -> f64 {
    let mut term = 1.0 / shape;
    let mut sum = term;
    let mut argument = shape;
    for _ in 0..20_000 {
        argument += 1.0;
        term *= x / argument;
        sum += term;
        if term.abs() < sum.abs() * 1e-14 {
            break;
        }
    }
    let log_prefix = shape * x.ln() - x - ln_gamma(shape);
    if log_prefix.is_finite() && sum.is_finite() {
        (log_prefix + sum.ln()).exp()
    } else {
        f64::NAN
    }
}

fn gamma_continued_fraction(shape: f64, x: f64) -> f64 {
    const FPMIN: f64 = 1e-300;
    let mut b = x + 1.0 - shape;
    let mut c = 1.0 / FPMIN;
    let mut d = if b.abs() < FPMIN {
        1.0 / FPMIN
    } else {
        1.0 / b
    };
    let mut h = d;
    for index in 1..20_000u32 {
        let an = -(index as f64) * (index as f64 - shape);
        b += 2.0;
        d = an * d + b;
        if d.abs() < FPMIN {
            d = FPMIN;
        }
        c = b + an / c;
        if c.abs() < FPMIN {
            c = FPMIN;
        }
        d = 1.0 / d;
        let delta = d * c;
        h *= delta;
        if (delta - 1.0).abs() < 1e-14 {
            break;
        }
    }
    let log_prefix = shape * x.ln() - x - ln_gamma(shape);
    if log_prefix.is_finite() && h.is_finite() {
        (log_prefix + h.ln()).exp()
    } else {
        f64::NAN
    }
}

fn ln_gamma(value: f64) -> f64 {
    const COEFFICIENTS: [f64; 6] = [
        76.18009172947146,
        -86.50532032941677,
        24.01409824083091,
        -1.231739572450155,
        0.1208650973866179e-2,
        -0.5395239384953e-5,
    ];
    let mut y = value;
    let temporary = (value + 0.5) * (value + 5.5).ln() - (value + 5.5);
    let mut series = 1.000_000_000_190_015;
    for coefficient in COEFFICIENTS {
        y += 1.0;
        series += coefficient / y;
    }
    // ln Gamma(x) = (x + 0.5) ln(x + 5.5) - (x + 5.5) + ln(sqrt(2 pi) * series / x).
    // The first two terms were subtracted here until 2026-11-17, which made
    // every chi-square p-value wrong (Q(7.5, 7.5) came out as -1.9 million).
    temporary + (2.506_628_274_631_000_5 * series / value).ln()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incomplete_gamma_matches_known_values() {
        let close = |a: f64, b: f64| (a - b).abs() < 1e-6;
        // ln Gamma at integers and a half-integer.
        assert!(close(super::ln_gamma(1.0), 0.0), "{}", super::ln_gamma(1.0));
        assert!(close(super::ln_gamma(5.0), 24f64.ln()));
        assert!(close(
            super::ln_gamma(0.5),
            std::f64::consts::PI.sqrt().ln()
        ));
        // Q(1/2, x^2) = erfc(x).
        assert!(
            close(regularized_gamma_q(0.5, 0.25), 0.479_500_122),
            "{}",
            regularized_gamma_q(0.5, 0.25)
        );
        assert!(close(regularized_gamma_q(0.5, 1.0), 0.157_299_207));
        // Q(1, x) = exp(-x), on both the series and the continued-fraction side.
        assert!(close(regularized_gamma_q(1.0, 0.5), (-0.5f64).exp()));
        assert!(close(regularized_gamma_q(1.0, 5.0), (-5.0f64).exp()));
        // Chi-square: the 5% critical value for 1 degree of freedom is 3.841.
        assert!((chi_square_survival(3.841_458_8, 0.5) - 0.05).abs() < 1e-5);
        // ...and for 15 degrees of freedom is 24.996.
        assert!((chi_square_survival(24.995_790, 7.5) - 0.05).abs() < 1e-5);
    }
}
