//! The two distributions the Sequencer's own statistics use.
//!
//! - [`TailMap`]: the two-sided significance of every count of a binomial
//!   variable, built outward from the mode. The character-level tests and
//!   the spectral test look counts up in it.
//! - [`poker_significance`]: the two-sided chi-square tail with 15 degrees
//!   of freedom (Hill and Pike's algorithm with Adams' normal approximation).
//!
//! Both follow the evaluation order Burp Suite uses, so the results agree
//! to the last bit (see SEQUENCER-SPEC section 2.1 and 4.3).

/// P(X = k) for X ~ Binomial(trials, 1/m).
///
/// The product is built term by term and divided down whenever it passes 1,
/// which keeps it finite for thousands of trials without logarithms. The
/// order of the operations decides the rounding of the result.
pub(crate) fn binomial_pmf(trials: i64, m: i64, k: i64) -> f64 {
    let m = m as f64;
    let mut r = 1.0f64;
    let mut pending = k;
    let mut t = trials;
    while t > 0 {
        if t - k > 1 {
            r /= (t - k) as f64;
        }
        if t - k > 0 {
            r *= 1.0 - 1.0 / m;
        }
        if pending > 0 && r > 1.0 {
            r /= pending as f64;
            r /= m;
            pending -= 1;
        }
        r *= t as f64;
        t -= 1;
    }
    while pending > 0 {
        r /= pending as f64;
        pending -= 1;
        r /= m;
    }
    r
}

/// Two-sided significance of each count of X ~ Binomial(trials, 1/m): one
/// minus the probability of an outcome at least as close to the mode. Counts
/// outside the map are rarer than 1 in 2,000,000 and read as 1e-6.
#[derive(Clone, Debug)]
pub(crate) struct TailMap {
    first: i64,
    sig: Vec<f64>,
}

impl TailMap {
    pub(crate) fn new(trials: i64, m: i64) -> Self {
        let mode = trials / m;
        let mut down = mode;
        let mut up = mode + 1;
        let mut cum = 0.0f64;
        // Below the mode (walking down) and above it (walking up).
        let mut below: Vec<f64> = Vec::new();
        let mut above: Vec<f64> = Vec::new();
        loop {
            if down >= 0 {
                cum += binomial_pmf(trials, m, down);
                below.push(1.0 - cum);
            }
            if cum > 0.999_999_5 {
                break;
            }
            down -= 1;
            cum += binomial_pmf(trials, m, up);
            above.push(1.0 - cum);
            up += 1;
            if cum > 0.999_999_5 || up >= trials {
                break;
            }
        }
        let first = mode + 1 - below.len() as i64;
        below.reverse();
        below.extend(above);
        Self { first, sig: below }
    }

    pub(crate) fn get(&self, count: i64) -> Option<f64> {
        let i = count.checked_sub(self.first)?;
        usize::try_from(i)
            .ok()
            .and_then(|i| self.sig.get(i).copied())
    }

    /// The significance of `count`, 1e-6 when it is outside the map.
    pub(crate) fn sig(&self, count: i64) -> f64 {
        self.get(count).unwrap_or(1.0e-6)
    }
}

/// Standard normal CDF, Adams (1969) approximation (algorithm 209).
pub(crate) fn normal_cdf(z: f64) -> f64 {
    let x = if z == 0.0 {
        0.0
    } else {
        let mut y = 0.5 * z.abs();
        if y >= 3.0 {
            1.0
        } else if y < 1.0 {
            let w = y * y;
            ((((((((0.000_124_818_987 * w - 0.001_075_204_047) * w + 0.005_198_775_019) * w
                - 0.019_198_292_004)
                * w
                + 0.059_054_035_642)
                * w
                - 0.151_968_751_364)
                * w
                + 0.319_152_932_694)
                * w
                - 0.531_923_007_300)
                * w
                + 0.797_884_560_593)
                * y
                * 2.0
        } else {
            y -= 2.0;
            (((((((((((((-0.000_045_255_659 * y + 0.000_152_529_290) * y
                - 0.000_019_538_132)
                * y
                - 0.000_676_904_986)
                * y
                + 0.001_390_604_284)
                * y
                - 0.000_794_620_820)
                * y
                - 0.002_034_254_874)
                * y
                + 0.006_549_791_214)
                * y
                - 0.010_557_625_006)
                * y
                + 0.011_630_447_319)
                * y
                - 0.009_279_453_341)
                * y
                + 0.005_353_579_108)
                * y
                - 0.002_141_268_741)
                * y
                + 0.000_535_310_849)
                * y
                + 0.999_936_657_524
        }
    };
    if z > 0.0 {
        (x + 1.0) * 0.5
    } else {
        (1.0 - x) * 0.5
    }
}

/// Upper tail of the chi-square distribution, Hill and Pike (1967) with
/// Perlman's large-argument branch. Unlike the common C version there is no
/// cut-off for exp(-x) underflow.
pub(crate) fn chi_square_upper(x: f64, df: u32) -> f64 {
    const LOG_SQRT_PI: f64 = 0.572_364_942_924_700_1;
    const I_SQRT_PI: f64 = 0.564_189_583_547_756_3;
    if x <= 0.0 || df < 1 {
        return 1.0;
    }
    let a = 0.5 * x;
    let even = df.is_multiple_of(2);
    let y = if df > 1 { (-a).exp() } else { 0.0 };
    let s = if even { y } else { 2.0 * normal_cdf(-x.sqrt()) };
    if df <= 2 {
        return s;
    }
    let xx = 0.5 * (f64::from(df) - 1.0);
    let mut z = if even { 1.0 } else { 0.5 };
    if a > 20.0 {
        let mut e = if even { 0.0 } else { LOG_SQRT_PI };
        let c = a.ln();
        let mut s = s;
        while z <= xx {
            e += z.ln();
            s += (c * z - a - e).exp();
            z += 1.0;
        }
        return s;
    }
    let mut e = if even { 1.0 } else { I_SQRT_PI / a.sqrt() };
    let mut c = 0.0;
    while z <= xx {
        e *= a / z;
        c += e;
        z += 1.0;
    }
    c * y + s
}

/// Two-sided significance of a poker-test statistic (15 degrees of freedom),
/// never below 1e-6.
pub(crate) fn poker_significance(chi: f64) -> f64 {
    let p = chi_square_upper(chi, 15);
    let p = if p > 0.5 { (1.0 - p) * 2.0 } else { p * 2.0 };
    if p < 1.0e-6 { 1.0e-6 } else { p }
}
