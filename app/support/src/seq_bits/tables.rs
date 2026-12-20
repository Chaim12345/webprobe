//! Burp Suite's measured significance tables for the FIPS bit tests.
//!
//! The monobit, runs and long-run tests do not use a formula: Burp looks the
//! observed count up in empirical tables, one per sample size of its grid
//! (100, 200, ..., 20,000 tokens), and interpolates between the two nearest
//! sizes. The tables are data, read from Burp Suite Professional 2026.7.1
//! (build 51467, class burp.Zpix and the table classes it calls) and stored
//! in `support/data/sequencer-tables.json`; see `support/data/README.md`.

use std::collections::HashMap;
use std::sync::OnceLock;

/// The table file, compiled in.
const TABLES_JSON: &str = include_str!("../../data/sequencer-tables.json");

/// Which table a lookup reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Table {
    /// Number of ones (also used by the correlation test).
    Monobit,
    /// Runs-array index 1..=6 (5 and 6 share one table).
    Runs(usize),
    /// Burp's longest-run value.
    LongRun,
}

/// One table per grid size: count -> significance.
type BySize = Vec<HashMap<i64, f64>>;

pub(crate) struct Tables {
    sizes: Vec<i64>,
    monobit: BySize,
    runs: [BySize; 6],
    long_run: BySize,
}

/// The parsed tables (parsed once, on first use).
pub(crate) fn tables() -> &'static Tables {
    static TABLES: OnceLock<Tables> = OnceLock::new();
    TABLES.get_or_init(|| parse(TABLES_JSON))
}

/// Parse the table file. The file is part of the build, so a malformed one
/// is a programming error: the tests parse it, and an unreadable entry
/// leaves that table empty (every lookup then reads 1e-6).
fn parse(text: &str) -> Tables {
    let root: serde_json::Value = serde_json::from_str(text).unwrap_or_default();
    let sizes: Vec<i64> = root["sample_sizes"]
        .as_array()
        .map(|a| a.iter().filter_map(serde_json::Value::as_i64).collect())
        .unwrap_or_default();
    let table = |name: &str| -> BySize {
        sizes
            .iter()
            .map(|size| {
                root["tables"][name][size.to_string()]
                    .as_object()
                    .map(|m| {
                        m.iter()
                            .filter_map(|(k, v)| Some((k.parse().ok()?, v.as_f64()?)))
                            .collect()
                    })
                    .unwrap_or_default()
            })
            .collect()
    };
    Tables {
        monobit: table("monobit"),
        runs: [1, 2, 3, 4, 5, 6].map(|l| table(&format!("runs_len_{l}"))),
        long_run: table("long_run"),
        sizes,
    }
}

impl Tables {
    /// The grid of sample sizes.
    #[cfg(test)]
    pub(crate) fn sizes(&self) -> &[i64] {
        &self.sizes
    }

    fn by_size(&self, table: Table) -> &BySize {
        match table {
            Table::Monobit => &self.monobit,
            Table::Runs(l) => &self.runs[l.clamp(1, 6) - 1],
            Table::LongRun => &self.long_run,
        }
    }

    /// The value stored for `count` at grid index `idx`, 1e-6 when absent.
    fn at(&self, table: Table, idx: usize, count: i64) -> f64 {
        self.by_size(table)
            .get(idx)
            .and_then(|m| m.get(&count))
            .copied()
            .unwrap_or(1.0e-6)
    }

    /// The significance of `count` in a sample of `n` tokens.
    ///
    /// On a grid size the stored value is used. Between two sizes the count
    /// is scaled to each (integer division, as Burp does) and the two values
    /// are interpolated linearly in n. Below 100 tokens Burp extrapolates
    /// from the 100 and 200 tables; `n` must not exceed 20,000.
    pub(crate) fn lookup(&self, table: Table, n: i64, count: i64) -> f64 {
        let s = &self.sizes;
        if s.is_empty() || n <= 0 {
            return 1.0e-6;
        }
        let mut lo = s.len() - 1;
        while lo > 0 && n < s[lo] {
            lo -= 1;
        }
        let hi = if n == s[lo] { lo } else { lo + 1 };
        if lo == hi || hi >= s.len() {
            return self.at(table, lo, count);
        }
        let a = self.at(table, lo, count * s[lo] / n);
        let b = self.at(table, hi, count * s[hi] / n);
        a + (n - s[lo]) as f64 * (b - a) / (s[hi] - s[lo]) as f64
    }
}
