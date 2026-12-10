//! The character-level tests: how often each character occurs at each
//! position (count test) and how often each character follows each other one
//! (transition test). Each is a geometric mean of binomial tail
//! significances, not a chi-square.

use std::collections::HashMap;

use super::stats::TailMap;

/// Inputs shared by both tests.
pub(crate) struct Positions<'a> {
    pub(crate) tokens: &'a [Vec<u8>],
    /// `ranks[j][c]`: index of byte c among the distinct bytes at j.
    pub(crate) ranks: &'a [[u16; 256]],
    /// `by_rank[j][a]`: the byte with index a at position j.
    pub(crate) by_rank: &'a [Vec<u8>],
}

/// An occurrence count rarer than 1 in 10,000.
pub(crate) struct CharAnomaly {
    pub(crate) position: usize,
    /// The character, or for a transition the (from, to) pair.
    pub(crate) chars: (u8, Option<u8>),
    pub(crate) count: i64,
    pub(crate) probability: f64,
    pub(crate) rare: bool,
}

/// Binomial tail maps by (trials, characters), built once per analysis.
pub(crate) type MapCache = HashMap<(i64, i64), TailMap>;

fn map(cache: &mut MapCache, trials: i64, m: i64) -> &TailMap {
    cache
        .entry((trials, m))
        .or_insert_with(|| TailMap::new(trials, m))
}

/// The significance of `count` in `map`, with Burp's floor for a single
/// unexpected occurrence: a count of one above the mean never reads below
/// 1e-4.
fn significance(map: &TailMap, count: i64, mean: i64) -> f64 {
    let p = map.sig(count);
    if count == 1 && p < 1.0e-4 && count > mean {
        1.0e-4
    } else {
        p
    }
}

impl Positions<'_> {
    fn rank(&self, token: usize, j: usize) -> usize {
        usize::from(self.ranks[j][usize::from(self.tokens[token][j])])
    }

    /// Occurrences of each character index at position j.
    pub(crate) fn counts(&self, j: usize) -> Vec<i64> {
        let mut c = vec![0i64; self.by_rank[j].len()];
        for i in 0..self.tokens.len() {
            c[self.rank(i, j)] += 1;
        }
        c
    }

    /// Count test of position j (N > 1): the N-th root of the product of
    /// the significances of each character's count.
    pub(crate) fn count_test(
        &self,
        j: usize,
        counts: &[i64],
        cache: &mut MapCache,
        mut anomaly: impl FnMut(CharAnomaly),
    ) -> f64 {
        let n = self.tokens.len() as i64;
        let size = counts.len() as i64;
        let map = map(cache, n, size);
        let mut prod = 1.0f64;
        for (a, &c) in counts.iter().enumerate() {
            let p = significance(map, c, n / size);
            prod *= p;
            if p < 1.0e-4 {
                anomaly(CharAnomaly {
                    position: j,
                    chars: (self.by_rank[j][a], None),
                    count: c,
                    probability: p,
                    rare: c < n / size,
                });
            }
        }
        prod.powf(1.0 / size as f64)
    }

    /// Transition test of position j (N > 1). For each character a, the
    /// N-th root of the product over the significances of the counts of
    /// a -> b against Binomial(count(a), 1/N); the result is the N-th root of
    /// the product of those. count(a) includes the last token, which has no
    /// successor.
    pub(crate) fn transition_test(
        &self,
        j: usize,
        counts: &[i64],
        cache: &mut MapCache,
        mut anomaly: impl FnMut(CharAnomaly),
    ) -> f64 {
        let size = counts.len();
        let m = size as i64;
        let mut t = vec![0i64; size * size];
        for i in 1..self.tokens.len() {
            t[self.rank(i - 1, j) * size + self.rank(i, j)] += 1;
        }
        let root = 1.0 / m as f64;
        let mut result = 1.0f64;
        for (a, &ca) in counts.iter().enumerate() {
            let map = map(cache, ca, m);
            let mut prod = 1.0f64;
            for b in 0..size {
                let c = t[a * size + b];
                let p = significance(map, c, ca / m);
                prod *= p;
                if p < 1.0e-4 {
                    anomaly(CharAnomaly {
                        position: j,
                        chars: (self.by_rank[j][a], Some(self.by_rank[j][b])),
                        count: c,
                        probability: p,
                        rare: c < ca / m,
                    });
                }
            }
            result *= prod.powf(root);
        }
        result.powf(root)
    }
}
