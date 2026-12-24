//! The token-to-bit conversion and the per-bit statistics.
//!
//! Each bit of the converted token is a sequence of n bits (one per token),
//! stored packed: token i is bit (i % 8) of byte i / 8, least significant
//! first. The poker, spectral and compression tests read the packed bytes,
//! so this layout is part of the result, not only of the storage.

use std::collections::{BTreeMap, HashMap};

use super::stats::TailMap;

/// The token bits, one packed row per bit.
pub(crate) struct BitMatrix {
    pub(crate) n: usize,
    pub(crate) rows: Vec<Vec<u8>>,
    /// Bits taken from each character position (floor(log2 N)).
    pub(crate) bits_per_position: Vec<u8>,
    /// Entropy weight of the top bit of each position whose character set
    /// is not a power of two: log2(N) / bits.
    pub(crate) weights: BTreeMap<usize, f64>,
}

impl BitMatrix {
    /// Convert the padded tokens. `ranks[j][c]` is the index of byte `c`
    /// among the distinct bytes at position j, `sizes[j]` their number.
    ///
    /// Positions are converted from the last to the first; bit 0 is the
    /// least significant bit of the last character. A position with N
    /// characters gives floor(log2 N) bits. When N is not a power of two P,
    /// the indexes from P up are folded onto 0..P with a dither that carries
    /// over from one fold to the next, across tokens and positions.
    pub(crate) fn new(tokens: &[Vec<u8>], ranks: &[[u16; 256]], sizes: &[usize]) -> Self {
        let n = tokens.len();
        let len = sizes.len();
        let mut bits_per_position = vec![0u8; len];
        let mut pow2 = vec![0usize; len];
        let mut weights = BTreeMap::new();
        let mut cum = 0usize;
        for j in (0..len).rev() {
            let lg = (sizes[j] as f64).ln() / 2f64.ln();
            let k = lg.floor() as u8;
            bits_per_position[j] = k;
            pow2[j] = 1usize << k;
            cum += usize::from(k);
            if pow2[j] != sizes[j] && cum > 0 {
                weights.insert(cum - 1, lg / f64::from(k));
            }
        }
        let total = cum;
        let stride = n.div_ceil(8);
        let mut rows = vec![vec![0u8; stride]; total];
        let mut dither = 0.0f64;
        for (i, token) in tokens.iter().enumerate() {
            let mut base = 0usize;
            for j in (0..len).rev() {
                let mut v = usize::from(ranks[j][usize::from(token[j])]);
                let (p, size) = (pow2[j], sizes[j]);
                if p != size && v >= p {
                    v -= p;
                    let scale = p as f64 / (size - p) as f64;
                    let lo = v as f64 * scale;
                    let hi = (v + 1) as f64 * scale;
                    let d = dither + 0.3;
                    dither = d - d.floor();
                    v = (lo + dither * (hi - lo)) as usize;
                }
                for k in 0..usize::from(bits_per_position[j]) {
                    if v >> k & 1 == 1 {
                        rows[base + k][i / 8] |= 1 << (i % 8);
                    }
                }
                base += usize::from(bits_per_position[j]);
            }
        }
        Self {
            n,
            rows,
            bits_per_position,
            weights,
        }
    }
}

/// Bit `i` of a packed row.
pub(crate) fn bit(row: &[u8], i: usize) -> bool {
    row[i / 8] >> (i % 8) & 1 == 1
}

/// Number of ones among the first `n` bits.
pub(crate) fn ones(row: &[u8], n: usize) -> i64 {
    (0..n).filter(|&i| bit(row, i)).count() as i64
}

/// The FIPS poker statistic over the packed bytes: both nibbles of each of
/// the first n / 8 bytes (the last n % 8 tokens are left out), against the
/// FIPS expectation for n / 4 nibbles.
pub(crate) fn poker_statistic(row: &[u8], n: usize) -> f64 {
    let mut f = [0i64; 16];
    for &byte in &row[..n / 8] {
        f[usize::from(byte >> 4)] += 1;
        f[usize::from(byte & 15)] += 1;
    }
    let s: f64 = f.iter().map(|c| (c * c) as f64).sum();
    64.0 / n as f64 * s - n as f64 / 4.0
}

/// Burp's run counter. A run of true length r >= 1 lands in index
/// min(r - 1, 6), the final run is not counted, a leading run of zeros lands
/// one index higher (it starts from a virtual zero) and a leading one adds
/// a run to index 0. Also returns the longest-run value: the largest run
/// length minus one (a leading zero run counts in full).
pub(crate) fn runs(row: &[u8], n: usize) -> ([i64; 7], i64) {
    let mut counts = [0i64; 7];
    let (mut cur, mut len, mut longest) = (false, 0usize, 0usize);
    for i in 0..n {
        if bit(row, i) != cur {
            counts[len.min(6)] += 1;
            cur = !cur;
            len = 0;
        } else {
            len += 1;
        }
        longest = longest.max(len);
    }
    (counts, longest as i64)
}

/// Lower bound below which a runs-array count reads "too small".
pub(crate) fn runs_small_bound(n: usize, l: usize) -> i64 {
    let bound = (n / (1 << (2 + l))) as i64;
    if l == 6 { bound / 2 } else { bound }
}

/// (dimensions, bits per number) of the spectral tests, in Burp's order.
pub(crate) const SPECTRAL_CONFIGS: [(u32, u32); 11] = [
    (2, 1),
    (2, 2),
    (2, 3),
    (2, 4),
    (3, 1),
    (3, 3),
    (3, 4),
    (4, 1),
    (4, 4),
    (5, 1),
    (6, 1),
];

/// One cell of a spectral test that is rarer than 1 in 10,000.
pub(crate) struct SpectralAnomaly {
    pub(crate) dims: u32,
    pub(crate) width: u32,
    pub(crate) point: Vec<usize>,
    pub(crate) count: i64,
    pub(crate) probability: f64,
    pub(crate) sparse: bool,
}

/// Burp's spectral test of one bit: no Fourier transform. The row is read
/// as a stream of w-bit numbers (w phases, most significant bit first within
/// each byte); every D consecutive numbers form a point of a D-dimensional
/// grid of (2^w)^D cells, and each cell count is rated by the binomial tail
/// map for n trials (n, not the number of points). A test is the geometric
/// mean of its cells; the bit's result is the smallest over the tests that
/// have at least 10 tokens per cell. Every cell below 1e-4 goes to
/// `anomaly`.
pub(crate) fn spectral(
    row: &[u8],
    n: usize,
    maps: &mut HashMap<i64, TailMap>,
    mut anomaly: impl FnMut(SpectralAnomaly),
) -> f64 {
    let mut result = 1.0f64;
    for (dims, width) in SPECTRAL_CONFIGS {
        let base = 1usize << width;
        let cells = base.pow(dims);
        if n / cells < 10 {
            continue;
        }
        let w = width as usize;
        let d = dims as usize;
        let mut grid = vec![0i64; cells];
        let mut hist = [0usize; 6];
        for phase in 0..w {
            let mut i = phase;
            while i + w <= n {
                hist.copy_within(0..5, 1);
                let hi = usize::from(row[i / 8]) << 8;
                let lo = if i % 8 + w > 8 {
                    usize::from(row[i / 8 + 1])
                } else {
                    0
                };
                hist[0] = ((hi | lo) >> (16 - w - i % 8)) & (base - 1);
                if i >= phase + w * (d - 1) {
                    let idx = hist[..d].iter().fold(0usize, |acc, h| acc * base + h);
                    grid[idx] += 1;
                }
                i += w;
            }
        }
        let map = maps
            .entry(cells as i64)
            .or_insert_with(|| TailMap::new(n as i64, cells as i64));
        let mut prod = 1.0f64;
        for (idx, &count) in grid.iter().enumerate() {
            let p = map.sig(count).max(1.0e-6);
            prod *= p;
            if p < 1.0e-4 {
                let mut point = vec![0usize; d];
                let mut rest = idx;
                for slot in point.iter_mut().rev() {
                    *slot = rest % base;
                    rest /= base;
                }
                anomaly(SpectralAnomaly {
                    dims,
                    width,
                    point,
                    count,
                    probability: p,
                    // Burp compares with the number of cells, not with the
                    // expected count.
                    sparse: count < cells as i64,
                });
            }
        }
        let config = prod.powf(1.0 / cells as f64);
        if config < result {
            result = config;
        }
    }
    result
}

/// (length - deflated) / length of the packed row, deflated as a zlib stream
/// at level 9 and capped at the row length (the output buffer Burp gives the
/// compressor), clamped to [0, 1]. flate2 runs on the C zlib backend (see the
/// workspace Cargo.toml), so the stream length is the one Burp's
/// java.util.zip.Deflater produces; another deflate implementation would
/// change the ratios.
pub(crate) fn compression_ratio(row: &[u8]) -> f64 {
    use std::io::Write;
    if row.is_empty() {
        return 0.0;
    }
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::new(9));
    let deflated = z
        .write_all(row)
        .and_then(|()| z.finish())
        .map_or(row.len(), |v| v.len())
        .min(row.len());
    let len = row.len() as f64;
    ((len - deflated as f64) / len).clamp(0.0, 1.0)
}

/// Number of tokens whose bits agree in two rows of n bits.
pub(crate) fn matches(a: &[u8], b: &[u8], n: usize) -> i64 {
    // Bits past n are zero in both rows, so they always agree.
    // Eight bytes at a time: the correlation test asks this for each pair.
    let ((a, a_rest), (b, b_rest)) = (a.as_chunks::<8>(), b.as_chunks::<8>());
    let words = a.iter().zip(b);
    let differ: u32 = words
        .map(|(x, y)| (u64::from_ne_bytes(*x) ^ u64::from_ne_bytes(*y)).count_ones())
        .sum();
    let rest = a_rest.iter().zip(b_rest);
    let differ = differ + rest.map(|(x, y)| (x ^ y).count_ones()).sum::<u32>();
    n as i64 - i64::from(differ)
}
