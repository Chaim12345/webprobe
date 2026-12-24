//! Focused tests of each statistic. The end-to-end comparison with Burp's
//! own results is in tests/sequencer_truth.rs.

use super::bits::{self, BitMatrix};
use super::stats::{self, TailMap};
use super::tables::{Table, tables};
use super::*;

/// Pack a bit sequence the way the analysis stores it (token i at byte
/// i / 8, bit i % 8).
fn pack(seq: &[bool]) -> Vec<u8> {
    let mut row = vec![0u8; seq.len().div_ceil(8)];
    for (i, &b) in seq.iter().enumerate() {
        if b {
            row[i / 8] |= 1 << (i % 8);
        }
    }
    row
}

/// Deterministic generator (splitmix64), so the tests need no clock.
fn random_tokens(count: usize, len: usize, alphabet: &[u8], mut seed: u64) -> Vec<Vec<u8>> {
    let mut next = move || {
        seed = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };
    (0..count)
        .map(|_| {
            (0..len)
                .map(|_| alphabet[(next() % alphabet.len() as u64) as usize])
                .collect()
        })
        .collect()
}

#[test]
fn binomial_pmf_matches_the_closed_form_and_sums_to_one() {
    // Binomial(10, 1/2): C(10,k) / 1024.
    let c = [1.0, 10.0, 45.0, 120.0, 210.0, 252.0];
    for (k, ck) in c.iter().enumerate() {
        let p = stats::binomial_pmf(10, 2, k as i64);
        assert!((p - ck / 1024.0).abs() < 1e-15, "k={k}: {p}");
    }
    let total: f64 = (0..=200).map(|k| stats::binomial_pmf(200, 16, k)).sum();
    assert!((total - 1.0).abs() < 1e-12, "{total}");
}

#[test]
fn tail_map_is_two_sided_from_the_mode_and_misses_read_1e_6() {
    let m = TailMap::new(20_000, 16);
    // The mode alone: 1 - P(X = 1250).
    let mode = 1.0 - stats::binomial_pmf(20_000, 16, 1250);
    assert_eq!(m.get(1250), Some(mode));
    // Central counts are likely, far ones are rare, and both sides fall.
    assert!(m.sig(1251) < m.sig(1250) && m.sig(1249) < m.sig(1250));
    assert!(m.sig(1100) < 1e-4);
    assert_eq!(m.get(0), None);
    assert_eq!(m.sig(0), 1e-6);
    assert_eq!(m.sig(20_000), 1e-6);
    // A degenerate map: no trials.
    assert_eq!(TailMap::new(0, 4).get(0), Some(0.0));
}

#[test]
fn chi_square_tail_and_normal_cdf_match_reference_values() {
    assert_eq!(stats::normal_cdf(0.0), 0.5);
    assert!((stats::normal_cdf(1.96) - 0.975).abs() < 1e-4);
    assert!((stats::normal_cdf(-1.96) - 0.025).abs() < 1e-4);
    // Upper tail of chi-square(15) at its median 14.339 and at 30.578 (1%).
    assert!((stats::chi_square_upper(14.339, 15) - 0.5).abs() < 1e-3);
    assert!((stats::chi_square_upper(30.578, 15) - 0.01).abs() < 1e-4);
    assert_eq!(stats::chi_square_upper(0.0, 15), 1.0);
    // Two-sided, floored at 1e-6.
    assert!((stats::poker_significance(14.339) - 1.0).abs() < 2e-3);
    assert_eq!(stats::poker_significance(500.0), 1e-6);
    assert_eq!(stats::poker_significance(0.01), 1e-6);
}

#[test]
fn tables_parse_with_every_value_exact() {
    let t = tables();
    assert_eq!(t.sizes().len(), 28);
    assert_eq!((t.sizes()[0], t.sizes()[27]), (100, 20_000));
    // Every stored number reads as its correctly rounded f64.
    let text = include_str!("../../data/sequencer-tables.json");
    let root: serde_json::Value = serde_json::from_str(text).unwrap();
    let entry = regex::Regex::new(r#""(\d+)": ([-0-9.eE+]+)"#).unwrap();
    let mut checked = 0;
    for (name, table) in [("monobit", Table::Monobit), ("long_run", Table::LongRun)]
        .into_iter()
        .chain((1..=6).map(|l| {
            (
                [
                    "",
                    "runs_len_1",
                    "runs_len_2",
                    "runs_len_3",
                    "runs_len_4",
                    "runs_len_5",
                    "runs_len_6",
                ][l],
                Table::Runs(l),
            )
        }))
    {
        for size in t.sizes() {
            let obj = serde_json::to_string(&root["tables"][name][size.to_string()]).unwrap();
            assert!(obj.len() > 2, "{name} {size}");
            let _ = obj;
            // Find the raw text of this table in the file.
            let header = format!("\"{size}\": {{");
            let start = text
                .find(&format!("\"{name}\": {{"))
                .and_then(|s| text[s..].find(&header).map(|h| s + h + header.len()))
                .unwrap();
            let body = &text[start..start + text[start..].find('}').unwrap()];
            for cap in entry.captures_iter(body) {
                let count: i64 = cap[1].parse().unwrap();
                let want: f64 = cap[2].parse().unwrap();
                assert_eq!(
                    t.lookup(table, *size, count).to_bits(),
                    want.to_bits(),
                    "{name} {size} {count}"
                );
                checked += 1;
            }
        }
    }
    assert!(checked > 5000, "{checked}");
}

#[test]
fn table_lookup_interpolates_between_grid_sizes() {
    let t = tables();
    // On the grid: the stored value; a missing count: 1e-6.
    assert_eq!(t.lookup(Table::Monobit, 100, 50), 0.92041075);
    assert_eq!(t.lookup(Table::Monobit, 100, 0), 1e-6);
    // 1200 tokens sits between 1000 and 1500: counts scaled by integer
    // division, values interpolated linearly in n.
    let a = t.lookup(Table::Monobit, 1000, 600 * 1000 / 1200);
    let b = t.lookup(Table::Monobit, 1500, 600 * 1500 / 1200);
    let want = a + 200.0 * (b - a) / 500.0;
    assert_eq!(t.lookup(Table::Monobit, 1200, 600), want);
    // Runs 5 and 6 share a table.
    assert_eq!(
        t.lookup(Table::Runs(5), 5000, 150),
        t.lookup(Table::Runs(6), 5000, 150)
    );
}

#[test]
fn runs_follow_burps_counting() {
    // 0 0 1 1 1 0 1: a leading zero run of 2 lands one index high (2), the
    // run of three ones at index 2, the single zero at 0, and the final one
    // is not counted.
    let row = pack(&[false, false, true, true, true, false, true]);
    let (c, longest) = bits::runs(&row, 7);
    assert_eq!(c, [1, 0, 2, 0, 0, 0, 0]);
    assert_eq!(longest, 2);
    // A leading one adds a phantom run at index 0.
    let row = pack(&[true, true, false]);
    let (c, longest) = bits::runs(&row, 3);
    assert_eq!(c, [1, 1, 0, 0, 0, 0, 0]);
    assert_eq!(longest, 1);
    // Long runs pool at index 6.
    let mut seq = vec![true; 10];
    seq.extend([false; 9]);
    seq.push(true);
    let (c, longest) = bits::runs(&pack(&seq), seq.len());
    assert_eq!((c[0], c[6]), (1, 2));
    assert_eq!(longest, 9);
    assert_eq!(bits::runs_small_bound(20_000, 1), 2500);
    assert_eq!(bits::runs_small_bound(20_000, 6), 39);
}

#[test]
fn poker_uses_whole_bytes_and_the_fips_expectation() {
    // 0x0F repeated: nibbles 0 and 15 only, half each.
    let row = vec![0x0Fu8; 2500];
    let chi = bits::poker_statistic(&row, 20_000);
    assert_eq!(chi, 64.0 / 20_000.0 * (2.0 * 2500.0 * 2500.0) - 5000.0);
    // The trailing n % 8 tokens are left out.
    let mut longer = row.clone();
    longer.push(0xFF);
    assert_eq!(
        bits::poker_statistic(&longer, 20_005),
        64.0 / 20_005.0 * (2.0 * 2500.0 * 2500.0) - 20_005.0 / 4.0
    );
}

#[test]
fn spectral_rejects_a_pattern_and_labels_cells_against_the_cell_count() {
    let n = 4000;
    let mut maps = HashMap::new();
    let periodic: Vec<bool> = (0..n).map(|i| i % 3 == 0).collect();
    let mut found = Vec::new();
    let p = bits::spectral(&pack(&periodic), n, &mut maps, |a| found.push(a));
    // Every cell of the 2-D test is extreme: the product underflows to 0,
    // which the final clamp turns into 1e-6.
    assert!(p < 1e-4, "{p}");
    assert!(!found.is_empty());
    let first = &found[0];
    assert_eq!((first.dims, first.width, first.point.len()), (2, 1, 2));
    assert_eq!(first.sparse, first.count < 4);
    // Random bits pass.
    let toks = random_tokens(n, 1, b"01", 9);
    let seq: Vec<bool> = toks.iter().map(|t| t[0] == b'1').collect();
    let p = bits::spectral(&pack(&seq), n, &mut maps, |_| {});
    assert!(p > 0.01, "{p}");
    // Too few tokens per cell for every test: nothing is computed.
    assert_eq!(
        bits::spectral(&pack(&seq[..30]), 30, &mut HashMap::new(), |_| {}),
        1.0
    );
}

#[test]
fn compression_ratio_is_saved_share_capped_at_zero() {
    let zeros = bits::compression_ratio(&vec![0u8; 2500]);
    assert!(zeros > 0.98, "{zeros}");
    let toks = random_tokens(2500, 1, &(0..=255).collect::<Vec<u8>>(), 3);
    let row: Vec<u8> = toks.iter().map(|t| t[0]).collect();
    assert_eq!(bits::compression_ratio(&row), 0.0);
    assert_eq!(bits::compression_ratio(&[]), 0.0);
}

#[test]
fn matches_counts_agreeing_tokens() {
    let a = pack(&[true, false, true, true, false]);
    let b = pack(&[true, true, true, false, false]);
    assert_eq!(bits::matches(&a, &b, 5), 3);
    assert_eq!(bits::matches(&a, &a, 5), 5);
}

#[test]
fn bit_matrix_numbers_bits_from_the_last_character_and_weights_folded_sets() {
    // Two positions: "a"/"b" (1 bit) then digits 0-9 (3 bits, folded).
    let tokens: Vec<Vec<u8>> = (0..100u8)
        .map(|i| vec![if i % 2 == 0 { b'a' } else { b'b' }, b'0' + i % 10])
        .collect();
    let mut ranks = vec![[0u16; 256]; 2];
    ranks[0][usize::from(b'b')] = 1;
    for d in 0..10u16 {
        ranks[1][usize::from(b'0') + usize::from(d)] = d;
    }
    let m = BitMatrix::new(&tokens, &ranks, &[2, 10]);
    assert_eq!(m.bits_per_position, vec![1, 3]);
    assert_eq!(m.rows.len(), 4);
    // Bit 2 is the top bit of the last position: weight log2(10) / 3.
    assert_eq!(m.weights.len(), 1);
    assert_eq!(m.weights[&2], 10f64.ln() / 2f64.ln() / 3.0);
    // Bit 3 is the first position's only bit: 'b' at odd tokens.
    assert!(!bits::bit(&m.rows[3], 0) && bits::bit(&m.rows[3], 1));
    // Bit 0 is the low bit of the digit for unfolded values (0-7).
    assert!(!bits::bit(&m.rows[0], 0) && bits::bit(&m.rows[0], 1) && bits::bit(&m.rows[0], 7));
    // 8 folds onto 0..3 with dither 0.3: floor(0 + 0.3 * 4) = 1.
    assert!(bits::bit(&m.rows[0], 8) && !bits::bit(&m.rows[1], 8) && !bits::bit(&m.rows[2], 8));
    // 9 folds with dither 0.6: 4 + 0.6 * 4 = 6.4 -> 6 (binary 110).
    assert!(!bits::bit(&m.rows[0], 9) && bits::bit(&m.rows[1], 9) && bits::bit(&m.rows[2], 9));
}

#[test]
fn text_formats_match_burp() {
    use super::text::{character, probability};
    assert_eq!(probability(1e-6), "less than 0.0001%");
    assert_eq!(probability(5.4e-5 + 1e-12), "0.0054%");
    assert_eq!(probability(5.8e-6 + 1e-13), "0.00058%");
    assert_eq!(probability(9.9999e-5), "0.0099%");
    assert_eq!(probability(1e-4), "0.010%");
    assert_eq!(probability(3.0e-5 + 1e-13), "0.0030%");
    assert_eq!(probability(0.123), "12%");
    assert_eq!(probability(0.5), "50%");
    assert_eq!(decimal(74_936.034_9), "74,936.03");
    assert_eq!(decimal(11_000.0), "11,000");
    assert_eq!(decimal(16_781.5), "16,781.5");
    assert_eq!(decimal(0.125), "0.12");
    assert_eq!(decimal(3.9200000000000035), "3.92");
    assert_eq!(decimal(-2.5), "-2.5");
    assert_eq!(character(b'f'), "f");
    assert_eq!(character(0x01), "0x01");
}

#[test]
fn refusals_and_the_sample_cap() {
    let few = random_tokens(99, 8, b"0123456789abcdef", 1);
    assert_eq!(
        analyze(&few, &Settings::default()),
        Err(Refusal::TooFewTokens(99))
    );
    let none = Settings {
        count: false,
        transitions: false,
        monobit: false,
        poker: false,
        runs: false,
        long_run: false,
        spectral: false,
        correlation: false,
        compression: false,
        ..Settings::default()
    };
    let enough = random_tokens(200, 4, b"0123456789abcdef", 1);
    assert_eq!(analyze(&enough, &none), Err(Refusal::NoTestEnabled));
    assert!(
        Refusal::TooFewTokens(5)
            .to_string()
            .contains("at least 100 tokens")
    );
    let many = random_tokens(20_050, 1, b"ab", 2);
    assert_eq!(
        analyze(&many, &Settings::default()).unwrap().samples,
        20_000
    );
}

#[test]
fn small_samples_skip_the_character_tests() {
    // 16 characters need 4,000 tokens; 3,999 is too few.
    let t = random_tokens(3999, 4, b"0123456789abcdef", 5);
    let r = analyze(&t, &Settings::default()).unwrap();
    assert!(r.char_tests_skipped && r.count.is_none() && r.char_entropy.is_none());
    assert_eq!(r.overall, r.bit_entropy);
    assert!(notes(&r)[0].starts_with("Note: Character-level analysis was not performed"));
    let t = random_tokens(4000, 4, b"0123456789abcdef", 5);
    let r = analyze(&t, &Settings::default()).unwrap();
    assert!(!r.char_tests_skipped && r.count.is_some() && r.transitions.is_some());
    // Turned off by the user: no note.
    let off = Settings {
        count: false,
        transitions: false,
        ..Settings::default()
    };
    let r = analyze(&random_tokens(100, 4, b"0123456789abcdef", 5), &off).unwrap();
    assert!(!r.char_tests_skipped && notes(&r).is_empty());
}

#[test]
fn padding_and_base64_decoding() {
    let mut t = vec![b"abc".to_vec(); 150];
    t.extend(vec![b"abcde".to_vec(); 150]);
    let r = analyze(&t, &Settings::default()).unwrap();
    assert_eq!((r.min_length, r.max_length, r.padded), (3, 5, 150));
    // Padded at the start with '0': "00abc" and "abcde" differ everywhere.
    assert_eq!(r.charset_sizes, vec![2, 2, 2, 2, 2]);
    let end = Settings {
        pad_at_end: true,
        pad_byte: b'x',
        ..Settings::default()
    };
    let r = analyze(&t, &end).unwrap();
    // "abcxx" and "abcde": only the last two positions vary.
    assert_eq!(r.charset_sizes, vec![1, 1, 1, 2, 2]);
    // Base64 is decoded first; whitespace inside is dropped and a token
    // that is not base64 stays as it is.
    let b64 = Settings {
        base64_decode: true,
        ..Settings::default()
    };
    let mut t = vec![b"AAEC\r\nAw==".to_vec(); 100];
    t.push(b"not base64!".to_vec());
    let r = analyze(&t, &b64).unwrap();
    assert_eq!((r.min_length, r.max_length, r.padded), (4, 11, 100));
}

#[test]
fn constant_tokens_have_no_entropy_at_any_level() {
    let t = vec![b"ABCD0123456789abcdef".to_vec(); 1024];
    let r = analyze(&t, &Settings::default()).unwrap();
    assert_eq!(r.total_bits, 0);
    assert_eq!(r.overall, [0.0; 5]);
    assert_eq!(r.rating(), "extremely poor");
    // Single-character positions are never computed and clamp to 1e-6.
    assert_eq!(r.char_significance.as_deref(), Some(&[1e-6; 20][..]));
    assert!(summary(&r).ends_with("estimated to be: 0 bits."));
}

#[test]
fn random_tokens_rate_excellent_and_levels_never_grow_with_strictness() {
    let t = random_tokens(5000, 12, &(0..=255).collect::<Vec<u8>>(), 7);
    let r = analyze(&t, &Settings::default()).unwrap();
    assert_eq!(r.total_bits, 96);
    assert!(r.char_tests_skipped);
    assert!(r.overall[3] >= 85.0, "{:?}", r.overall);
    assert_eq!(r.rating(), "excellent");
    assert!(
        r.overall.windows(2).all(|w| w[0] >= w[1]),
        "{:?}",
        r.overall
    );
    assert_eq!(r.reliability(), "good");
}

#[test]
fn a_copied_position_fails_correlation_on_one_side() {
    let mut t = random_tokens(5000, 2, b"0123456789abcdef", 11);
    for tok in &mut t {
        tok[1] = tok[0];
    }
    let r = analyze(&t, &Settings::default()).unwrap();
    let corr = r.correlation.as_ref().unwrap();
    // Bits 0-3 (last character) mirror bits 4-7: each pair blames one bit.
    assert_eq!(corr.anomalies.total, 4);
    assert!(corr.anomalies.items[0].starts_with("bit 0 is positively correlated with bit 4"));
    let blamed = (0..8).filter(|&b| r.bit_significance[b] < 1e-4).count();
    assert_eq!(blamed, 4);
}

#[test]
fn level_quirks_differ_between_characters_and_bits() {
    assert_eq!(level(1.0), 5);
    assert_eq!(level(0.1), 4);
    assert_eq!(level(0.0999), 3);
    assert_eq!(level(2e-6), 0);
    assert_eq!(level(1e-6), -1);
}

#[test]
fn auto_analyze_follows_the_sample_grid() {
    assert!(!auto_analyze_due(0, 99));
    assert!(auto_analyze_due(99, 100));
    assert!(auto_analyze_due(950, 1000));
    assert!(!auto_analyze_due(1000, 1400));
    assert!(auto_analyze_due(1400, 1500));
    assert!(!auto_analyze_due(20_000, 20_001));
    // The grid is the one the tables were measured on.
    let grid: Vec<i64> = SAMPLE_SIZES.iter().map(|&s| s as i64).collect();
    assert_eq!(tables().sizes(), &grid[..]);
}

#[test]
fn verdict_thresholds_and_reliability_wording() {
    let at = rating;
    assert_eq!(
        [at(15.99), at(16.0), at(23.9), at(24.0), at(31.9)],
        ["extremely poor", "very poor", "very poor", "poor", "poor"]
    );
    assert_eq!(
        [
            at(32.0),
            at(39.9),
            at(40.0),
            at(59.9),
            at(60.0),
            at(79.9),
            at(80.0)
        ],
        [
            "reasonable",
            "reasonable",
            "good",
            "good",
            "very good",
            "very good",
            "excellent"
        ]
    );
    let mut r = analyze(&random_tokens(100, 2, b"ab", 1), &Settings::default()).unwrap();
    for (n, want) in [
        (100, "very poor"),
        (200, "poor"),
        (999, "poor"),
        (1000, "reasonable"),
        (5000, "good"),
        (10_000, "very good"),
        (19_999, "very good"),
        (20_000, "FIPS-compliant"),
    ] {
        r.samples = n;
        assert_eq!(r.reliability(), want, "{n}");
    }
    assert_eq!(
        reliability_text(&r),
        "The analysis is based on a sample of 20,000 tokens. Based on the sample size, the reliability of the results is: FIPS-compliant."
    );
}

#[test]
fn exports_list_every_bit_and_tokens_round_trip() {
    let t = random_tokens(400, 4, b"0123456789abcdef", 3);
    let r = analyze(&t, &Settings::default()).unwrap();
    let csv = report_csv(&r);
    assert!(csv.starts_with(
        "Bit,Monobit,Poker,Runs,Long run,Spectral,Correlation,Compression ratio,Significance\r\n"
    ));
    assert_eq!(csv.lines().count(), 1 + 16);
    let json: serde_json::Value = serde_json::from_str(&report_json(&r)).unwrap();
    assert_eq!(json["samples"], 400);
    assert_eq!(json["bit_significance"].as_array().unwrap().len(), 16);
    assert_eq!(
        tokens_text(&[b"abc".to_vec(), b"de".to_vec()]),
        b"abc\nde\n"
    );
}

/// #1790: a stopped analysis ends without a result, and one that ran to the
/// end says it is at 100% of its last test.
#[test]
fn an_analysis_can_be_stopped_and_says_how_far_it_is() {
    let t = random_tokens(200, 8, b"0123456789abcdef", 7);
    let all = Settings::default();
    let progress = Progress::default();
    assert_eq!(
        analyze_watched(&t, &all, &progress),
        analyze(&t, &all),
        "watching changes nothing"
    );
    let (step, percent) = progress.now();
    assert_eq!(step, "correlation test");
    assert!(percent > 90, "{percent}");
    progress.stop();
    assert_eq!(analyze_watched(&t, &all, &progress), Err(Refusal::Stopped));
}

/// #1790: the correlation test has a limit on the token length, and the
/// result says when it was not run.
#[test]
fn very_long_tokens_get_no_correlation_test_and_a_note() {
    let only = Settings {
        spectral: false,
        compression: false,
        ..Settings::default()
    };
    // One bit for each character.
    let at = |len: usize| analyze(&random_tokens(100, len, b"ab", 3), &only).unwrap();
    let within = at(300);
    assert!(within.correlation.is_some() && !within.correlation_skipped);
    let over = at(MAX_CORRELATION_BITS + 1);
    assert_eq!(over.total_bits, MAX_CORRELATION_BITS + 1);
    assert!(over.correlation.is_none() && over.correlation_skipped);
    assert!(over.monobit.is_some(), "the other tests ran");
    assert!(
        notes(&over)
            .iter()
            .any(|n| n.contains("more than its limit of 8,192"))
    );
    // Not selected: nothing was skipped.
    let off = Settings {
        correlation: false,
        ..only
    };
    let r = analyze(&random_tokens(100, 9000, b"ab", 3), &off).unwrap();
    assert!(!r.correlation_skipped);
}

/// The rows are compared eight bytes at a time; the end that does not fill
/// eight counts too.
#[test]
fn matching_bits_are_counted_in_rows_of_any_length() {
    for len in [0usize, 1, 7, 8, 9, 63, 64, 65] {
        let a: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
        let b: Vec<u8> = (0..len).map(|i| (i * 91 + 5) as u8).collect();
        let differ: u32 = a.iter().zip(&b).map(|(x, y)| (x ^ y).count_ones()).sum();
        let want = (len * 8) as i64 - i64::from(differ);
        assert_eq!(super::bits::matches(&a, &b, len * 8), want, "{len}");
    }
}
