# Handoff — 2026-11-18 (agent session, branch parity/2026-11-17, base 5b23b73)

## What was done

Full code-review-and-fix pass over WebProbe: read the code against the
architecture review (`qa/ARCH-REVIEW-2026-11-18.md`, findings F1–F15) and the
panic audit (`qa/PANIC-AUDIT-2026-11-18.md`, H3/M3/L1), then fixed every
confirmed defect that clippy could prove mechanically.

1. **Panic-audit findings were already fixed before this session.** Verified in
   current source: `retirejs::file_name` uses `rsplit_once('/')` (H3),
   `PayloadSource::RuntimeFile` reads through
   `util::read_text_file_capped(…, MAX_TEXT_FILE_BYTES)` (M3), and
   `h2::grow_window` uses `checked_add` with a `0x7fff_ffff` ceiling (L1). No
   action needed; the audits are stale relative to the code.
2. **Architecture findings F1–F15 are open design work, not defects.** They are
   recorded as AR-01..AR-10 in `tasks.json` and remain `todo`. Nothing in this
   pass attempted them: F1/F3/F4/F5/F6 are structural and need their own tasks.
3. **Lint and hygiene pass (AR-01's F12 half).** `cargo clippy --fix` over the
   workspace, then manual fixes for the lints the autofixer refused. 42 files
   touched, no behaviour change: `map_or`→`is_none_or`,
   `chunks_exact`→`as_chunks::<N>`, needless-borrow/needless-`mut` removal,
   `is_multiple_of`, derived `Default` impls, relocated misplaced
   `#[cfg(test)]` modules to file end.
4. **Enum-size fixes.** `passive_pack::Step::Issue` and
   `tasks::TaskKind::Single.entry` now box their large payloads
   (`large_enum_variant`).
5. **`Recorder::from_last` → `exchanges_after`** (wrong-self-convention); all
   three call sites and the test updated.
6. **Fixed the two real test-only bugs the lints exposed**: a tautological
   `if o == … { … } else { … }` with identical branches in
   `burp_checks.rs:806` (`strict_allowlist_raises_nothing_but_generic`), and a
   `let mut params` whose `mut` was unneeded after the struct-literal rewrite
   in `codec.rs:609`.

## Where we are

- **CI green**: `scripts/ci.sh` exit 0 — 136 desktop + 645 core tests, 0
  failed, 12 ignored; headless binary builds. Four full suite runs this session
  (baseline, post-autofix, post-manual-fix, post-boxing) all identical.
- **No tests were deleted.** Four `#[test]` deletions in the diff are module
  relocations to end-of-file; counts prove it (136 + 645 unchanged).
- **`cargo clippy -D warnings` is NOT green** and was NOT green before this
  session either (it is not in `scripts/ci.sh`). 16 lib + 41 test-target
  findings remain, all pedantic: `type_complexity`,
  `field_reassign_with_default`, `needless_range_loop` on crypto/iterator code,
  `cloned_ref_to_slice_refs` in JWT/WS tests. None are correctness bugs.

## Traps to avoid

- Do not "clean up" clippy by adding `#[allow(...)]` at scale; these need real
  type aliases / struct init literals, which is its own task.
- The `ScanIssue` variants over 200 bytes will re-trigger `large_enum_variant`
  if anything boxes them inconsistently — box cargo-style or leave alone.
- `mcp_hook.rs` now ends with its `#[cfg(test)] mod tests` after a
  `#[cfg(feature = "mcp")]` impl block; a build with `--features mcp` is not
  covered by `WP_APP_DIR=… wp-queue test` (which builds without the feature).
  AR-01's MCP-build step must stay `CI_SKIP_MCP`-free to catch that.

## Next

1. Commit this pass (dirty, 42 files, nothing staged).
2. Then the roadmap, in the `tasks.json` `order_note` sequence: R-07 (WS),
   R-09 (JWT), R-10 (active checks), R-11 (scan configs) — those need live-lab
   or Burp-resource fixtures. AR-01..AR-10 track the architecture findings.