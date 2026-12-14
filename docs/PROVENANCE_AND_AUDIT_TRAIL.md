# Provenance and Verification Trail

> **Language:** English (Authoritative) | [日本語 (Companion)](PROVENANCE_AND_AUDIT_TRAIL.ja.md)

## Design Boundaries and Known Limitations
1. **Structural CP932 State Machine:** Validates CP932 lead/trail byte sequences without embedding full JIS X 0208 assignment tables; unassigned/user-defined lead+trail pairs are structurally accepted.
2. **Short 2–3 Byte Ambiguity Threshold:** To avoid false positives on short CP932 sequences that also form a valid single UTF-8 CJK character (e.g., `0xE3 0x81 0xA1`), the `DXF-P1-CODEPAGE` UTF-8 mis-encoding guard triggers when a single valid-UTF-8 value line contains `>= 2` CJK characters (`U+3000..=U+9FFF`, `U+FF00..=U+FFEF`), or when every line containing non-ASCII bytes is valid UTF-8 and the file as a whole contains `>= 2` such CJK characters (so two lines with one kanji each are also rejected).
3. **Coordinate Group-Code Coverage:** Strict finite `f64` validation currently covers primary coordinate/real ranges (`10..=59`, `140..=149`, `210..=239`); secondary real ranges (`110..=139`, `460..=469`, `1010..=1059`) are scheduled for a future revision.
4. **Binary DXF Scope:** `DXF-PBIN-BINARY` checks the 22-byte sentinel, binary `SECTION` prefix, and trailing `EOF` record; interior binary record parsing is out of scope.
5. **No Binary Redistribution:** No third-party municipal CAD drawings or proprietary AutoCAD sample exports are bundled in this repository.
6. **Path-Check Race Window:** Output paths are checked, and files are written atomically, but the interval between the check and the write is not locked; a concurrent local attacker with write access to the destination directory is out of scope. Concurrent runs on one output are safe and the last writer wins. Reserved-name and `:` rules are applied on Windows only.
7. **`$DWGCODEPAGE` Absent:** An absent or empty `$DWGCODEPAGE` under `DXF-P1-CODEPAGE` is accepted as *undeclared*; the CP932 byte check is not run, symbol names are decoded as CP932, and an advisory is emitted. Unrecognized values (non-ASCII, or an inexact 932/SJIS/SHIFT/JIS name) and duplicate declarations are rejected. For receipt compatibility with v0.1.0 the `effective_encoding` field (and reason texts) report the nominal default `ansi_1252` when the variable is absent; it does not describe symbol-name decoding, which is CP932 as the advisory states.
8. **Gate 2 Hold:** `gate` binds a Gate 2 (Pravda Screen) stage that is not promoted: a `--pre-gate-receipt` is always held at `Exit 12` (`PRAVDA_V05_NOT_PROMOTED_HOLD`), and without it any non-blank `--human-override-token` allows the run to continue to a child verdict, otherwise `Exit 12` (`PRAVDA_V04_UNPROMOTED_HOLD`). The token is an explicit human override, not an authentication mechanism, and `human_gate` stays `NOT_EXECUTED`.
9. **Other Subcommands:** `calc` (`tolerance-stackup`, `machine-sizing`, `margin-check`) reads one JSON file (16 MiB cap) and returns `10`/`11`/`12`; `worker-run` checks `--input` / `--output-json` before running the worker (the output file is written by the worker, not by `dxf-gate`, and is then read and hashed). `--version` exits `0` for the top-level command only; the Python scripts and subcommand entry points treat it as a usage error (`12`).
10. **Operational Identifiers:** Some historical rule names and comments (for example `TC_COMB_01_TOCTOU_HASH_MISMATCH`) are retained from v0.1.0 for receipt compatibility with Paper 07; the package version string reads `0.3.0`.

## Version Correspondence
- Paper 07 (SXF → Jw_cad → DXF quarantine gate): Jxiv submission 7600, revision R003.
- Public release described by the paper: v0.1.0, commit `41df84087409e99be08d9e2fed0ccecadc3d5cc0`.
- This release: v0.3.0 (v0.2.0 added the hardening below; v0.3.0 adds `cad-quarantine`). The paper describes v0.1.0 only; the v0.1.0 tag and history are unchanged. The behaviours listed below under "Hardening Changes" are not part of v0.1.0.

## Hardening Changes (relative to v0.1.0)
| Area | Change |
| :--- | :--- |
| Paths | Hostile-path refusal (`Exit 13`) for every output path; atomic writes; identity-based collision detection (resolves Known limitation 1 of the v0.1.0 notes); symlink/junction components and entries refused. |
| CLI | Usage errors are `Exit 12` with a record (resolves Known limitation 3); duplicate single-value flags and abbreviations are usage errors in Python as in Rust; precedence `13 > 11 > 10 > 12 > 0` for all subcommands; receipt-write failures never silent. |
| Parity | Python receipts carry `gate_stage`, `verdict`, `violated_rule`, `retryable` (resolves Known limitation 2); ASCII-only case folding and trimming; strict taint and Gate 1 receipt rules; JSON depth, surrogate and integer handling aligned; CP932 single bytes `0xA0`, `0xFD`–`0xFF` rejected in both; identical STEP reason text. |
| Encoding | `$DWGCODEPAGE` classification (absent / exact CP932 name / other / unrecognized / duplicate) with checks `dxf_p1_dwgcodepage_recognized` and `dxf_no_duplicate_dwgcodepage`. |
| Resources | Input, receipt, artifact and child-output caps; non-regular inputs refused. |

## Recorded dxf-gate Executables
Five `dxf-gate` executables have been recorded during the development of Paper 07 and of this repository. They are listed as separate records. This document does not state that any two of them are identical, or that any of them is identical to a build of v0.3.0. v0.3.0 is distributed as source only, and no SHA-256 of a v0.3.0 executable is published.

| # | SHA-256 | Record |
| :--- | :--- | :--- |
| 1 | `724d9c6ef401a3af34c515e00a4ce5dd8520dee4d36777e77174c1f25c22b2e2` | Stage 3-R2 paired measurement (2026-12-05; see the README). The report does not record a source commit. |
| 2 | `f316e0e3a536a1c54b9cc4f6676f56bd11aa971a43561866784fb2239e511c4f` | Build sealed with Paper 07. The file is not retained anywhere; a locked rebuild did not reproduce this hash. |
| 3 | `f253af7cc1813b60e520ac9403ca0fe0c085103ae0462f8271c76dec3e064ff7` | Locked rebuild (`cargo build --release --locked --offline`) from the v0.1.0 source. It differs from record 2. Used in local experiments on direct SXF reading; those records are not part of the public set. |
| 4 | `c79d0e9f` (first 8 hex digits only) | Earlier staging build, mentioned only in a note; the full hash is not recorded. |
| 5 | `f69699eec1db1668a43a95b8d480cc545bafff033fb4227f21c507c3417c0047` (1,586,688 bytes) | `target/release` of the development working copy, file time 2026-12-12 17:11 (+09:00); it appears as `RS_BIN_SHA256` in the logs of the Python suites. Commit `30897bc` is dated 17:20 (committed 17:21). No record binds this hash to that commit. |

Verification records of direct SXF reading are not part of the public set. On inquiry or request, they are disclosed individually after confirming redistribution permission and the provenance of the binary used (`f253af7c`).

## Verification Summary
- **Rust Build & Lint:** `cargo build --release --locked` (`EXIT=0`), `cargo clippy --all-targets --locked -- -D warnings` (`0` warnings), `cargo test --locked` (`11/11` passed in v0.3.0: 10 existing tests plus 1 added with `cad-quarantine`; `10/10` on the v0.2.0 baseline `8c2594a`).
- **Standalone Matrix & 3-Stage SIEVE Path Suites:** `tests/test_dxf_profile_matrix.py` (`25/25` synthetic full-era + adversarial cases, 100% Python/Rust parity, `panic=0`) and `tests/test_dxf_sieve_paths.py` (`35/35` compound 3-stage SIEVE and repair path cases, Win32 JobObject grandchild `alive=False`, `panic=0`).
- **Symbol Guard & Repair Suite:** `tests/test_dxf_symbol_guard_and_repair.py` (all cases passed, including CP932 vendor-specific characters; 100% Python/Rust validation parity, `panic=0`). Repair itself is implemented in Rust only.
- **Hardening Regression Suite:** `tests/test_hostile_paths_and_parity.py` (`233` cases on Windows; a few link and Windows-name cases are skipped or not applicable on other platforms: hostile and aliased output paths, link directories, atomic and concurrent writes, usage errors and duplicate flags, the full exit-precedence matrix, Rust/Python parity of receipts, `$DWGCODEPAGE` branches, CP932/UTF-8 byte forms, resource limits; `panic=0`). It requires the Rust release binary.
- **CAD Quarantine Suite:** `tests/test_cad_quarantine.py` (`44` cases on synthetic fixtures, Rust/Python receipt parity, CP932 boundary vectors; `panic=0`). It requires the Rust release binary.
- **Re-run record:** 2026-12-14, for this documentation revision: the source of tag `v0.3.0` (`30897bc`) exported to a scratch directory outside the repository; Windows 11 Pro 10.0.26300, rustc 1.100.1, cargo 1.100.1, Python 3.12.10. `cargo build --release --locked`, `cargo clippy --all-targets --locked -- -D warnings` (0 warnings) and `cargo test --locked` (11 passed) succeeded, and the five Python suites passed (25 / 35 / 42 PASS lines / 233 / 44, `PANIC=0`).
