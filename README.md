# YamRail/Drawing-Validation

> **Language:** English (Authoritative) | [日本語 (Companion)](README.ja.md)  
> **License:** GNU AGPL-3.0-or-later ([LICENSE](LICENSE) | [NOTICE](NOTICE) | [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md))  
> **Governance Status:** `verdict: HOLD` | `authority_effect: NONE` | `canonical_effect: NONE` | `human_gate: HUMAN_ONLY` | `atg_theorem_claim: NOT_APPLICABLE` | Open blockers (Ingridge OS / CIEP plane): `BLOCKER-01..04` (`OPEN`).

**YamRail/Drawing-Validation** is a **two-stage CAD drawing ingress quarantine, non-destructive symbol/comment repair, and format/geometry validation suite** for **DXF, JWW, SFC and P21** drawings. Stage 1 provides `cad-quarantine` and `geom-precheck`; Stage 2 provides [`python/cad_repair_release.py`](python/cad_repair_release.py) and `dxf-gate repair-release` ([`docs/CAD_REPAIR_AND_RELEASE.md`](docs/CAD_REPAIR_AND_RELEASE.md), anonymized 3,438-file replay evidence in [`docs/evidence/REAL_CORPUS_REPLAY_SUMMARY.md`](docs/evidence/REAL_CORPUS_REPLAY_SUMMARY.md)). **No CAD geometric repair** is performed (symbol-table name repair and SFC/P21 free-comment removal only; coordinates preserve `Decimal delta == 0.0`). Both stages are fail-closed, implemented in **Rust** (`rust/dxf-gate`) and **Python** (`python/`, standard library only), with 3,242/3,242 DXF exact parity (0 mismatches).

**Scope.** This repository is deliberately about CAD drawings. It is not a general text or log quarantine framework: that role belongs to BanDog / SIEVE, which are separate. The `gate`, `worker-run` and `calc` subcommands are supporting stages that consume this suite's receipts and run isolated solvers; they are not a general-purpose quarantine either.

## Why This Exists
Across 44 years of DXF releases, character encoding contracts split sharply at `AC1021` (AutoCAD 2007):
- **`AC1009`–`AC1018` (`DXF-P1-CODEPAGE`):** Legacy code-page encodings (e.g., CP932 / `ANSI_932` in Japanese public-sector drawings; `$DWGCODEPAGE` may be omitted in R12 exports). Naively converting legacy `AC1009` drawings to UTF-8 for LLM/AI pipelines can trigger AutoCAD `AUDIT` errors and rendered plot divergence (observed in 3 of 4 and 4 of 4 tested `SET_B1` drawings, respectively); naive UTF-8 + LF + `$INSUNITS` text normalization can abort loading (`ErrorStatus=53`, observed in 4 of 4 tested `SET_B2` drawings).
- **`AC1021`–`AC1032` (`DXF-P2-UTF8`):** Strict UTF-8 required regardless of legacy `$DWGCODEPAGE` decoys.
- **`MC0.0`–`AC1006` (`DXF-P0-LEGACY-ASCII`):** Strict 7-bit ASCII (no UTF-8 BOM, no `>= 0x80` bytes).
- **Binary DXF (`DXF-PBIN-BINARY`):** 22-byte sentinel (`AutoCAD Binary DXF\r\n\x1a\x00`) plus `SECTION` start and `EOF` terminator framing check.
- **Unknown / Corrupt (`DXF-PUNK-FAIL-CLOSED`):** Unknown `$ACADVER` (e.g., `AC009`, `AC9999`) returns `Exit 11 (OUT_OF_SCOPE)` when sole failure; missing/corrupt or combined violations return `Exit 10 (REJECT)`.

## CAD Quarantine (`cad-quarantine`, stage 1: JWW, SFC, P21)
`dxf-gate cad-quarantine <file> [--format auto|jww|sfc|p21] [--json-out PATH] [--text-out PATH]` (Python twin: `python/cad_quarantine.py`) is a Gate 1 command with its own exit rules: `0` structurally valid (hidden items are reported as advisories, not rejected), `10` malformed, `11` JWW version other than 700, `12` I/O or usage, `13` hostile output path. For **JWW (version 700)** the file is parsed completely and text on hidden layer groups or hidden layers is *withheld*: reported by offset, size and SHA-256 only, never echoed; the rest is visible text. For **SFC/P21** only the comment layer is checked (free comments are withheld; annotation strings inside the entities are not extracted). The receipt keeps the schema `yamrail.geom_precheck.v1` and adds one optional key, `cad_quarantine`, so `dxf-gate gate --geom-receipt` accepts it. `geom-precheck --kind jww` (signature check only) is unchanged. Details, limits and the CP932 decoding boundary: [docs/CAD_QUARANTINE.md](docs/CAD_QUARANTINE.md). Tests use synthetic files only; no real drawing is distributed.

## Structural & Safety Guards
- Structural CP932 byte state machine + per-line UTF-8 Japanese mis-encoding guard in `DXF-P1-CODEPAGE`. The CP932 byte check runs only when `$DWGCODEPAGE` declares a 932/Shift-JIS code page; the UTF-8 guard runs on all `DXF-P1-CODEPAGE` files, including R12 exports without `$DWGCODEPAGE`. The `$DWGCODEPAGE` branches are fixed (see the table under "Hardening"): absent or empty means *undeclared* (accepted, CP932 byte check not run, symbol names decoded as CP932, advisory emitted); an exact CP932-family name (`ANSI_932`, `DOS932`, `CP932`, `MS932`, `WINDOWS-31J`, `SJIS`, `SHIFT_JIS`, `SHIFT-JIS`, `SHIFTJIS`, `X-SJIS`, ASCII case-insensitive, surrounding ASCII blanks ignored) selects the CP932 check; a value that is non-ASCII or contains `932`/`SJIS`/`SHIFT`/`JIS` without being an exact member is *unrecognized* and rejected under `DXF-P1-CODEPAGE`; a duplicate non-empty `$DWGCODEPAGE` is rejected. Single bytes `0xA0` and `0xFD`–`0xFF` are rejected as CP932 in both implementations.
- `TABLES` structural guard: rejects illegal group code `65` in non-`VPORT` records while exempting legitimate R2000+ `VPORT` records; flags unclosed `TABLE`/`SECTION` and missing `EOF`.
- Duplicate `$ACADVER` header rejection and odd-line truncation detection.
- Strict finite `f64` coordinate guard on primary coordinate/real group codes (`10..=59`, `140..=149`, `210..=239`), blocking `NAN`, `-INF`, MSVC `1.#IND`/`-1.#IND00`/`1.#QNAN0`/`1.#SNAN`/`1.#INF00`, `NAN(IND)`, and `1E999` overflow.
- CP932/UTF-8-aware symbol table name guard (`dxf_valid_symbol_names`): decodes `BLOCK`/`INSERT`/`TABLES`/`ENTITIES` symbol names in the resolved code page **before** validating forbidden characters and the R12 31-byte encoded length limit, preventing false positives on CP932 multibyte trail bytes (`表`=95 5C, `ポ`=83 7C, `ミ`=83 7E, `ソ`=83 5C, `能`=94 5C).
- Deterministic, fail-closed symbol-name Content Disarm & Reconstruction (`dxf-gate repair` / `dxf-gate repair-batch`): bijective collision-free renaming with CP932 char-boundary truncation, atomic `BLOCK`/`INSERT`/`TABLES`/`ENTITIES` propagation, byte-for-byte preservation of everything other than the repaired symbol names and their references (geometry and text content are unchanged; header variables that name a symbol, such as `$CLAYER`, `$CELTYPE`, `$TEXTSTYLE` and `$DIMSTYLE`, are rewritten with it), strict refusal of non-repairable defects (NaN/Inf, truncated EOF, Binary DXF, undecodable bytes, in-place paths), and auditable `yr.dxf_repair_receipt/1` JSON receipts.
- Every output path (`gate --json-out`, `geom-precheck --json-out`, `repair --out` / `--receipt`, `repair-batch --out-dir` / `--receipt`) is checked before anything is written; `worker-run --input` / `--output-json` are checked the same way before the worker starts (the output file itself is written by the worker and then read and hashed; `--timeout` must be `1..=600`, a pre-existing output file is refused with `12`, a size argument below `--min-mesh-size` is `11`, and a worker command token that escapes `--work-dir` is `13`). This also applies when the input of `geom-precheck` is unreadable. Refused with `Exit 13 (SECURITY_VIOLATION)`: `..` components, UNC and network paths including mixed-separator prefixes such as `\/host`, the NT device and verbatim namespaces (`\\.\`, `\\?\`, `\??\`), drive-relative paths, and any existing symlink or junction component; on Windows additionally trailing dots/spaces, `:` (alternate data streams), the characters `<>"|?*`, control characters and reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM0`–`COM9`, `LPT0`–`LPT9`, `CONIN$`, `CONOUT$`, `CLOCK$`, with or without an extension).
- Files are written atomically: a temporary file with a process- and time-specific name is created exclusively (`create_new` / `O_EXCL`, bounded retries, never written through an existing name) in the destination directory and then renamed over the target (`MoveFileExW` / `rename`); an existing name is never written through. Output that is the same file as an input or evidence file (hard link, case or separator alias) is detected by volume serial and file index (Windows) or device and inode (POSIX), not by path text.
- **A refusal may not write a receipt, so callers must always decide on the exit code.** A receipt left over from an earlier run can remain at the same path. A receipt that cannot be written is never silent: it is reported on `stderr` and in the record, and an otherwise successful run becomes `Exit 12`.
- `repair` returns `11` when the only refusal is an out-of-scope version and `10` for other refused input, `13` for hostile paths and `12` for I/O errors. `repair-batch` returns the worst per-file code under the same precedence, returns `12` (nothing written) when the input directory contains no `.dxf` file, refuses (`13`, nothing written) any batch that contains a symlink or junction `.dxf` entry, and on Windows refuses (`10`) input names that differ only by case.
- 3-stage serial SIEVE gate (`dxf-gate gate`) with monotonic exit precedence (`13 > 11 > 10 > 12 > 0`), TOCTOU SHA-256 re-verification, secret non-echo redaction, and Win32 JobObject orphan-grandchild reaping.

## Hardening (v0.2.0, relative to v0.1.0)
Exit precedence is `13 > 11 > 10 > 12 > 0` for every subcommand (`gate`, `geom-precheck`, `repair`, `repair-batch`, `worker-run`); the code is the worst of all conditions found.
- **Usage errors are `Exit 12`, never `2`.** An unknown or missing argument, a value outside the allowed set (`--kind`, `--adapter`), an unparsable number, an unknown flag or subcommand, a flag-name abbreviation, or a single-value flag given twice prints a `yamrail.cli_usage_error.v1` record (`violated_rule = "USAGE_ERROR"`) on `stdout` and a message on `stderr`. A flag value that starts with `-` (other than a lone `-`, or a negative integer after `--timeout`) is a usage error, an empty path value is a usage error, and a lone surrogate in a text-valued flag is a usage error. Only `--evidence-artifact`, `--forbidden-key` and `--parent-receipt` may be repeated. `--help` exits `0`, and `--version` exits `0` for the top-level `dxf-gate` command only (on subcommands and in the Python scripts it is a usage error). `--timeout` accepts an optionally signed ASCII integer in the 64-bit range (a value outside `1..=300` is `INVALID_TIMEOUT`, anything else is a usage error), and the child command must follow a literal `--`. Rust and Python behave identically for `gate` and `geom-precheck`.
- `gate` without a child command still scans declared evidence artifacts: a leak is `13` with a receipt; otherwise `12` (`MISSING_CHILD_CMD`). Resolved Known limitations 1–3 of the v0.1.0 notes: hard-link `--json-out` is detected (`JSON_OUT_COLLISION`, `12`), a hostile `--json-out` is `13` (`JSON_OUT_HOSTILE_PATH`) and writes nothing, and the missing-child case no longer exits `2`; Python receipts carry `gate_stage`, `verdict`, `violated_rule` and `retryable` like the Rust receipts.
- Entry guards (same order and rule names in both implementations): blank `--gate-id` / `--source-skill` / `--source-commit` → `INVALID_ARGUMENT`; `--timeout` outside `1..=300` → `INVALID_TIMEOUT`; missing child → `MISSING_CHILD_CMD`; empty child argument, or a Windows `.bat`/`.cmd` child → `INVALID_CHILD_CMD` (all `12`).
- Strictness: the Gate 1 receipt must be valid UTF-8 and valid JSON; a parent receipt whose `verdict` is not a string or whose `exit_code` is not the integer `0` counts as taint; JSON nesting is limited to 64 containers around a value (a document of 65 nested empty arrays is accepted, 66 nested arrays or 65 around a scalar are rejected, identically in both implementations), lone surrogates are rejected, `\u` escapes in the leak scan need exactly four ASCII hex digits, integers beyond 64 bits are read as floats, duplicate keys and `NaN`/`Infinity` are rejected; status and STEP/STL keyword comparisons use ASCII-only case folding and trimming (no Unicode folding, so `ſ` is not `s`).
- Resource caps: input files 1 GiB, evidence artifacts 256 MiB, receipts read by `gate` / `worker-run` and JSON documents (`geom-precheck` JSON input, `calc` input) 16 MiB each (they are parsed into memory), child standard output and standard error 16 MiB each (exceeding it kills the child: `CHILD_OUTPUT_TOO_LARGE`, `12`). The `calc` subcommands (`tolerance-stackup`, `machine-sizing`, `margin-check`) read one JSON file and return `10`/`11`/`12`. Non-regular inputs (directories, devices, reserved names) are refused immediately with `12` (`INPUT_UNREADABLE`).
- Known limitations: the time between a path check and the write is not locked (a concurrent local attacker with write access to the destination directory is out of scope); concurrent runs writing the same output are safe (each write is atomic, no torn files, no leftover temporary files) but the last writer wins; reserved-name and `:` rules are not applied on non-Windows platforms.

| `$DWGCODEPAGE` | Profile P1 (`AC1009`–`AC1018`) | Symbol-name decoding |
| :--- | :--- | :--- |
| absent or empty | accepted; CP932 byte check not run; advisory "encoding undeclared" | CP932 |
| exact CP932-family name | CP932 byte state machine runs | CP932 |
| other ASCII name (e.g. `ANSI_1252`) | accepted; CP932 byte check not run | that code page where supported |
| non-ASCII, or inexact 932/SJIS/SHIFT/JIS name | rejected (`dxf_p1_dwgcodepage_recognized`) | n/a |
| duplicate non-empty | rejected (`dxf_no_duplicate_dwgcodepage`) | n/a |
| any value under P2 (`AC1021`+) | ignored (strict UTF-8 applies) | UTF-8 |

## Version correspondence
| Item | Identifier |
| :--- | :--- |
| Paper 07 (SXF → Jw_cad → DXF quarantine gate), Jxiv | submission 7600, revision R003 |
| Public release described by the paper | v0.1.0, commit `41df84087409e99be08d9e2fed0ccecadc3d5cc0` |
| This release | v0.3.0; the "Hardening" behaviour (v0.2.0) and the `cad-quarantine` command (v0.3.0) are not part of v0.1.0 |

The package and `--version` string read `0.3.0`. The paper describes v0.1.0 only; the v0.1.0 tag and history are unchanged.

The "3 of 4" and "4 of 4" observations in "Why This Exists" were made on municipal drawings that are not distributed with this repository and cannot be reproduced from it. They come from the paired measurement "Stage 3-R2" of 2026-12-05 (Windows 11 x86_64; AutoCAD 2026, `accoreconsole.exe` W.74.0.0; `dxf-gate.exe` identified by SHA-256 `724d9c6ef401a3af34c515e00a4ce5dd8520dee4d36777e77174c1f25c22b2e2`; 4 official R12 DXF drawings of one municipality as the base set; `SET_B1` and `SET_B2` derived from them). That executable predates this release and is not a v0.3.0 build.

Author: 大津 岳広 (Takehiro Otsu).

## Prerequisites
- **Rust build (`rust/dxf-gate`).** A Rust toolchain with `cargo`. Build with `cargo build --release --locked`; the committed `rust/dxf-gate/Cargo.lock` is used. Direct dependencies: `chrono`, `clap`, `encoding_rs`, `serde_json`, `sha2`, and `windows-sys` (Windows only).
- **Python (`python/`, `tests/`).** Python 3, standard library only.
- **Test suites.** All five Python suites invoke the Rust release binary at `rust/dxf-gate/target/release/dxf-gate` (`dxf-gate.exe` on Windows); build it first.
- **Input files.** No drawing is distributed. Supply your own DXF, JWW, SFC or P21 files; `.gitignore` excludes common CAD file extensions and build output.
- **No prebuilt binary.** This repository distributes no compiled executable, and no SHA-256 of a v0.3.0 executable is published; the release is source only. SHA-256 values recorded for other `dxf-gate` builds are listed in `docs/PROVENANCE_AND_AUDIT_TRAIL.md` (section "Recorded dxf-gate Executables"); they are separate records and are not stated to be identical to each other or to a v0.3.0 build.
- **Platform.** Tested on Windows. POSIX was not run.

## Limitations
- **Scope of formats.** `cad-quarantine` covers JWW version 700 (other versions are `Exit 11`), and the comment layer of SFC and P21 (annotation strings are not extracted). DXF hidden-text quarantine is a later stage. `geom-precheck --kind jww` is a signature check only.
- **Meaning of a result.** A withheld item is a visibility fact, not an attack verdict. The false-isolation rate has not been measured.
- **Parity.** Rust/Python parity is shown on the bundled test inputs, not proved in general.
- **Real drawings.** The checks on 31 JWW, 5 SFC and 5 P21 specimens (claim C9 in the claims map) were run locally; the specimens are not distributed and the run cannot be re-created from this repository.
- **Papers.** Paper 07 (Jxiv 7600, R003) describes v0.1.0 only. Results of the paper, and any figure measured with another build, are not claims about this release.
- **SXF direct-reading records.** Verification records of direct SXF reading are not part of the public set. On inquiry or request, they are disclosed individually after confirming redistribution permission and the provenance of the binary used (`f253af7c`).
- **Not re-checked in this documentation revision.** The counts of claim C9, the PDF files of the papers, and the Jxiv identifier cited above (7600) were not re-checked in the documentation revision of 2026-12-19 (Stage 2 repair/release & 3,242-DXF parity added post-v0.3.0; see `docs/CAD_REPAIR_AND_RELEASE.md` and `docs/evidence/REAL_CORPUS_REPLAY_SUMMARY.md`).
- **Out of scope.** Authoring or repairing CAD geometry, replacing a licensed Professional Engineer, replacing vendor security patches, and general text or log quarantine (that role belongs to BanDog / SIEVE).

## Verification record (v0.3.0)
| Check | Result | Commit and environment |
| :--- | :--- | :--- |
| `cargo test --locked` | 11 passed (10 existing + 1 added in v0.3.0) | v0.3.0 working tree before commit `30897bc` (run on 2026-12-12); environment not recorded |
| `test_dxf_profile_matrix.py` / `test_dxf_sieve_paths.py` / `test_dxf_symbol_guard_and_repair.py` / `test_hostile_paths_and_parity.py` | 25 / 35 / 42 PASS lines / 233, all passed, `PANIC=0` | same run as above |
| `test_cad_quarantine.py` | 44 passed, `PANIC=0` | same run as above |
| Baseline before `cad-quarantine` | `cargo test` 10 passed; the four existing Python suites 25 / 35 / 42 / 233 | unchanged `main` `8c2594a`, measured 2026-12-12; Windows 11, rustc 1.100.1, Python 3.12.10 |

Re-run for this documentation revision, 2026-12-14: the source of tag `v0.3.0` (`30897bc`) exported to a scratch directory outside the repository; Windows 11 Pro 10.0.26300, rustc 1.100.1, cargo 1.100.1, Python 3.12.10. `cargo build --release --locked`, `cargo clippy --all-targets --locked -- -D warnings` (0 warnings) and `cargo test --locked` (11 passed) succeeded, and the five Python suites passed (25 / 35 / 42 PASS lines / 233 / 44, `PANIC=0`).

Build, test and lint logs of these runs are not distributed in this repository. Reproduction: the commands under "Quick Start", from a checkout of the tag `v0.3.0`.

## Non-Authority Boundary (`yr.binding/1`)
This tool is **not** a CAD authoring tool, **not** a substitute for a licensed Professional Engineer (PE), and **not** a substitute for vendor CAD security patches (CVE advisories are cited as motivation only; blocking specific native C++ parser CVEs is not claimed). Every JSON receipt enforces:
`authority_effect = "NONE"`, `canonical_effect = "NONE"`, `human_gate = "NOT_EXECUTED"`, `external_effect_allowed = false`.

## Quick Start
```bash
# Build standalone Rust CLI (permissively licensed direct dependencies only)
cd rust/dxf-gate
cargo build --release --locked
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked

# Validate a DXF file (Rust & Python reference)
./target/release/dxf-gate geom-precheck path/to/drawing.dxf
python3 ../../python/geom_precheck.py path/to/drawing.dxf

# CAD quarantine for JWW / SFC / P21 (Rust & Python reference)
./target/release/dxf-gate cad-quarantine path/to/drawing.jww --json-out receipt.json --text-out visible.txt
python3 ../../python/cad_quarantine.py path/to/drawing.sfc

# Deterministic symbol-name repair (single file & batch, fail-closed)
./target/release/dxf-gate repair path/to/input.dxf --out path/to/repaired.dxf --receipt path/to/receipt.json
./target/release/dxf-gate repair-batch path/to/in_dir --out-dir path/to/out_dir --receipt path/to/batch_receipt.json

# Run standalone verification suites
python3 ../../tests/test_dxf_profile_matrix.py
python3 ../../tests/test_dxf_symbol_guard_and_repair.py
python3 ../../tests/test_dxf_sieve_paths.py
python3 ../../tests/test_cad_quarantine.py            # cad-quarantine: synthetic fixtures, Rust/Python parity, CP932 boundary (needs the release binary)
python3 ../../tests/test_hostile_paths_and_parity.py   # hostile paths, exit precedence, Rust/Python parity (needs the release binary)
```

## Documentation
- [Post-Quarantine CAD Repair & Release Specification (Stage 2)](docs/CAD_REPAIR_AND_RELEASE.md) | [Real-Corpus Replay Evidence (3,438 files, anonymized)](docs/evidence/REAL_CORPUS_REPLAY_SUMMARY.md)
- [CAD Quarantine specification (Stage 1)](docs/CAD_QUARANTINE.md) | [日本語](docs/CAD_QUARANTINE.ja.md)
- [Claims-to-Evidence Map](docs/CLAIMS_EVIDENCE_MAP.md) | [SHA-256 manifest](docs/SHA256SUMS.txt)
- [Bilingual Normative Glossary](docs/BILINGUAL_NORMATIVE_GLOSSARY.md)
- [Provenance and Verification Trail (EN)](docs/PROVENANCE_AND_AUDIT_TRAIL.md) | [来歴・検証記録 (JA)](docs/PROVENANCE_AND_AUDIT_TRAIL.ja.md)
