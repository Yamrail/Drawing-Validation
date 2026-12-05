# YamRail/Drawing-Validation

> **Language:** English (Authoritative) | [日本語 (Companion)](README.ja.md)  
> **License:** GNU AGPL-3.0-or-later ([LICENSE](LICENSE) | [NOTICE](NOTICE) | [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md))

**YamRail/Drawing-Validation** is a deterministic, fail-closed pre-parser ingestion gate for legacy and modern AutoCAD DXF files (`MC0.0` through `AC1032`, 1982–2026, plus Binary DXF), implemented in both **Rust** (`rust/dxf-gate`, standalone single binary) and **Python** (`python/`, standard library only) with 100% parity verified across the 25-case verification matrix.

## Why This Exists
Across 44 years of DXF releases, character encoding contracts split sharply at `AC1021` (AutoCAD 2007):
- **`AC1009`–`AC1018` (`DXF-P1-CODEPAGE`):** Legacy code-page encodings (e.g., CP932 / `ANSI_932` in Japanese public-sector drawings; `$DWGCODEPAGE` may be omitted in R12 exports). Naively converting legacy `AC1009` drawings to UTF-8 for LLM/AI pipelines can trigger AutoCAD `AUDIT` errors and rendered plot divergence (observed in 3 of 4 and 4 of 4 tested `SET_B1` drawings, respectively); naive UTF-8 + LF + `$INSUNITS` text normalization can abort loading (`ErrorStatus=53`, observed in 4 of 4 tested `SET_B2` drawings).
- **`AC1021`–`AC1032` (`DXF-P2-UTF8`):** Strict UTF-8 required regardless of legacy `$DWGCODEPAGE` decoys.
- **`MC0.0`–`AC1006` (`DXF-P0-LEGACY-ASCII`):** Strict 7-bit ASCII (no UTF-8 BOM, no `>= 0x80` bytes).
- **Binary DXF (`DXF-PBIN-BINARY`):** 22-byte sentinel (`AutoCAD Binary DXF\r\n\x1a\x00`) plus `SECTION` start and `EOF` terminator framing check.
- **Unknown / Corrupt (`DXF-PUNK-FAIL-CLOSED`):** Unknown `$ACADVER` (e.g., `AC009`, `AC9999`) returns `Exit 11 (OUT_OF_SCOPE)` when sole failure; missing/corrupt or combined violations return `Exit 10 (REJECT)`.

## Structural & Safety Guards
- Structural CP932 byte state machine + per-line UTF-8 Japanese mis-encoding guard in `DXF-P1-CODEPAGE`. The CP932 byte check runs only when `$DWGCODEPAGE` declares a 932/Shift-JIS code page; the UTF-8 guard runs on all `DXF-P1-CODEPAGE` files, including R12 exports without `$DWGCODEPAGE`.
- `TABLES` structural guard: rejects illegal group code `65` in non-`VPORT` records while exempting legitimate R2000+ `VPORT` records; flags unclosed `TABLE`/`SECTION` and missing `EOF`.
- Duplicate `$ACADVER` header rejection and odd-line truncation detection.
- Strict finite `f64` coordinate guard on primary coordinate/real group codes (`10..=59`, `140..=149`, `210..=239`), blocking `NAN`, `-INF`, MSVC `1.#IND`/`-1.#IND00`/`1.#QNAN0`/`1.#SNAN`/`1.#INF00`, `NAN(IND)`, and `1E999` overflow.
- CP932/UTF-8-aware symbol table name guard (`dxf_valid_symbol_names`): decodes `BLOCK`/`INSERT`/`TABLES`/`ENTITIES` symbol names in the resolved code page **before** validating forbidden characters and the R12 31-byte encoded length limit, preventing false positives on CP932 multibyte trail bytes (`表`=95 5C, `ポ`=83 7C, `ミ`=83 7E, `ソ`=83 5C, `能`=94 5C).
- Deterministic, fail-closed symbol-name Content Disarm & Reconstruction (`dxf-gate repair` / `dxf-gate repair-batch`): bijective collision-free renaming with CP932 char-boundary truncation, atomic `BLOCK`/`INSERT`/`TABLES`/`ENTITIES` propagation, byte-for-byte preservation of everything other than the repaired symbol names and their references (geometry and text content are unchanged; header variables that name a symbol, such as `$CLAYER`, `$CELTYPE`, `$TEXTSTYLE` and `$DIMSTYLE`, are rewritten with it), strict refusal of non-repairable defects (NaN/Inf, truncated EOF, Binary DXF, undecodable bytes, in-place paths), and auditable `yr.dxf_repair_receipt/1` JSON receipts.
- `repair` / `repair-batch` refuse hostile output and receipt paths (`..` traversal, UNC and network paths, including mixed-separator prefixes such as `\/host`, NT device namespace, drive-relative, and on Windows names with trailing dots/spaces or `:`) with `Exit 13 (SECURITY_VIOLATION)` before writing anything.
- **A refusal may not write a receipt, so callers must always decide on the exit code.** A receipt left over from an earlier run can remain at the same path.
- Repair limitations: the exit precedence below describes `gate`. `repair` returns `10` for any refused input (including out-of-scope versions) and `12` for I/O errors; `repair-batch` reports per-file failures as `10`. Junctions and symlinks in output paths are followed.
- 3-stage serial SIEVE gate (`dxf-gate gate`) with monotonic exit precedence (`13 > 11 > 10 > 12 > 0`), TOCTOU SHA-256 re-verification, secret non-echo redaction, and Win32 JobObject orphan-grandchild reaping.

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

# Deterministic symbol-name repair (single file & batch, fail-closed)
./target/release/dxf-gate repair path/to/input.dxf --out path/to/repaired.dxf --receipt path/to/receipt.json
./target/release/dxf-gate repair-batch path/to/in_dir --out-dir path/to/out_dir --receipt path/to/batch_receipt.json

# Run standalone verification suites
python3 ../../tests/test_dxf_profile_matrix.py
python3 ../../tests/test_dxf_symbol_guard_and_repair.py
python3 ../../tests/test_dxf_sieve_paths.py
```

## Documentation
- [Bilingual Normative Glossary](docs/BILINGUAL_NORMATIVE_GLOSSARY.md)
- [Provenance & Audit Trail (EN)](docs/PROVENANCE_AND_AUDIT_TRAIL.md) | [来歴と監査証跡 (JA)](docs/PROVENANCE_AND_AUDIT_TRAIL.ja.md)
