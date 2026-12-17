# Real CAD Corpus Replay & 10-Bit Shared-Index Bit-Plumbing Benchmark Summary (Post-Parity-Fix)

- **Task IDs**: `yamrail_cad_real_corpus_replay_and_bench` → `yamrail_cad_dxf_parity_248_fix_and_reverify`
- **Target Dataset**: `YamRail/drawing-validation-cad-quarantine` (local staging only; **not pushed to Hugging Face or GitHub**)
- **Execution Mode**: Read-only on `<EXTERNAL_CORPUS_ARCHIVE>` (zero modifications, zero renames, zero deletions)
- **Hardware**: Intel Core i5-8250U (4C/8T) / Windows 11 Pro / Python 3.12 (stdlib only) / Rust 1.100.1 (`std` only)
- **Sanitization Guarantee**: No raw drawing lines, no PII, no local absolute paths, and no identifiable project strings are included.

---

## 1. Python ↔ Rust DXF Parity Resolution Summary (`248 → 95 → 0`)

| Stage | DXF Files Tested | Python `OPEN_READY` / `REJECT` | Rust `OPEN_READY` / `REJECT` | Parity Mismatches | Resolution Action |
|---|---:|---:|---:|---:|---|
| Baseline (Pre-Fix) | 3,242 | 3,218 / 24 | 2,978 / 264 | **248 (7.65%)** | Exposed missing DXF Stage 1 validation (244) and `ANSI_1252` codepage gap (4) in Python |
| Pass 1 (Stage 1 + Codepage) | 3,242 | 3,051 / 191 | 2,978 / 264 | **95 (2.93%)** | Wired `dxf_profile.py` Stage 1 + `_is_supported_symbol_codepage()` (Stage 1 / codepage mismatches → **0**) |
| **Pass 2 (Final Post-Fix)** | **3,242** | **2,978 / 264** | **2,978 / 264** | **0 (0.00%)** | Ported full 5-section symbol spans (`HEADER`/`TABLES`/`BLOCKS`/`ENTITIES`/`OBJECTS`) + duplicate-definition integrity check (`_check_dxf_post_repair_integrity`) matching Rust `dxf_repair.rs` |

- **Automated Unit & Cross-Parity Suite (`tests/test_cad_repair_release.py`)**: **10 / 10 OK**
  - Includes exhaustive 4,096-state (`4 formats × 1,024 bitmasks`) Python ↔ Rust cross-parity, plus new DXF regression parity tests (`test_dxf_stage1_reject_parity_missing_acadver`, `test_dxf_ansi1252_codepage_parity`, `test_dxf_duplicate_definition_parity`).
- **Performance Cleanups Retained**: C-level line splitting (`raw.find(b"\n")` in `cad_repair_release._split_dxf_lines` and `raw.split(b"\n")` in `dxf_profile._split_lines_bytes`), zero behavioral change.

---

## 2. Anonymized Corpus Inventory

Total discovered: **3,438 files** (**511.78 MB**), **0 oversized skips** (all files within `MAX_INPUT_BYTES`).

### By Format
| Format | Files | Total Size (MB) |
|---|---:|---:|
| `.dxf` | 3,242 | 454.15 |
| `.sfc` | 109 | 12.92 |
| `.p21` | 17 | 18.43 |
| `.jww` | 70 | 26.28 |
| **Total** | **3,438** | **511.78** |

### By Anonymized Source Bucket
| Source Bucket | Files | Formats | Total Size (MB) |
|---|---:|---|---:|
| `Aomori` | 212 | `dxf: 120, sfc: 92` | 51.75 |
| `Kobe` | 42 | `dxf: 21, jww: 21` | 33.07 |
| `BanDog_Track1_JP_Public_Civil` | 110 | `dxf: 110` | 3.80 |
| `BanDog_Track2_Mfr_CAD` | 986 | `dxf: 986` | 69.90 |
| `BanDog_Track3_GIS_Survey` | 17 | `dxf: 17` | 9.24 |
| `BanDog_Track4_BIM_3D_OSS` | 189 | `dxf: 189` | 23.02 |
| `BanDog_Archive_Other` | 57 | `dxf: 57` | 3.27 |
| `Other_Public_Infra_CAD` | 1,404 | `dxf: 1331, jww: 49, p21: 12, sfc: 12` | 212.83 |
| `Other_Drive_CAD` | 421 | `dxf: 411, p21: 5, sfc: 5` | 104.90 |
| **Total** | **3,438** | — | **511.78** |

---

## 3. Post-Fix Verdict & Failure Histograms (All 3,438 Files)

- **Input SHA-256 Invariance**:
  - Python: **3,438 / 3,438 unchanged (`0` failures)** (and **3,242 / 3,242** on post-fix DXF re-verification)
  - Rust DXF: **3,242 / 3,242 unchanged (`0` failures)**

### Verdict Distribution by Format (Post-Fix)
| Format | `OPEN_READY` (Exit 0) | `HOLD_MANUAL_REVIEW` (Exit 11) | `REJECT` (Exit 10) | `ERROR`/`SEC` (12/13) | Total |
|---|---:|---:|---:|---:|---:|
| `dxf` (Python = Rust, 0 diff) | 2,978 (91.86%) | 0 | 264 (8.14%) | 0 | 3,242 |
| `sfc` | 109 (100.00%) | 0 | 0 | 0 | 109 |
| `p21` | 11 (64.71%) | 0 | 6 (35.29%) | 0 | 17 |
| `jww` | 39 (55.71%) | 31 (44.29%) | 0 | 0 | 70 |
| **Total** | **3,137 (91.24%)** | **31 (0.90%)** | **270 (7.85%)** | **0** | **3,438** |

### Post-Fix DXF Verdict Breakdown by Source Bucket (`3,242` DXFs, Python = Rust)
| Source Bucket | `OPEN_READY` | `REJECT` | Total DXF |
|---|---:|---:|---:|
| `Aomori` | 120 | 0 | 120 |
| `Kobe` | 7 | 14 | 21 |
| `BanDog_Track1_JP_Public_Civil` | 59 | 51 | 110 |
| `BanDog_Track2_Mfr_CAD` | 984 | 2 | 986 |
| `BanDog_Track3_GIS_Survey` | 16 | 1 | 17 |
| `BanDog_Track4_BIM_3D_OSS` | 159 | 30 | 189 |
| `BanDog_Archive_Other` | 46 | 11 | 57 |
| `Other_Public_Infra_CAD` | 1,228 | 103 | 1,331 |
| `Other_Drive_CAD` | 359 | 52 | 411 |
| **Total** | **2,978** | **264** | **3,242** |

### Categorized DXF Rejection Root Causes (`264` Total, 100% Matched Between Python & Rust)
| Category | Count | Exit Code | Interpretation |
|---|---:|---:|---|
| `unsupported_dxf_codepage:NONE` | 147 | 10 | Missing/unknown `$ACADVER` (`DXF-PUNK-FAIL-CLOSED`) or Binary DXF |
| `post_repair_integrity_failed:duplicate_definition:LTYPE` | 84 | 10 | Duplicate case-insensitive `LTYPE` table definitions (fail-closed integrity check) |
| `unsupported_dxf_codepage:UNDEFINED` | 13 | 10 | `$DWGCODEPAGE=UNDEFINED` under legacy codepage profile |
| `stage1_dxf_reject:dxf_insunits_in_header_only` | 6 | 10 | `$INSUNITS` outside `HEADER` section |
| `unsupported_dxf_codepage:ANSI_950` | 4 | 10 | Unsupported CJK codepage (Big5) refused fail-closed |
| `unsupported_dxf_codepage:ANSI_9999` | 2 | 10 | Non-standard codepage declaration |
| `stage1_dxf_reject:dxf_p1_no_utf8_codepage_mismatch` | 2 | 10 | UTF-8 Japanese payload inside legacy codepage DXF |
| `unsupported_dxf_codepage:ANSI_949` | 2 | 10 | Unsupported CJK codepage (Korean) refused fail-closed |
| `unsupported_dxf_codepage:MAC-ROMAN` | 2 | 10 | Unsupported legacy Mac codepage |
| `unsupported_dxf_codepage:DOS850` | 2 | 10 | Unsupported legacy DOS codepage |

*(Non-DXF non-zero totals unchanged: `jww:JWW_BINARY_HAS_WITHHELD_HIDDEN_TEXT = 31` [Exit 11], `p21:stage1_exit_10 = 6` [Exit 10].)*

### Post-Fix Latency & Throughput (3,242 DXFs, 8 Workers)
| Engine | Wall Time (s) | Wall Throughput (files/s) | Median (ms) | p95 (ms) | p99 (ms) | Parity Mismatches |
|---|---:|---:|---:|---:|---:|---:|
| Python (`cad_repair_release.py`) | 4,656.78 | 0.70 | 11,569.6 | 13,311.6 | 15,239.2 | **0** |
| **Rust (`dxf-gate repair-release`)** | **90.04** | **36.01** | **191.5** | **415.2** | **808.0** | **0** |

*(Rust achieved **51.7x** higher wall-clock throughput than Python on the 3,242 DXF corpus with 100.00% verdict/exit-code parity.)*

---

## 4. 100,000-Record Release-Gate Benchmark (Rust `IF` vs `BITMASK_AND_EQ`)

Measured in clean idle state (`records = 100,000`, `rounds = 51`, `open_ready = 54,898`, **`mismatches = 0`** across all 100,000 records):

| Input Order | Evaluator | Median (µs) | p99 (µs) | Throughput (M rec/s) | Speedup (`BITMASK / IF`) |
|---|---|---:|---:|---:|---:|
| `sorted` | Naive `IF` | 174.6 | 309.0 | 572.74 | baseline |
| `sorted` | `BITMASK_AND_EQ` | 325.3 | 526.0 | 307.41 | 0.54x |
| **`shuffled`** | Naive `IF` | 546.4 | 698.4 | 183.02 | baseline |
| **`shuffled`** | **`BITMASK_AND_EQ`** | **365.8** | **530.0** | **273.37** | **1.49x median / 1.32x p99** |

- **Order-Dependence Penalty (`shuffled / sorted`)**:
  - Naive `IF`: **3.13x** median slowdown (`174.6 → 546.4 µs`), **2.26x** p99 slowdown (`309.0 → 698.4 µs`).
  - `BITMASK_AND_EQ`: **1.12x** median (`325.3 → 365.8 µs`), **1.01x** p99 (`526.0 → 530.0 µs`) — effectively order-invariant.

---

## 5. Readiness Status
- **Python ↔ Rust DXF Parity (3,242 real DXFs)**: **0 mismatches (100.00%)**
- **10-Bit Gate Cross-Parity (4,096 states)**: **0 mismatches (100.00%)**
- **Input SHA-256 Invariance**: **100.00% intact**
- **Remote Push Status**: **Not pushed** — awaiting human approval before any GitHub commit or Hugging Face dataset sync.
