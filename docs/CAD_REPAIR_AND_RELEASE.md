# Post-Quarantine CAD Repair & Open-Ready Release (`cad_repair_release.py`)

## Audit Summary (Inspect/Quarantine -> Repair -> Open/Release)

`Drawing-Validation` implements a deterministic two-stage pipeline:
- **Stage 1 (Non-Destructive Ingress Quarantine)**: `geom-precheck` (DXF/STEP/STL/JWW) and `cad-quarantine` (JWW v700 hidden-layer text withholding + SFC/P21 free-comment withholding, strict CP932 boundary).
- **Stage 2 (Post-Quarantine Repair & Verified Release)**: `python/cad_repair_release.py` (alongside Rust `rust/dxf-gate/src/dxf_repair.rs`) writes repaired artifacts strictly into a separate `--out-dir` (`repaired_out/`) with `yr.cad_repair_release.v1` provenance receipts while keeping original input files byte-for-byte untouched.

### Format-Specific Guarantees
- **SFC / P21 (`.sfc`, `.p21`)**: Strips free `/* ... */` comments outside `/*SXF ... SXF*/` blocks and string literals, preserves strict CP932/ASCII encoding, re-runs Stage 1 `cad_quarantine` (`withheld_count == 0`), and verifies entity count & exact `Decimal` numeric sum invariance (`delta == 0.0`).
- **DXF (`.dxf`)**: Deterministic collision-free symbol-table name repair preserving UTF-8/CP932 encoding, CRLF/LF line endings, geometry entity counts, and exact `Decimal` coordinate/dimension sum invariance (`delta == 0.0`).
- **JWW (`.jww`, v700)**: Byte-identical release (`OPEN_READY`, exit `0`) when `withheld_count == 0`; fail-closed hold (`HOLD_MANUAL_REVIEW`, exit `11`) when hidden-layer text exists (zero lossy binary mutation, hidden text never echoed).

## Shared-Index Bit Plumbing Layout

Release decisions and exit codes are computed via a single shared-index bitmask table (`FORMAT_REQUIRED_MASKS[format_id]`) and a single bitwise containment check `(observed_mask & required_mask) == required_mask` (classical 10-bit shared-index bitmask plumbing; `atg_theorem_claim: NOT_APPLICABLE`):

| Bit | Mask | Name | Invariant |
|---:|---|---|---|
| 0 | `0x001` | `BIT_FORMAT_VALID` | Supported CAD format (`0=DXF, 1=SFC, 2=P21, 3=JWW`) |
| 1 | `0x002` | `BIT_PATH_SAFE` | Output and receipt paths pass `hostile_reason()` check |
| 2 | `0x004` | `BIT_ALIAS_FREE` | Output and receipt paths do not alias input file |
| 3 | `0x008` | `BIT_INPUT_READABLE` | Input readable within `MAX_INPUT_BYTES` cap |
| 4 | `0x010` | `BIT_STAGE1_CLEAN` | Stage 1 structural/quarantine parse passed |
| 5 | `0x020` | `BIT_CDR_APPLIED` | Repair/CDR or verified passthrough completed |
| 6 | `0x040` | `BIT_WITHHELD_ZERO` | Post-repair withheld hidden/comment items == 0 |
| 7 | `0x080` | `BIT_DECIMAL_INVARIANT` | Entity count and exact `Decimal` sum delta == `0.0` |
| 8 | `0x100` | `BIT_ENCODING_STRICT` | Strict UTF-8 / CP932 / P21-ASCII encoding valid |
| 9 | `0x200` | `BIT_INPUT_SHA256_INTACT` | Original input SHA-256 unchanged before/after |

- `FORMAT_REQUIRED_MASKS = (0x3FF, 0x3FF, 0x3FF, 0x3FF)` across `(DXF, SFC, P21, JWW)`.
- Precedence: `13 (SECURITY_VIOLATION)` > `12 (ERROR)` > `0 (OPEN_READY)` > `11 (HOLD_MANUAL_REVIEW)` > `10 (REJECT)`.
- **Python + Rust 4,096-state Parity**: Implemented identically in `python/cad_repair_release.py` and `rust/dxf-gate/src/release_gate.rs` (pure `std`, fixed-point `1e9` lossless decimal sum), verified with 0 mismatches across all `4 x 1,024 = 4,096` states via `dxf-gate release-gate-eval --dump-matrix` and `tests/test_cad_repair_release.py` (`13/13` Rust tests + `7/7` Python tests).

## Usage

```powershell
# Python Stage 2 repair & release
python python/cad_repair_release.py <input_file> --out-dir repaired_out --format auto --json-out repaired_out/receipt.json

# Rust native Stage 2 DXF repair-release & 4,096-state matrix dump
dxf-gate repair-release <input.dxf> --out-dir repaired_out --json-out repaired_out/receipt.json
dxf-gate release-gate-eval --dump-matrix

# Automated tests (Rust + Python 4,096-state cross-parity)
cargo test --manifest-path rust/dxf-gate/Cargo.toml --release --offline
python -m unittest tests/test_cad_repair_release.py -v
```
