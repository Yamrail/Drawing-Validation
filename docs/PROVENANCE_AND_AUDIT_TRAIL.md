# Provenance & Audit Trail

> **Language:** English (Authoritative) | [日本語 (Companion)](PROVENANCE_AND_AUDIT_TRAIL.ja.md)

## Design Boundaries & Honest Limitations
1. **Structural CP932 State Machine:** Validates CP932 lead/trail byte sequences without embedding full JIS X 0208 assignment tables; unassigned/user-defined lead+trail pairs are structurally accepted.
2. **Short 2–3 Byte Ambiguity Threshold:** To avoid false positives on short CP932 sequences that also form a valid single UTF-8 CJK character (e.g., `0xE3 0x81 0xA1`), the `DXF-P1-CODEPAGE` UTF-8 mis-encoding guard triggers when a valid-UTF-8 value line contains `>= 2` CJK characters (`U+3000..=U+9FFF`, `U+FF00..=U+FFEF`).
3. **Coordinate Group-Code Coverage:** Strict finite `f64` validation currently covers primary coordinate/real ranges (`10..=59`, `140..=149`, `210..=239`); secondary real ranges (`110..=139`, `460..=469`, `1010..=1059`) are scheduled for a future revision.
4. **Binary DXF Scope:** `DXF-PBIN-BINARY` checks the 22-byte sentinel, binary `SECTION` prefix, and trailing `EOF` record; interior binary record parsing is out of scope.
5. **No Binary Redistribution:** No third-party municipal CAD drawings or proprietary AutoCAD sample exports are bundled in this repository.

## Verification Summary
- **Rust Build & Lint:** `cargo build --release --locked` (`EXIT=0`), `cargo clippy --all-targets --locked -- -D warnings` (`0` warnings), `cargo test --locked` (`3/3` passed).
- **Standalone Matrix & 3-Stage SIEVE Path Suites:** `tests/test_dxf_profile_matrix.py` (`25/25` synthetic full-era + adversarial cases, 100% Python/Rust parity, `panic=0`) and `tests/test_dxf_sieve_paths.py` (`35/35` compound 3-stage SIEVE and repair path cases, Win32 JobObject grandchild `alive=False`, `panic=0`).
- **Symbol Guard & Repair Suite:** `tests/test_dxf_symbol_guard_and_repair.py` (all cases passed, including CP932 vendor-specific characters; 100% Python/Rust validation parity, `panic=0`). Repair itself is implemented in Rust only.
