# 来歴と監査証跡（和文副本）

> **言語:** [English (正本 / Authoritative)](PROVENANCE_AND_AUDIT_TRAIL.md) | 日本語 (副本 / Companion)

## 設計境界と制限事項の誠実な開示
1. **構造的 CP932 状態機械**: 先行/後続バイト構造を検証するものであり、JIS X 0208 未割当コードポイント表は内蔵していません。
2. **短バイト曖昧性の閾値**: 3バイト CP932 列が単一の正当 UTF-8 文字と一致する偽陽性（例: `0xE3 0x81 0xA1`）を防ぐため、`DXF-P1-CODEPAGE` の UTF-8 誤混入ガードは 1行あたり CJK 2文字以上（`U+3000..=U+9FFF`, `U+FF00..=U+FFEF`）を閾値としています。
3. **座標グループコードの対象範囲**: 厳格有限 `f64` 検証は主要実数範囲（`10..=59`, `140..=149`, `210..=239`）を対象としており、`110..=139`, `460..=469`, `1010..=1059` は次期拡張予定です。
4. **Binary DXF 検証範囲**: 22バイトセンチネル・`SECTION` 開始・`EOF` 終端フレーミングを検証します（内部レコードの深層復号は対象外）。
5. **バイナリ非再配布**: 自治体図面や商用 CAD サンプルのバイナリ本体は一切同梱しません。

## 検証サマリ
- **Rust ビルド・静的検査**: `cargo build --release --locked`（`EXIT=0`）、`cargo clippy --all-targets --locked -- -D warnings`（警告 0 件）、`cargo test --locked`（3/3 passed）。
- **独立検証スイート**: `tests/test_dxf_profile_matrix.py`（25/25 全件 Python/Rust 完全一致、`panic=0`）および `tests/test_dxf_sieve_paths.py`（35/35 複合 SIEVE・修復経路、`panic=0`、Win32 JobObject 孫プロセス回収実証）。
- **シンボルガード・修復スイート**: `tests/test_dxf_symbol_guard_and_repair.py`（CP932 機種依存文字を含む全件 PASS、検証判定の Python/Rust 完全一致、`panic=0`）。修復機能の実装は Rust のみです。
