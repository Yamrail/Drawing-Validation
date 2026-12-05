# YamRail/Drawing-Validation（和文副本）

> **言語:** [English (正本 / Authoritative)](README.md) | 日本語 (副本 / Companion)  
> **ライセンス:** GNU AGPL-3.0-or-later（[LICENSE](LICENSE) | [NOTICE](NOTICE) | [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) — 法的文書は英文正本のみ）

**YamRail/Drawing-Validation** は、1982年〜2026年の AutoCAD DXF 全世代（`MC0.0`〜`AC1032` および Binary DXF）を対象とした決定論的・フェイルクローズ事前検疫ゲートです。**Rust 単一バイナリ**（`rust/dxf-gate`）および **Python 標準ライブラリ参照版**（`python/`）の双方で実装され、25件の検証マトリクスにおいて 100% 同一の判定パリティを実証しています。

## 解決する課題
44年分の DXF 仕様では `AC1021`（AutoCAD 2007）を境に文字コード契約が切り替わります：
- **`AC1009`〜`AC1018` (`DXF-P1-CODEPAGE`)**: レガシーコードページ（日本の官公庁図面では CP932 / `ANSI_932`。R12 出力では `$DWGCODEPAGE` 省略あり）。AI 向けに素朴な UTF-8 変換を行うと AutoCAD の `AUDIT` エラーや印刷ピクセル乖離が発生する可能性があります（実測 `SET_B1` 4図面中、3図面で AUDIT エラー、全 4図面でピクセル乖離を観測）。また、素朴な UTF-8＋LF＋`$INSUNITS` テキスト正規化はロード破棄（`ErrorStatus=53`）を引き起こす可能性があります（実測 `SET_B2` 4/4 図面で観測）。
- **`AC1021`〜`AC1032` (`DXF-P2-UTF8`)**: `$DWGCODEPAGE` の残存に関わらず厳格 UTF-8 が必須。
- **`MC0.0`〜`AC1006` (`DXF-P0-LEGACY-ASCII`)**: 厳格 7-bit ASCII（UTF-8 BOM・`0x80` 以上を拒否）。
- **Binary DXF (`DXF-PBIN-BINARY`)**: 22バイトセンチネル（`AutoCAD Binary DXF\r\n\x1a\x00`）＋`SECTION` 開始・`EOF` 終端フレーミング検証。
- **未知・破損 (`DXF-PUNK-FAIL-CLOSED`)**: 未知の `$ACADVER`（`AC009`, `AC9999` 等）が単独失敗なら `Exit 11 (OUT_OF_SCOPE)`、欠落・破損や複合違反は `Exit 10 (REJECT)`。

## 構造・安全性ガード
- 構造的 CP932 バイト状態機械＋行単位 UTF-8 日本語誤混入ガード（`DXF-P1-CODEPAGE`）。CP932 バイト検査は `$DWGCODEPAGE` が 932/Shift-JIS を宣言した場合のみ実行し、UTF-8 誤混入ガードは `$DWGCODEPAGE` を省略した R12 出力を含む全 `DXF-P1-CODEPAGE` に適用。
- `TABLES` 構造ガード：非 `VPORT` レコード内の不正グループコード `65` を拒否（R2000+ の正当な `VPORT` は免除）し、未閉鎖 `TABLE`/`SECTION` および `EOF` 欠落を検出。
- `$ACADVER` 重複ヘッダ宣言の拒否および奇数行切断の検出。
- 主要座標・実数グループコード（`10..=59`, `140..=149`, `210..=239`）に対する厳格有限 `f64` 検証（`NAN`, `-INF`, MSVC `1.#IND`/`-1.#IND00`/`1.#QNAN0`/`1.#SNAN`/`1.#INF00`, `NAN(IND)`, `1E999` オーバーフローを遮断）。
- CP932/UTF-8 対応シンボルテーブル名ガード（`dxf_valid_symbol_names`）：`BLOCK`/`INSERT`/`TABLES`/`ENTITIES` のシンボル名を解決済みコードページでデコード**した後**に禁止文字および R12 31 バイト長上限を検証し、CP932 マルチバイト後続バイト（`表`=95 5C, `ポ`=83 7C, `ミ`=83 7E, `ソ`=83 5C, `能`=94 5C）の誤検知を防止。
- 決定論的・フェイルクローズなシンボル名無害化修復（CDR: `dxf-gate repair` / `dxf-gate repair-batch`）：全単射・衝突回避リネーム、CP932 文字境界での 31 バイト安全短縮、`BLOCK`/`INSERT`/`TABLES`/`ENTITIES` 一括伝播、修復対象のシンボル名とその参照以外のバイト単位保持（ジオメトリと文字列内容は不変。`$CLAYER`・`$CELTYPE`・`$TEXTSTYLE`・`$DIMSTYLE` などシンボルを参照するヘッダ変数は改名に合わせて書き換え）、修復不能欠陥（NaN/Inf・EOF 欠落・Binary DXF・デコード不能バイト・in-place 上書き）の厳格拒否、および監査可能な `yr.dxf_repair_receipt/1` JSON レシート出力。
- `repair` / `repair-batch` は、敵対的な出力先・レシートパス（`..` トラバーサル、UNC・ネットワークパス（先頭が `\/` などの混在区切り形式を含む）、NT デバイス名前空間、ドライブ相対、Windows では末尾ドット・空白や `:` を含む名前）を、書き込み前に `Exit 13 (SECURITY_VIOLATION)` で拒否します。
- **拒否時はレシートを書かない場合があるため、呼び出し側は必ず終了コードで判定すること。**同じパスに以前の実行のレシートが残る場合があります。
- 修復の制限事項: 下記の終了コード優先順位は `gate` の仕様です。`repair` は拒否した入力（対象外バージョンを含む）に `10`、I/O エラーに `12` を返し、`repair-batch` はファイル単位の失敗を `10` にまとめます。出力パス中のジャンクションとシンボリックリンクは追従します。
- 3連直列 SIEVE ゲート（`dxf-gate gate`）：単調終了コード優先順位（`13 > 11 > 10 > 12 > 0`）、TOCTOU SHA-256 再照合、秘密文字列の非再出力リダクション、Win32 JobObject による孤児孫プロセス回収。

## 非権限境界（`yr.binding/1`）
本ツールは CAD オーサリングツールではなく、技術士・建築士等の有資格者判断の代替でもなく、ベンダー製 CAD のセキュリティパッチの代替でもありません（既知 CVE は事前衛生の動機付けとして言及するのみであり、特定のネイティブ C++ パーサ脆弱性の遮断は主張しません）。すべての JSON レシートは `authority_effect="NONE"`・`canonical_effect="NONE"`・`human_gate="NOT_EXECUTED"`・`external_effect_allowed=false` を強制します。

## クイックスタート
```bash
# 独立 Rust CLI のビルド（直接依存はパーミッシブライセンスのみ）
cd rust/dxf-gate
cargo build --release --locked
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked

# DXF 検疫実行（Rust 単一バイナリ / Python 参照版）
./target/release/dxf-gate geom-precheck path/to/drawing.dxf
python3 ../../python/geom_precheck.py path/to/drawing.dxf

# 決定論的シンボル名修復（単一ファイル / バッチ、フェイルクローズ）
./target/release/dxf-gate repair path/to/input.dxf --out path/to/repaired.dxf --receipt path/to/receipt.json
./target/release/dxf-gate repair-batch path/to/in_dir --out-dir path/to/out_dir --receipt path/to/batch_receipt.json

# 独立検証スイートの実行
python3 ../../tests/test_dxf_profile_matrix.py
python3 ../../tests/test_dxf_symbol_guard_and_repair.py
python3 ../../tests/test_dxf_sieve_paths.py
```

## ドキュメント
- [英日規範用語集 (Bilingual Normative Glossary)](docs/BILINGUAL_NORMATIVE_GLOSSARY.md)
- [来歴と監査証跡 (JA)](docs/PROVENANCE_AND_AUDIT_TRAIL.ja.md) | [Provenance & Audit Trail (EN)](docs/PROVENANCE_AND_AUDIT_TRAIL.md)
