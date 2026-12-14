# YamRail/Drawing-Validation（和文副本）

> **言語:** [English (正本 / Authoritative)](README.md) | 日本語 (副本 / Companion)  
> **ライセンス:** GNU AGPL-3.0-or-later（[LICENSE](LICENSE) | [NOTICE](NOTICE) | [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) — 法的文書は英文正本のみ）

**YamRail/Drawing-Validation** は、**DXF・JWW・SFC・P21 の CAD 図面を対象とする、入口検疫と形式・幾何検証のスイート**です。入口は 2 つあります。`cad-quarantine`（JWW・SFC・P21 について、読み手に見えるテキストと見えないテキストを決定論的に分離。DXF は後続段で対応）と、`geom-precheck`（形式・幾何の検証。DXF は `MC0.0`〜`AC1032`、1982〜2026 年と Binary DXF が対象）です。いずれもフェイルクローズで、**Rust 単一バイナリ**（`rust/dxf-gate`）と **Python 標準ライブラリ参照版**（`python/`）の両方で実装し、テストスイートで Rust/Python の整合を検証しています。

**範囲。** 本リポジトリは意図的に CAD 図面に限定しています。汎用のテキスト・ログ検疫フレームワークではなく、その役割は BanDog / SIEVE（別プロジェクト）が担います。`gate`、`worker-run`、`calc` は、本スイートの受領書を受ける補助段と隔離ソルバーであり、汎用の検疫ではありません。

## 解決する課題
44年分の DXF 仕様では `AC1021`（AutoCAD 2007）を境に文字コード契約が切り替わります：
- **`AC1009`〜`AC1018` (`DXF-P1-CODEPAGE`)**: レガシーコードページ（日本の官公庁図面では CP932 / `ANSI_932`。R12 出力では `$DWGCODEPAGE` 省略あり）。AI 向けに素朴な UTF-8 変換を行うと AutoCAD の `AUDIT` エラーや印刷ピクセル乖離が発生する可能性があります（実測 `SET_B1` 4図面中、3図面で AUDIT エラー、全 4図面でピクセル乖離を観測）。また、素朴な UTF-8＋LF＋`$INSUNITS` テキスト正規化はロード破棄（`ErrorStatus=53`）を引き起こす可能性があります（実測 `SET_B2` 4/4 図面で観測）。
- **`AC1021`〜`AC1032` (`DXF-P2-UTF8`)**: `$DWGCODEPAGE` の残存に関わらず厳格 UTF-8 が必須。
- **`MC0.0`〜`AC1006` (`DXF-P0-LEGACY-ASCII`)**: 厳格 7-bit ASCII（UTF-8 BOM・`0x80` 以上を拒否）。
- **Binary DXF (`DXF-PBIN-BINARY`)**: 22バイトセンチネル（`AutoCAD Binary DXF\r\n\x1a\x00`）＋`SECTION` 開始・`EOF` 終端フレーミング検証。
- **未知・破損 (`DXF-PUNK-FAIL-CLOSED`)**: 未知の `$ACADVER`（`AC009`, `AC9999` 等）が単独失敗なら `Exit 11 (OUT_OF_SCOPE)`、欠落・破損や複合違反は `Exit 10 (REJECT)`。

## CAD 検疫（`cad-quarantine`、第 1 段: JWW・SFC・P21）
`dxf-gate cad-quarantine <file> [--format auto|jww|sfc|p21] [--json-out PATH] [--text-out PATH]`（Python 版は `python/cad_quarantine.py`）は Gate 1 のコマンドです。終了コードは `0`（構造は妥当。隠れた項目は助言として報告し、拒否はしない）、`10`（不正）、`11`（JWW の版が 700 以外）、`12`（入出力・使用法）、`13`（敵対的な出力パス）。**JWW（版 700）** は全体を解析し、非表示のレイヤグループ・レイヤにある文字を*保留*とします（オフセット・長さ・SHA-256 のみ報告し、本文は出力しない）。それ以外は可視テキストです。**SFC/P21** はコメント層のみ検査します（自由コメントを保留。エンティティ内の注記文字列は抽出しない）。受領書のスキーマは `yamrail.geom_precheck.v1` のままで、任意キー `cad_quarantine` を 1 つ足すだけなので、`dxf-gate gate --geom-receipt` がそのまま受理します。`geom-precheck --kind jww`（署名検査のみ）は変更していません。詳細・限界・CP932 復号の境界は [docs/CAD_QUARANTINE.ja.md](docs/CAD_QUARANTINE.ja.md) を参照してください（英文が正本: [docs/CAD_QUARANTINE.md](docs/CAD_QUARANTINE.md)）。テストは合成ファイルのみを使い、実図面は同梱しません。

## 構造・安全性ガード
- 構造的 CP932 バイト状態機械＋行単位 UTF-8 日本語誤混入ガード（`DXF-P1-CODEPAGE`）。CP932 バイト検査は `$DWGCODEPAGE` が 932/Shift-JIS を宣言した場合のみ実行し、UTF-8 誤混入ガードは `$DWGCODEPAGE` を省略した R12 出力を含む全 `DXF-P1-CODEPAGE` に適用。`$DWGCODEPAGE` の分岐は固定です（「ハードニング」節の表を参照）。省略または空は*未宣言*（受理。CP932 バイト検査は実行せず、シンボル名は CP932 としてデコードし、助言メッセージを出力）。CP932 系の完全一致名（`ANSI_932`・`DOS932`・`CP932`・`MS932`・`WINDOWS-31J`・`SJIS`・`SHIFT_JIS`・`SHIFT-JIS`・`SHIFTJIS`・`X-SJIS`。ASCII の大文字小文字を区別せず、前後の ASCII 空白は無視）は CP932 検査を選択。非 ASCII、または `932`/`SJIS`/`SHIFT`/`JIS` を含むが完全一致しない値は*認識不能*として `DXF-P1-CODEPAGE` で拒否。空でない `$DWGCODEPAGE` の重複も拒否。単独バイト `0xA0` および `0xFD`〜`0xFF` は、Rust・Python の双方で CP932 として拒否します。
- `TABLES` 構造ガード：非 `VPORT` レコード内の不正グループコード `65` を拒否（R2000+ の正当な `VPORT` は免除）し、未閉鎖 `TABLE`/`SECTION` および `EOF` 欠落を検出。
- `$ACADVER` 重複ヘッダ宣言の拒否および奇数行切断の検出。
- 主要座標・実数グループコード（`10..=59`, `140..=149`, `210..=239`）に対する厳格有限 `f64` 検証（`NAN`, `-INF`, MSVC `1.#IND`/`-1.#IND00`/`1.#QNAN0`/`1.#SNAN`/`1.#INF00`, `NAN(IND)`, `1E999` オーバーフローを遮断）。
- CP932/UTF-8 対応シンボルテーブル名ガード（`dxf_valid_symbol_names`）：`BLOCK`/`INSERT`/`TABLES`/`ENTITIES` のシンボル名を解決済みコードページでデコード**した後**に禁止文字および R12 31 バイト長上限を検証し、CP932 マルチバイト後続バイト（`表`=95 5C, `ポ`=83 7C, `ミ`=83 7E, `ソ`=83 5C, `能`=94 5C）の誤検知を防止。
- 決定論的・フェイルクローズなシンボル名無害化修復（CDR: `dxf-gate repair` / `dxf-gate repair-batch`）：全単射・衝突回避リネーム、CP932 文字境界での 31 バイト安全短縮、`BLOCK`/`INSERT`/`TABLES`/`ENTITIES` 一括伝播、修復対象のシンボル名とその参照以外のバイト単位保持（ジオメトリと文字列内容は不変。`$CLAYER`・`$CELTYPE`・`$TEXTSTYLE`・`$DIMSTYLE` などシンボルを参照するヘッダ変数は改名に合わせて書き換え）、修復不能欠陥（NaN/Inf・EOF 欠落・Binary DXF・デコード不能バイト・in-place 上書き）の厳格拒否、および監査可能な `yr.dxf_repair_receipt/1` JSON レシート出力。
- すべての出力パス（`gate --json-out`、`geom-precheck --json-out`、`repair --out` / `--receipt`、`repair-batch --out-dir` / `--receipt`）は、書き込み前に検査します。`worker-run` の `--input` / `--output-json` もワーカー起動前に同様に検査します（出力ファイル自体はワーカーが書き、その後で読み取りとハッシュ計算を行います。`--timeout` は `1..=600`、既存の出力ファイルは `12` で拒否、`--min-mesh-size` 未満のサイズ引数は `11`、`--work-dir` の外に出るワーカーコマンドのトークンは `13`）。`geom-precheck` の入力が読めない場合も同じです。`Exit 13 (SECURITY_VIOLATION)` で拒否するもの: `..` 要素、UNC・ネットワークパス（先頭が `\/` などの混在区切り形式を含む）、NT デバイス・verbatim 名前空間（`\\.\`、`\\?\`、`\??\`）、ドライブ相対パス、既存のシンボリックリンクまたはジャンクション要素。Windows ではさらに、末尾ドット・空白、`:`（代替データストリーム）、`<>"|?*`、制御文字、予約デバイス名（`CON`・`PRN`・`AUX`・`NUL`・`COM0`〜`COM9`・`LPT0`〜`LPT9`・`CONIN$`・`CONOUT$`・`CLOCK$`。拡張子の有無を問わない）を拒否します。
- ファイルはアトミックに書き込みます。出力先ディレクトリに、プロセスと時刻に固有の名前の一時ファイルを排他的に作成（`create_new` / `O_EXCL`、再試行回数に上限あり）し、対象へ置換します（`MoveFileExW` / `rename`）。既存の名前に対して書き込むことはありません。入力・証跡ファイルと同一ファイルである出力（ハードリンク、大文字小文字や区切り文字による別名）は、パス文字列ではなく、ボリュームシリアルとファイルインデックス（Windows）またはデバイスと inode（POSIX）で検出します。
- **拒否時はレシートを書かない場合があるため、呼び出し側は必ず終了コードで判定すること。**同じパスに以前の実行のレシートが残る場合があります。書き込めなかったレシートを黙って無視することはありません。`stderr` とレコードに報告し、それ以外は成功だった実行は `Exit 12` になります。
- `repair` は、対象外バージョンのみが拒否理由なら `11`、その他の拒否入力に `10`、敵対的パスに `13`、I/O エラーに `12` を返します。`repair-batch` は同じ優先順位でファイル別コードの最悪値を返し、入力ディレクトリに `.dxf` が 1 つもない場合は何も書かずに `12` を返し、シンボリックリンクまたはジャンクションの `.dxf` 要素を含むバッチは何も書かずに拒否（`13`）し、Windows では大文字小文字だけが異なる入力名を拒否（`10`）します。
- 3連直列 SIEVE ゲート（`dxf-gate gate`）：単調終了コード優先順位（`13 > 11 > 10 > 12 > 0`）、TOCTOU SHA-256 再照合、秘密文字列の非再出力リダクション、Win32 JobObject による孤児孫プロセス回収。

## ハードニング（v0.2.0、v0.1.0 との差分）
終了コード優先順位 `13 > 11 > 10 > 12 > 0` は全サブコマンド（`gate`・`geom-precheck`・`repair`・`repair-batch`・`worker-run`）で共通であり、検出した全条件のうち最悪のコードを返します。
- **使用法エラーは `Exit 12` であり、`2` ではありません。** 未知・不足の引数、許可集合外の値（`--kind`、`--adapter`）、数値として解釈できない値、未知のフラグ・サブコマンド、フラグ名の省略形、単一値フラグの重複指定は、`stdout` に `yamrail.cli_usage_error.v1` レコード（`violated_rule = "USAGE_ERROR"`）、`stderr` にメッセージを出力します。フラグの値が `-` で始まる場合（単独の `-`、および `--timeout` の後の負の整数を除く）、パスの値が空の場合、文字列値のフラグに孤立サロゲートが含まれる場合も使用法エラーです。繰り返し指定できるのは `--evidence-artifact`・`--forbidden-key`・`--parent-receipt` のみです。`--help` は `0` で終了し、`--version` が `0` で終了するのは最上位の `dxf-gate` のみです（サブコマンドと Python スクリプトでは使用法エラー）。`--timeout` は符号付き ASCII 整数（64 ビット範囲）のみ受け付け、`1..=300` 外は `INVALID_TIMEOUT`、それ以外は使用法エラーです。子コマンドは必ず `--` の後に置きます。`gate` と `geom-precheck` で Rust と Python は同一に動作します。
- 子コマンドのない `gate` も、宣言された証跡の漏洩走査を行います。漏洩は `13`（レシートあり）、それ以外は `12`（`MISSING_CHILD_CMD`）。v0.1.0 の既知の制限 1〜3 は解消済みです。ハードリンクの `--json-out` は検出（`JSON_OUT_COLLISION`、`12`）、敵対的な `--json-out` は `13`（`JSON_OUT_HOSTILE_PATH`）で何も書かず、子コマンド欠落は `2` で終了しなくなりました。Python のレシートにも Rust と同じ `gate_stage`・`verdict`・`violated_rule`・`retryable` を含めます。
- 入口ガード（両実装で順序・規則名が同一）: `--gate-id` / `--source-skill` / `--source-commit` の空白 → `INVALID_ARGUMENT`、`--timeout` が `1..=300` 外 → `INVALID_TIMEOUT`、子コマンド欠落 → `MISSING_CHILD_CMD`、空の子引数または Windows の `.bat`/`.cmd` 子コマンド → `INVALID_CHILD_CMD`（いずれも `12`）。
- 厳格化: Gate 1 レシートは妥当な UTF-8 かつ JSON であること。親レシートの `verdict` が文字列でない、または `exit_code` が整数 `0` でない場合は汚染として扱う。JSON の入れ子は、値を囲むコンテナ 64 個までとし（空配列 65 重の文書は受理、配列 66 重、またはスカラーを 65 重で囲む場合は拒否。両実装で同一）、孤立サロゲートは拒否。漏洩走査の `\u` エスケープは ASCII 16 進数ちょうど 4 桁を要求。64 ビットを超える整数は浮動小数点として読み、重複キーと `NaN`/`Infinity` は拒否。判定語や STEP/STL キーワードの比較は ASCII のみの大文字化・トリムで行い（Unicode 折り畳みなし。`ſ` は `s` と一致しない）ます。
- 資源上限: 入力ファイル 1 GiB、証跡 256 MiB、`gate` / `worker-run` が読むレシートと JSON 文書（`geom-precheck` の JSON 入力、`calc` の入力）は各 16 MiB（メモリ上に展開するため）、子プロセスの標準出力・標準エラーは各 16 MiB（超過時は子を強制終了し `CHILD_OUTPUT_TOO_LARGE`、`12`）。`calc` サブコマンド（`tolerance-stackup`・`machine-sizing`・`margin-check`）は JSON ファイル 1 つを読み、`10`/`11`/`12` を返します。通常ファイルでない入力（ディレクトリ・デバイス・予約名）は即座に `12`（`INPUT_UNREADABLE`）で拒否します。
- 既知の制限: パス検査から書き込みまでの間はロックしません（出力先ディレクトリへの書き込み権限を持つ同時実行のローカル攻撃者は想定外）。同一出力への同時実行は安全です（各書き込みはアトミックで、破損ファイルも一時ファイルの残存もありませんが、最後の書き込みが勝ちます）。予約名と `:` の規則は Windows 以外には適用しません。

| `$DWGCODEPAGE` | プロファイル P1（`AC1009`〜`AC1018`） | シンボル名のデコード |
| :--- | :--- | :--- |
| 省略または空 | 受理。CP932 バイト検査なし。助言「エンコーディング未宣言」 | CP932 |
| CP932 系の完全一致名 | CP932 バイト状態機械を実行 | CP932 |
| その他の ASCII 名（例 `ANSI_1252`） | 受理。CP932 バイト検査なし | 対応するコードページ（対応範囲内） |
| 非 ASCII、または 932/SJIS/SHIFT/JIS を含む不完全一致名 | 拒否（`dxf_p1_dwgcodepage_recognized`） | 該当なし |
| 空でない値の重複 | 拒否（`dxf_no_duplicate_dwgcodepage`） | 該当なし |
| P2（`AC1021` 以降）の任意の値 | 無視（厳格 UTF-8 を適用） | UTF-8 |

## バージョン対応
| 項目 | 識別子 |
| :--- | :--- |
| 論文 07（SXF → Jw_cad → DXF 検疫ゲート）、Jxiv | 投稿番号 7600、改訂 R003 |
| 論文が記述する公開版 | v0.1.0、コミット `41df84087409e99be08d9e2fed0ccecadc3d5cc0` |
| 本リリース | v0.3.0。「ハードニング」の挙動（v0.2.0）と `cad-quarantine`（v0.3.0）は v0.1.0 には含まれません |

パッケージと `--version` の文字列は `0.3.0` です。論文が記述するのは v0.1.0 のみで、v0.1.0 のタグと履歴は変更していません。

「解決する課題」の「4図面中 3図面」「全 4図面」という観測は、本リポジトリに同梱しない自治体図面で行ったものであり、本リポジトリからは再現できません。これらは 2026-12-05 の対測定「Stage 3-R2」（Windows 11 x86_64、AutoCAD 2026 の `accoreconsole.exe` W.74.0.0、`dxf-gate.exe` の SHA-256 `724d9c6ef401a3af34c515e00a4ce5dd8520dee4d36777e77174c1f25c22b2e2`、ある自治体の公式 R12 DXF 4 図面を基礎集合とし、`SET_B1` と `SET_B2` はそこから派生）に由来します。この実行ファイルは本リリースより前のもので、v0.3.0 のビルドではありません。

著者: 大津 岳広（Takehiro Otsu）。

## 前提条件
- **Rust のビルド（`rust/dxf-gate`）。** `cargo` を含む Rust ツールチェーン。`cargo build --release --locked` でビルドします。コミット済みの `rust/dxf-gate/Cargo.lock` を使います。直接依存は `chrono`、`clap`、`encoding_rs`、`serde_json`、`sha2`、および `windows-sys`（Windows のみ）です。
- **Python（`python/`、`tests/`）。** Python 3、標準ライブラリのみ。
- **テストスイート。** Python の 5 スイートはすべて、Rust のリリースバイナリ `rust/dxf-gate/target/release/dxf-gate`（Windows では `dxf-gate.exe`）を呼び出します。先にビルドしてください。
- **入力ファイル。** 図面は同梱していません。DXF、JWW、SFC、P21 は各自で用意してください。`.gitignore` は一般的な CAD の拡張子とビルド出力を除外します。
- **ビルド済みバイナリなし。** 本リポジトリはコンパイル済みの実行ファイルを配布せず、v0.3.0 の実行ファイルの SHA-256 も公表しません。リリースはソースのみです。他の `dxf-gate` ビルドについて記録された SHA-256 は `docs/PROVENANCE_AND_AUDIT_TRAIL.ja.md`（「記録されている dxf-gate 実行ファイル」節）に列挙しています。これらは別個の記録であり、互いに、または v0.3.0 のビルドと同一であるとは述べていません。
- **プラットフォーム。** Windows で試験しています。POSIX は実行していません。

## 制限事項
- **対象形式の範囲。** `cad-quarantine` は JWW の版 700（他の版は `Exit 11`）と、SFC・P21 のコメント層を対象とします（注記文字列は抽出しません）。DXF の隠し文字の検疫は後続段です。`geom-precheck --kind jww` は署名検査のみです。
- **結果の意味。** 保留項目は可視性に関する事実であり、攻撃の判定ではありません。誤隔離率は測っていません。
- **整合。** Rust と Python の整合は、同梱のテスト入力で示したものであり、一般に証明したものではありません。
- **実図面。** JWW 31 件、SFC 5 件、P21 5 件の検体での確認（対応表の主張 C9）はローカルで実行したものです。検体は配布しておらず、本リポジトリから再現することはできません。
- **論文。** 論文 07（Jxiv 7600、R003）が記述するのは v0.1.0 のみです。論文の結果、および別のビルドで測定した数値は、本リリースに関する主張ではありません。
- **SXF 直接読込みの記録。** SXF直接読込みの検証記録は一般公開セットに含めず、問い合わせ・要請があった場合に再配布許諾および使用バイナリ来歴（`f253af7c`）の確認のうえ個別開示します。
- **今回の文書改版で再確認していないもの。** 主張 C9 の件数、論文の PDF、上記で引用した Jxiv 識別子（7600）は、2026-12-14 の改版では再確認していません。
- **対象外。** CAD 形状の作成・修復、技術士等の有資格者判断の代替、ベンダー製セキュリティパッチの代替、汎用のテキスト・ログ検疫（その役割は BanDog / SIEVE が担います）。

## 検証記録（v0.3.0）
| 検査 | 結果 | コミットと環境 |
| :--- | :--- | :--- |
| `cargo test --locked` | 11 件合格（既存 10 件と v0.3.0 で追加した 1 件） | コミット `30897bc` より前の v0.3.0 作業ツリー（2026-12-12 実行）。環境未記録 |
| `test_dxf_profile_matrix.py` / `test_dxf_sieve_paths.py` / `test_dxf_symbol_guard_and_repair.py` / `test_hostile_paths_and_parity.py` | 25 / 35 / PASS 行 42 / 233、全件合格、`PANIC=0` | 上記と同じ実行 |
| `test_cad_quarantine.py` | 44 件合格、`PANIC=0` | 上記と同じ実行 |
| `cad-quarantine` 追加前の基準 | `cargo test` 10 件合格、既存の Python 4 スイートは 25 / 35 / 42 / 233 | 未変更の `main` `8c2594a`、2026-12-12 測定。Windows 11、rustc 1.100.1、Python 3.12.10 |

この文書改版のための再実行（2026-12-14）：タグ `v0.3.0`（`30897bc`）のソースをリポジトリ外の作業領域へ書き出して実行。Windows 11 Pro 10.0.26300、rustc 1.100.1、cargo 1.100.1、Python 3.12.10。`cargo build --release --locked`、`cargo clippy --all-targets --locked -- -D warnings`（警告 0 件）、`cargo test --locked`（11 件合格）が成功し、Python の 5 スイートが合格（25 / 35 / PASS 行 42 / 233 / 44、`PANIC=0`）。

これらの実行のビルド・テスト・静的検査のログは、本リポジトリには含めていません。再現手順は「クイックスタート」のコマンドを、タグ `v0.3.0` のチェックアウトから実行することです。

## 非認可属性の明示（`yr.binding/1`）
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

# JWW / SFC / P21 の CAD 検疫（Rust / Python 参照版）
./target/release/dxf-gate cad-quarantine path/to/drawing.jww --json-out receipt.json --text-out visible.txt
python3 ../../python/cad_quarantine.py path/to/drawing.sfc

# 決定論的シンボル名修復（単一ファイル / バッチ、フェイルクローズ）
./target/release/dxf-gate repair path/to/input.dxf --out path/to/repaired.dxf --receipt path/to/receipt.json
./target/release/dxf-gate repair-batch path/to/in_dir --out-dir path/to/out_dir --receipt path/to/batch_receipt.json

# 独立検証スイートの実行
python3 ../../tests/test_dxf_profile_matrix.py
python3 ../../tests/test_dxf_symbol_guard_and_repair.py
python3 ../../tests/test_dxf_sieve_paths.py
python3 ../../tests/test_cad_quarantine.py            # cad-quarantine: 合成ファイル、Rust/Python パリティ、CP932 境界（リリースバイナリが必要）
python3 ../../tests/test_hostile_paths_and_parity.py   # 敵対的パス・終了コード優先順位・Rust/Python パリティ（リリースバイナリが必要）
```

## ドキュメント
- [CAD 検疫の仕様（英文正本）](docs/CAD_QUARANTINE.md) | [日本語副本](docs/CAD_QUARANTINE.ja.md)
- [主張と証拠の対応表](docs/CLAIMS_EVIDENCE_MAP.md) | [SHA-256 台帳](docs/SHA256SUMS.txt)
- [英日規範用語集 (Bilingual Normative Glossary)](docs/BILINGUAL_NORMATIVE_GLOSSARY.md)
- [来歴・検証記録 (JA)](docs/PROVENANCE_AND_AUDIT_TRAIL.ja.md) | [Provenance and Verification Trail (EN)](docs/PROVENANCE_AND_AUDIT_TRAIL.md)
