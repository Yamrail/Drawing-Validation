# CAD 検疫（`cad-quarantine`、第 1 段）— 和文副本

> **言語:** [English (正本 / Authoritative)](CAD_QUARANTINE.md) | 日本語 (副本 / Companion)。差異がある場合は英文が優先します。

## 目的と非目的
`cad-quarantine` は、**JWW**（Jw_cad バイナリ、版 700）、**SFC**、**P21**（SXF、ISO 10303-21 系）に対する決定論的な Gate 1（入口）コマンドです。読み手に「見えるテキスト」と「見えないテキスト」（非表示レイヤグループ、非表示レイヤ、自由コメント）を分け、見えない側は**ハッシュのみ**で報告します。見えない文字列が、予告なく LLM やレビュー担当者に届くことを防ぎます。CAD ビューアでも、意味検査でも、図面を読むことの代替でもありません。`geom-precheck --kind jww`（署名のみ）は変更していません。

本リポジトリ全体の位置づけは「CAD 図面（DXF / JWW / SFC / P21）専用の入口検疫（`cad-quarantine`）＋形式・幾何検証（`geom-precheck`）スイート」です。汎用テキスト・ログの検疫は BanDog / SIEVE の役割で、本リポジトリの対象外です。

## コマンド
```
dxf-gate cad-quarantine <入力ファイル> [--format auto|jww|sfc|p21] [--json-out PATH] [--text-out PATH]
python python/cad_quarantine.py <入力ファイル> [同じフラグ]
```
`auto` は拡張子（`.jww` `.sfc` `.p21`、大小無視）で判定し、それ以外は終了コード 12（`FORMAT_UNDETERMINED`）です。`--text-out` は可視テキスト（UTF-8、1 項目 1 行）を書き出し、JWW のみ有効です（他は 12、`TEXT_OUT_NOT_APPLICABLE`）。出力パスのガードは他コマンドと同じです（敵対的パス 13、入力との衝突・書込失敗 12、アトミック書込）。

## 終了コード（優先順位 `13 > 11 > 10 > 12 > 0`）
| コード | 意味 |
| :--- | :--- |
| 0 | 構造は妥当。保留項目は助言として報告し、終了コードは 0 のまま。 |
| 10 | 不正または解析不能（署名不一致、切り詰め、未知のクラス・タグ、範囲外のサイズ・添字、件数不一致、レイヤ番号 15 超、CP932 不正、コメント・ブロック・文字列の閉じ忘れ、P21 の非 ASCII）。 |
| 11 | JWW の版が 700 以外（署名の後が不正な版番号の場合を含む）。 |
| 12 | 入力読取不能、未知の拡張子、使用法の誤り、出力の書込失敗。 |
| 13 | 敵対的な出力パス。 |

## 受領書
スキーマ ID は `yamrail.geom_precheck.v1` のまま（`dxf-gate gate --geom-receipt` が受理）。既存キーの意味は不変で、任意キー `cad_quarantine`（`format`、`profile_id`、`jww_version`、`visible_text_count`、`visible_text_sha256`、`withheld_count`、`protected_visible_count`、`withheld[]`、`withheld_truncated`、`withheld_text_echoed`、`advisories`）を追加します。保留項目の本文は出力しません（オフセット・長さ・生バイト列の SHA-256 のみ）。詳細は英文を参照してください。

## ルール
- **JWW（版 700）**: ヘッダと、タグ付きクラスのエンティティ列を末尾まで解析します。対応クラスは `CDataSen/Enko/Ten/Moji/Block/Sunpou/List` で、それ以外はフェイルクローズで拒否します。ヘッダの図形総数、ブロック定義数、各ブロックの宣言メンバ数が列の内容と一致しない場合も拒否します。文字は `CDataMoji` と `CDataSunpou`（寸法）の文字列で、グループ状態が 0 なら `hidden_group`、グループが可視でレイヤ状態が 0 なら `hidden_layer` として**保留**します。保護（protected）は可視のまま件数のみ報告します。順序はファイル順です。
- **SFC / P21（コメント層のみ）**: `ISO-10303-21;` で始まり、CP932 として妥当（P21 は ASCII のみ）であること。`/*SXF … SXF*/` ブロックは丸ごと読み飛ばし、文字列（`'…'`）の外にある他の `/* … */` は自由コメントとして保留します。閉じ忘れは拒否します。エンティティ内の注記文字列は**抽出しません**。

## CP932 の境界（Python と `encoding_rs`）
Rust は `encoding_rs`（WHATWG Shift_JIS）、Python は `cp932` で復号します。単一バイト `0xA0` と `0xFD`〜`0xFF` は Python の `cp932` が私用領域 U+F8F0〜U+F8F3 に割り当てるため、DV は両言語で拒否します。`tests/vectors/cp932_decode_vectors.txt`（全単一バイトと全先行/後続バイト対、11,476 行）を Python 側テストと `cargo test cp932_boundary` の双方が参照し、受理/拒否と符号位置が一致することを確認しています。

## 限界
1. JWW は版 700 のみ（他の版は終了コード 11、解析しない）。
2. 第 1 段は SFC/P21 の注記文字列と DXF の隠し文字を扱わない（DXF は後続段）。
3. 保留は攻撃の検出結果ではありません。実図面には正当な非表示文字もあり、方針は「拒否せず報告」です。誤隔離率は測っていません。
4. パーサは公開された形式の説明から実装し、リポジトリ外の実 JWW 31 件で、テストオラクルとして使った独立ライブラリと照合しました（そのコードは本リポジトリに含まれません）。実図面は同梱せず、リポジトリのテストは合成ファイルのみです。
