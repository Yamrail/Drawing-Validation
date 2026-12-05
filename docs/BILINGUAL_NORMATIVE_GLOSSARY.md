# Bilingual Normative Glossary (EN Authoritative / JA Companion)

| English Term (Authoritative) | Japanese Term (Companion) | Normative Definition |
| :--- | :--- | :--- |
| Fail-Closed | フェイルクローズ | Any unknown, ambiguous, or structurally malformed input terminates with a non-zero exit code (`10`/`11`/`12`/`13`); never silently falls back to `Exit 0 (ACCEPT)`. |
| Monotonic Exit Precedence | 単調終了コード優先順位 | `13 (SECURITY_VIOLATION) > 11 (OUT_OF_SCOPE) > 10 (REJECT) > 12 (INCONCLUSIVE/HOLD) > 0 (ACCEPT)`. Downstream `ACCEPT` never overrides an upstream gate failure or hold. |
| Non-Authority Boundary (`yr.binding/1`) | 非権限境界 (`yr.binding/1`) | Every receipt asserts `authority_effect="NONE"`, `canonical_effect="NONE"`, `human_gate="NOT_EXECUTED"`, and `external_effect_allowed=false`. |
| Version-Profiled Ingestion Gate | バージョン別プロファイル入口検疫 | Deterministic routing of DXF payloads by `$ACADVER` / binary sentinel into `DXF-PBIN-BINARY`, `DXF-P0-LEGACY-ASCII`, `DXF-P1-CODEPAGE`, `DXF-P2-UTF8`, or `DXF-PUNK-FAIL-CLOSED`. |
| Structural CP932 Validation | 構造的 CP932 検証 | Byte-level lead/trail state-machine validation for CP932 (ASCII + halfwidth katakana + valid 2-byte pairs); does not embed full JIS X 0208 code-point assignment tables. |
| Hostile Output Path | 敵対的出力パス | A repair output or receipt path using `..` traversal, UNC or network form (including a mixed-separator prefix such as `\/host`), the NT device namespace, drive-relative form, or (on Windows) trailing-dot/space or `:` names; refused with `Exit 13` before any write. |
| Pre-Parser Quarantine | 事前パーサ検疫 | Lightweight deterministic validation executed prior to commercial CAD or MLLM ingestion; complementary to (not a substitute for) vendor security patches. |
