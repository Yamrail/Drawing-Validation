# Drawing-Validation — Two-Stage CAD Quarantine, Repair & Release Suite

A defence-only, deterministic, non-destructive two-stage pipeline for CAD drawings (**DXF / JWW / SFC / P21**). Original input files are never modified; repaired or verified outputs are written atomically to a separate directory (`repaired_out/`) with explicit provenance and audit receipts. It contains no attack tooling and no real third-party drawings.

- **Canonical upstream:** [`Yamrail/Drawing-Validation`](https://github.com/Yamrail/Drawing-Validation/commit/6ebc13bde3d1cafa2a26ff8d618f489b4329ae08) at pinned commit `6ebc13bde3d1cafa2a26ff8d618f489b4329ae08` (Release `v0.3.0` / `v0.3.0-docs.1` frozen under `drawing-validation-v0.3.0/`; latest snapshot with Stage 2 post-quarantine repair, 0-mismatch DXF parity, and release gate under `repo_snapshot/`).
- **Language & Governance Policy:** English is the **primary / authoritative** text; Japanese summary follows as **secondary / non-authoritative** (if any discrepancy exists, **English prevails**). **Governance Status**: `verdict: HOLD` | `authority_effect: NONE` | `canonical_effect: NONE` | `human_gate: HUMAN_ONLY` | `atg_theorem_claim: NOT_APPLICABLE` | Open blockers (Ingridge OS / CIEP plane): `BLOCKER-01..04` (`OPEN`). Releasing any `HOLD_MANUAL_REVIEW` (exit `11`) item is strictly **`HUMAN_ONLY`**.
- **License:** GNU AGPL-3.0-or-later (see `LICENSE` and `NOTICE` in the tree).
- **Zero-dependency runtime:** Python 3.11+ standard library only (`python/`); Rust single binary (`rust/dxf-gate/`).

---

## Two-Stage Pipeline (`Inspect/Quarantine -> Repair -> Verified Release`)

1. **Stage 1 — Non-Destructive Ingress Quarantine (`cad-quarantine` / `geom-precheck`)**:
   - Inspects untrusted CAD files (`.dxf`, `.jww`, `.sfc`, `.p21`, `.step`, `.stl`) without executing viewers or macros.
   - Separates visible text from hidden-layer text (JWW v700) and free comments (SFC/P21), reporting withheld content strictly by SHA-256 hash only (`yamrail.geom_precheck.v1`).
2. **Stage 2 — Post-Quarantine Repair, Invariant Verification & Release Handoff (`cad_repair_release.py` & `dxf-gate repair-release`)**:
   - Consumes quarantined inputs non-destructively (verifying `input_sha256` unchanged before and after), writes repaired artifacts atomically to `--out-dir` (`repaired_out/`), re-verifies invariants, and emits `yr.cad_repair_release.v1` receipts (`OPEN_READY` exit `0` vs. `HOLD_MANUAL_REVIEW` exit `11` vs. `REJECT` exit `10`).
   - Python reference: [`repo_snapshot/python/cad_repair_release.py`](repo_snapshot/python/cad_repair_release.py)
   - Rust native gate: [`repo_snapshot/rust/dxf-gate/src/release_gate.rs`](repo_snapshot/rust/dxf-gate/src/release_gate.rs)
   - Automated tests: [`repo_snapshot/tests/test_cad_repair_release.py`](repo_snapshot/tests/test_cad_repair_release.py)
   - Specification & bitmask layout: [`repo_snapshot/docs/CAD_REPAIR_AND_RELEASE.md`](repo_snapshot/docs/CAD_REPAIR_AND_RELEASE.md)

### Format-Specific Guarantees
- **SFC / P21 (`.sfc`, `.p21`)**: Strips free `/* ... */` comments outside `/*SXF ... SXF*/` blocks and string literals, preserves strict CP932 / P21 pure-ASCII encoding, re-runs Stage 1 `cad_quarantine` (`withheld_count == 0`), and enforces entity count & exact `Decimal` numeric sum invariance (`delta == 0.0`).
- **DXF (`.dxf`)**: Enforces Stage 1 version/codepage profile validation (`dxf_profile`), deterministic collision-free symbol-table repair across all 5 DXF sections (`HEADER` / `TABLES` / `BLOCKS` / `ENTITIES` / `OBJECTS`), duplicate-definition integrity verification, UTF-8 / CP932 / `ANSI_1252` profile parity, CRLF/LF preservation, and exact entity/coordinate sum invariance (`delta == 0.0`).
- **JWW (`.jww`, version 700)**: Byte-identical release (`OPEN_READY`, exit `0`) when `withheld_count == 0`; fail-closed hold (`HOLD_MANUAL_REVIEW`, exit `11`) when hidden-layer text is present (no lossy binary mutation; hidden text is never echoed).

---

## Shared-Index Bit Plumbing (10-Bit Deterministic State Table)

> **ATG Theorem Claim**: **`NOT_APPLICABLE`** — this 10-bit `BITMASK_AND_EQ` lookup is a classical branchless state-table implementation, **not** an Arithmetic Tensor Geometry lower-bound theorem proof.

To eliminate fragile multi-branch policy routing, both Python and Rust evaluate all release decisions through a single shared-index bitmask state table (`FORMAT_REQUIRED_MASKS[format_id] = 0x3FF`, 10 deterministic gate bits `0x001..0x200`) and a single bitwise containment check:

```python
(observed_mask & required_mask) == required_mask
```

- Precedence is enforced deterministically: `13 (SECURITY_VIOLATION)` > `12 (ERROR)` > `0 (OPEN_READY)` > `11 (HOLD_MANUAL_REVIEW)` > `10 (REJECT)`.
- **Python + Rust 4,096-State Parity**: Exhaustively cross-checked across all `4 formats x 1,024 states = 4,096` combinations (`13/13` Rust release tests + `10/10` Python tests, 0 mismatches, 0 warnings).
- Reference architecture: [Containing 1B Local SLMs on Commodity Laptops: L3-Resident Bit Plumbing, Vulkan iGPU Offload, and Deterministic Valves (Dev.to)](https://dev.to/yamrail/containing-1b-local-slms-on-commodity-laptops-l3-resident-bit-plumbing-vulkan-igpu-offload-and-368).

---

## Real-World Corpus Replay & 100k Benchmark Evidence

Anonymized aggregate verification across **3,438 real-world CAD files** (511.78 MB across DXF, SFC, P21, JWW — raw drawings are **not** distributed here):

- **3,242 / 3,242 DXF Exact Python ↔ Rust Parity**: **0 mismatches** (`OPEN_READY = 2,978`, `REJECT = 264`; resolved from 248 → 95 → 0).
- **Input SHA-256 Invariance**: **3,438 / 3,438 (100%)** unchanged in Python; **3,242 / 3,242 (100%)** unchanged in Rust.
- **Rust DXF Throughput**: **`90.04 s` / 3,242 DXFs** (`36.01 files/s`, median `191.5 ms`, p99 `808.0 ms`, 8 threads).
- **Full anonymized metrics**: [`repo_snapshot/docs/evidence/REAL_CORPUS_REPLAY_SUMMARY.md`](repo_snapshot/docs/evidence/REAL_CORPUS_REPLAY_SUMMARY.md) and [`repo_snapshot/docs/evidence/replay_aggregates.json`](repo_snapshot/docs/evidence/replay_aggregates.json).

### 100,000-Record Release-Gate Benchmark (Rust, Clean Idle, 51 Rounds, 0 Mismatches)

| Input Order | Evaluator | Median (µs) | p99 (µs) | Throughput (M rec/s) | Speedup (`BITMASK / IF`) |
|---|---|---:|---:|---:|---:|
| `sorted` | Naive `IF` | 174.6 | 309.0 | 572.74 | baseline |
| `sorted` | `BITMASK_AND_EQ` | 325.3 | 526.0 | 307.41 | 0.54x |
| **`shuffled`** | Naive `IF` | 546.4 | 698.4 | 183.02 | baseline |
| **`shuffled`** | **`BITMASK_AND_EQ`** | **365.8** | **530.0** | **273.37** | **1.49x median / 1.32x p99** |

- Order-dependence penalty (`shuffled / sorted`): Naive `IF` degrades **3.13x** (median), while `BITMASK_AND_EQ` remains nearly order-invariant (**1.12x** median, **1.01x** p99).
- **Spillway, UPS & Beyond-p99 Boundary Caveat (Isolated Sandbox Harness — NOT Live Production SLA)**: The `273.37 M rec/s` (`p99 = 530.0 µs`, `N = 51` rounds) figure measures **only the in-memory 10-bit decision micro-gate**; end-to-end CAD file I/O + CP932/Decimal repair completion is bounded by **`36.01 files/s`** (`median = 191.5 ms`, `p99 = 808.0 ms`, `N = 3,242` DXFs). **Micro-gate admission does not equal end-to-end CAD repair completion.** Because CAD I/O + CP932/Decimal repair is **CPU/I/O-bound (`iGPU offload: NOT_APPLICABLE`)**, UPS protection applies strictly via `OVERLOAD_ADVISORY_SIGNAL` (`authority_effect: NONE`) + Little's-Law dynamic `Q_eff` single-node shedding (`0` TTL deaths, `0` DXF/JWW exit-code mismatches, JWW `exit 11` fail-closed preserved, `100%` accounting conservation in R004 replay across `3,438` anonymized profiles at [`Yamrail/ingridge-gen-os@f2c07e2f00ee`](https://github.com/Yamrail/ingridge-gen-os/commit/f2c07e2f00ee3a891b286592982bc808d492380b)).

---

## Quick Start & Verification

```powershell
# Run Stage 2 post-quarantine repair & release (non-destructive)
python repo_snapshot/python/cad_repair_release.py <input_file> --out-dir repaired_out --format auto --json-out repaired_out/receipt.json

# Run Rust tests + Python-Rust 4,096-state & DXF parity verification
cargo test --manifest-path repo_snapshot/rust/dxf-gate/Cargo.toml --release --offline
python -B -m unittest repo_snapshot/tests/test_cad_repair_release.py -v
```

### Snapshot Contents & Integrity
- `drawing-validation-v0.3.0/`: Frozen `v0.3.0-docs.1` release archive (`docs/SHA256SUMS.txt`).
- `repo_snapshot/`: Latest snapshot including Stage 2 repair/release, 0-mismatch DXF parity fixes, tests, sanitized replay evidence, and `repo_snapshot/SHA256SUMS_SNAPSHOT.txt`.
- No prebuilt binaries (`*.exe`, `*.dll`, `*.so`, `*.dylib`, `*.pdb`), model weights (`*.gguf`), or real third-party drawings are distributed here.

## Scope Limits
- **No CAD geometric repair (幾何形状修復は対象外)**: This suite performs **only** non-destructive DXF symbol-table name repair and SFC/P21 free-comment removal; CAD geometry, coordinates, and dimensions are never edited (`Decimal delta == 0.0` strictly enforced).
- JWW version 700 only; JWW files with hidden-layer text fail closed (`HOLD_MANUAL_REVIEW`, exit `11`) rather than undergoing lossy binary editing.
- Out of scope: CAD geometric repair, interactive CAD authoring, replacing a licensed Professional Engineer, or replacing vendor security patches.

---

## 日本語要約（副次・非正本 / Japanese Secondary Summary）

> 本節は英語版の副次的な参考訳です。英日間に齟齬がある場合は**英語（正本）が優先**されます。

- **概要・正本**: DXF / JWW / SFC / P21 図面を対象とした防御専用・決定論的・非破壊 2 段階検疫・修復・リリース判定パイプライン（原本 SHA-256 100% 不変、`repaired_out/` へ原子出力）。正本リポジトリ: `Yamrail/Drawing-Validation` @ `6ebc13bde3d1cafa2a26ff8d618f489b4329ae08`。事前ビルド済みバイナリ（`*.exe`, `*.dll`, `*.so` 等）、モデル重み（`*.gguf`）、および実第三者図面は一切含みません。
- **ガバナンス・権限境界**: `verdict: HOLD` | `authority_effect: NONE` | `canonical_effect: NONE` | `human_gate: HUMAN_ONLY` | `atg_theorem_claim: NOT_APPLICABLE` | 未解決ブロッカー（Ingridge OS / CIEP 層）: `BLOCKER-01..04 (OPEN)`。全自動ゲートは `authority_effect: NONE` であり、`HOLD_MANUAL_REVIEW`（exit `11`）の解除判断は厳格に **`HUMAN_ONLY`** です。
- **ライセンス・境界隔離**: **`GNU AGPL-3.0-or-later`**（R015 でルート `LICENSE` ステージング済み、フロントマター `agpl-3.0`；`Apache-2.0` および `GPL-2.0-or-later` とのクロスリンクなし）。
- **スコープ制限（Scope Limits）**:
  - **CAD 幾何形状修復は対象外（No CAD geometric repair）**: 本スイートが実施するのは非破壊の DXF シンボルテーブル名修復および SFC/P21 フリーコメント除去のみであり、CAD の幾何形状・座標・寸法は一切変更しません（`Decimal delta == 0.0` を厳格強制）。
  - **JWW バージョン制限**: JWW は version 700 のみ対象。隠しレイヤテキストを含む JWW は非可逆バイナリ編集を行わず Fail-Closed（`HOLD_MANUAL_REVIEW`, exit `11`）とします。
  - **対象外事項**: CAD 幾何形状修復、対話型 CAD 編集、有資格技術者（Professional Engineer）の代替、ベンダーセキュリティパッチの代替。
- **性能境界・ATG 非適用**: 10 ビット `BITMASK_AND_EQ` 判定表は古典的な分岐削減テーブル実装であり、**算術テンソル幾何学（ATG）の下界定理証明ではありません（`atg_theorem_claim: NOT_APPLICABLE`）**。マイクロゲート単体速度（`273.37 M rec/s`, `p99 = 530.0 µs`, `N=51`）と実 DXF I/O＋修復完了速度（`36.01 files/s`, `p99 = 808.0 ms`, `N=3,242`）は別指標であり、マイクロゲート通過は E2E 修復完了と同義ではありません。

---

## Author's Engineering Note (EN Primary / JA Secondary)

- **EN**: Why we pushed this benchmark to fracture: This work was built to test where the system actually breaks under harsh, high-stakes burst workloads—not just how fast it looks in the elastic region. All stress-strain and fracture numbers reported here come from an isolated sandbox harness on a modest laptop CPU and are NOT live production SLAs. If this architecture looks useful for your domain, please take the zero-dependency Rust harness, run it on your own hardware (e.g., Xeon/EPYC servers), verify whether the same Elastic -> Yield -> Plastic -> Fail-Closed Fracture characteristics hold in your environment, and use it where it helps.
- **JA**: 破断限界まで計測した理由（参考訳）：本検証は、平時の弾性域での速さを見せるためではなく、厳しい高責任用途の突発負荷において「どこでどう壊れるか」の限界を把握するために行った。ここに示す応力-ひずみ・破断データは隔離サンドボックス環境での実測値であり、本番SLAではない。もし現場の用途に使えそうであれば、ゼロ依存のRust計測ハーネスを自前の計算機（Xeon等）へ持ち込み、同様の「弾性→降伏→塑性→Fail-closed破断」特性が再現するか自前検証のうえ、役立つ範囲で活用してほしい。
