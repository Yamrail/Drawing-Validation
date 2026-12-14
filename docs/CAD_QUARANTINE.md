# CAD Quarantine (`cad-quarantine`, stage 1)

> **Language:** English (Authoritative). A Japanese companion is in [CAD_QUARANTINE.ja.md](CAD_QUARANTINE.ja.md).
> Implementations: Rust `rust/dxf-gate/src/cad_quarantine.rs` (`dxf-gate cad-quarantine`) and Python `python/cad_quarantine.py`. They must emit identical receipts apart from `time_anchor`.

## Purpose and non-goals
`cad-quarantine` is a deterministic Gate 1 (Ingress) command for **JWW** (Jw_cad binary, version 700), **SFC** and **P21** (SXF, ISO 10303-21 family). It separates text a reader can see from text a reader cannot see (hidden layer groups, hidden layers, free comments), and reports the hidden part by hash only, so that the hidden part never reaches an LLM or a reviewer unannounced.

It is not a CAD viewer, not a semantic checker, and not a substitute for reading the drawing. `geom-precheck --kind jww` (signature check only) is unchanged.

## Command
```
dxf-gate cad-quarantine <input_file> [--format auto|jww|sfc|p21] [--json-out PATH] [--text-out PATH]
python python/cad_quarantine.py <input_file> [same flags]
```
`--format auto` uses the extension (`.jww`, `.sfc`, `.p21`); any other extension is `Exit 12` (`FORMAT_UNDETERMINED`). `geom-precheck --kind auto` is not changed. `--text-out` writes the visible text (UTF-8, one item per line, `\n`; CR and LF inside an item become a space) and is valid only for JWW (otherwise `Exit 12`, `TEXT_OUT_NOT_APPLICABLE`). Both output paths use the same guards as every other command: hostile path `Exit 13`, collision with the input or write failure `Exit 12`, atomic writes.

## Exit codes (precedence `13 > 11 > 10 > 12 > 0`)
| Code | Meaning here |
| :--- | :--- |
| 0 | Structurally valid. Withheld items are advisories: they are reported and the run is still `0`. |
| 10 | Malformed or not parseable (bad signature, truncation, unknown class or tag, size or index outside the file, member-count mismatch, layer index > 15, invalid CP932, unterminated comment, block or string; P21 with a non-ASCII byte). |
| 11 | JWW version other than 700 (including a signature followed by a garbage version). |
| 12 | Unreadable input, unknown extension, usage error, receipt or text output could not be written. |
| 13 | Hostile output path. |

## Receipt
Schema `yamrail.geom_precheck.v1` (unchanged id, so `dxf-gate gate --geom-receipt` accepts it; `tests/test_cad_quarantine.py` checks this). Existing keys keep their meaning. One optional key is added, `cad_quarantine`:

| Key | Meaning |
| :--- | :--- |
| `format`, `profile_id` | `jww`/`CAD-JWW-V700`, `sfc`/`CAD-SXF-SFC`, `p21`/`CAD-SXF-P21` |
| `jww_version` | version number read from the file (JWW), else `null` |
| `visible_text_count`, `visible_text_sha256` | JWW only (else `null`). The hash is SHA-256 over every visible line followed by `\n` (UTF-8). |
| `withheld_count` | number of withheld items (0 when the run did not pass) |
| `protected_visible_count` | visible JWW items on a protected group or layer (reported, not withheld) |
| `withheld[]` | up to 10,000 entries: `ordinal`, `offset` (byte), `source` (`moji`, `dimension`, `comment`), `reasons`, `text_bytes`, `text_sha256` (raw bytes). The text itself is never echoed. |
| `withheld_truncated`, `withheld_text_echoed`, `advisories` | list truncation flag, always `false` for echo, human-readable limits |

Checks (`checks[].name`): `non_empty_file`; JWW `jww_signature`, `jww_version_supported`, `jww_structure_closed`, `jww_text_cp932_valid`; SFC/P21 `sxf_header_signature`, `p21_ascii_only`, `sxf_cp932_valid_bytes`, `sxf_comments_terminated`. Rules: `GATE_1_QUARANTINE_REJECT` (10), `GATE_1_CAD_UNSUPPORTED_VERSION` (11), `INPUT_UNREADABLE`, `FORMAT_UNDETERMINED`, `TEXT_OUT_*`, `JSON_OUT_*` (12/13).

## JWW rules (version 700)
The file is parsed completely: header, then the tagged-class entity stream, to the end of the file. The stream is one pass in file order (top-level entities first, then block definitions). Classes handled: `CDataSen`, `CDataEnko`, `CDataTen`, `CDataMoji`, `CDataBlock`, `CDataSunpou`, `CDataList`; any other class is a rejection (fail-closed, no skipping). Fields are little-endian. A CString is a 1-byte length (0 means empty, `0xFF` means a 2-byte length follows). Every length is checked against the remaining bytes; every read is checked.

Text items are `CDataMoji` and the text inside `CDataSunpou` (a dimension). An item is **withheld** when its layer group state is 0 (`hidden_group`), or, if the group is visible, when its layer state is 0 (`hidden_layer`). A protected group or layer is reported (`protected_visible_count`) but the item stays visible. Visibility uses the entity's own layer group and layer (for a dimension, the dimension's own). Order is file order, not reading order. The header's top-level entity count, the block-definition count and every block's declared member count must match what the stream contains (a file cut at an entity boundary is rejected); entities written after a block's declared members are indistinguishable from ordinary entities and are accepted. Texts are decoded with DV's strict CP932 decoder; an undecodable text rejects the file.

Not covered: text outside these classes (for example images), layer names, block-reference expansion (a block definition's texts are listed like any other text), and anything in an unsupported version.

## SFC / P21 rules (comment layer only)
The file must start with `ISO-10303-21;`, be valid CP932 (DV's structural validator; this also rejects NUL and most control bytes), and, for P21, be pure ASCII. A scanner then walks the bytes: a `/*SXF ... SXF*/` block is skipped as a whole; any other `/* ... */` outside a single-quoted string is a **free comment** and is withheld; an unterminated comment, SXF block or string is a rejection. Annotation strings inside the SXF entities are **not** extracted: this stage does not make SFC/P21 text visible to a reviewer, it only finds comments that carry content outside the entities.

## CP932 decoding and the Python / `encoding_rs` boundary
Rust decodes with `encoding_rs` (WHATWG Shift_JIS), Python with the `cp932` codec. They differ on a few bytes, so DV uses one acceptance rule in both: the single bytes `0xA0` and `0xFD`–`0xFF` are rejected (Python's `cp932` codec maps them to the private-use code points U+F8F0–U+F8F3), and every other single byte and every lead/trail pair is decoded by the respective codec. `tests/vectors/cp932_decode_vectors.txt` lists, for every single byte and every lead/trail pair, the code point or `REJECT`; `tests/test_cad_quarantine.py` checks the Python side against the file and `cargo test cp932_boundary` checks the Rust side against the same file.

## Limits and out-of-scope items
1. JWW version 700 only. Other versions are `Exit 11`, not parsed.
2. Stage 1 does not extract SFC/P21 annotation text or DXF hidden text (DXF quarantine is a later stage).
3. A withheld item is not an attack finding. Real drawings legitimately carry off-extent or hidden text; the policy is to report, not to reject. The false-isolation rate has not been measured.
4. The parser was written from public format descriptions and checked on 31 real JWW files outside this repository against an independent library used only as a test oracle (no code from it is in this repository). Those drawings are not distributed here; the repository tests use synthetic files.
5. Memory: the input is read whole (cap 1 GiB, as for every command); item lists are bounded by the file size.
