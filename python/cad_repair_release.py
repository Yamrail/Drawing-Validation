#!/usr/bin/env python3
"""CAD_REPAIR_RELEASE_V1 - Post-quarantine non-destructive CAD repair & open-ready release stage.

Zero external dependencies (Python 3.11+ standard library only).

Architecture:
  Stage 1 (Inspect/Quarantine) -> Stage 2 (Non-Destructive Repair) -> Shared-Index Bit Plumbing Gate -> Release

Shared-Index Bit Plumbing:
  All deterministic gate outcomes are packed into a single 10-bit `observed_mask` and evaluated
  against a per-format `FORMAT_REQUIRED_MASKS[format_id]` table via a single bitwise containment
  check: `(observed_mask & required_mask) == required_mask`.

Exit codes (precedence 13 > 12 > 11 > 10 > 0):
  0  OPEN_READY (repaired/verified artifact written to --out-dir)
  10 REJECT (malformed / unparseable input or post-repair verification failure)
  11 HOLD_MANUAL_REVIEW (out-of-scope version or JWW binary with withheld hidden text)
  12 ERROR (unreadable input, path collision, usage or write error)
  13 SECURITY_VIOLATION (hostile output path)
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

try:
    from cad_quarantine import quarantine as run_stage1_quarantine
    from dxf_profile import (
        _check_symbol_name_bytes,
        _classify_dwgcodepage,
        _decode_symbol_bytes,
        _is_r12_strict_symbol_rules,
        _resolve_symbol_codepage,
        _validate_cp932_bytes,
        validate_dxf_by_version_profile,
    )
    from pathguard import (
        MAX_INPUT_BYTES,
        ReadError,
        hostile_reason,
        paths_alias,
        read_capped,
        write_atomic,
    )
    from yr_common import UsageErrorParser, nonempty_path
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from cad_quarantine import quarantine as run_stage1_quarantine
    from dxf_profile import (
        _check_symbol_name_bytes,
        _classify_dwgcodepage,
        _decode_symbol_bytes,
        _is_r12_strict_symbol_rules,
        _resolve_symbol_codepage,
        _validate_cp932_bytes,
        validate_dxf_by_version_profile,
    )
    from pathguard import (
        MAX_INPUT_BYTES,
        ReadError,
        hostile_reason,
        paths_alias,
        read_capped,
        write_atomic,
    )
    from yr_common import UsageErrorParser, nonempty_path

SCHEMA = "yr.cad_repair_release.v1"
VALID_FORMATS = ("auto", "dxf", "sfc", "p21", "jww")

# =========================================================================
# Shared-Index Bit Plumbing Table (format_id -> required gate bitmask)
# =========================================================================
FMT_DXF = 0
FMT_SFC = 1
FMT_P21 = 2
FMT_JWW = 3
FMT_UNKNOWN = -1

FORMAT_TO_ID: dict[str, int] = {
    "dxf": FMT_DXF,
    "sfc": FMT_SFC,
    "p21": FMT_P21,
    "jww": FMT_JWW,
}

# Explicit deterministic gate bit positions (10-bit state vector)
BIT_FORMAT_VALID        = 1 << 0  # 0x001: Recognized supported CAD format
BIT_PATH_SAFE           = 1 << 1  # 0x002: Output paths pass hostile_reason() check
BIT_ALIAS_FREE          = 1 << 2  # 0x004: No output/receipt aliases input file
BIT_INPUT_READABLE      = 1 << 3  # 0x008: Input file readable within MAX_INPUT_BYTES
BIT_STAGE1_CLEAN        = 1 << 4  # 0x010: Stage 1 structural/quarantine parse passed
BIT_CDR_APPLIED         = 1 << 5  # 0x020: Repair/CDR (or verified passthrough) completed
BIT_WITHHELD_ZERO       = 1 << 6  # 0x040: Post-repair withheld hidden/comment items == 0
BIT_DECIMAL_INVARIANT   = 1 << 7  # 0x080: Entity count & exact Decimal numeric sum delta == 0.0
BIT_ENCODING_STRICT     = 1 << 8  # 0x100: Strict UTF-8 / CP932 / P21-ASCII encoding valid
BIT_INPUT_SHA256_INTACT = 1 << 9  # 0x200: Original input SHA-256 unchanged before/after

IO_PREREQ_MASK = BIT_FORMAT_VALID | BIT_ALIAS_FREE | BIT_INPUT_READABLE
COMMON_RELEASE_MASK = (
    BIT_FORMAT_VALID
    | BIT_PATH_SAFE
    | BIT_ALIAS_FREE
    | BIT_INPUT_READABLE
    | BIT_STAGE1_CLEAN
    | BIT_CDR_APPLIED
    | BIT_WITHHELD_ZERO
    | BIT_DECIMAL_INVARIANT
    | BIT_ENCODING_STRICT
    | BIT_INPUT_SHA256_INTACT
)

# Shared-index required masks indexed by format_id (0=DXF, 1=SFC, 2=P21, 3=JWW)
FORMAT_REQUIRED_MASKS: tuple[int, ...] = (
    COMMON_RELEASE_MASK,  # FMT_DXF: symbol CDR + encoding + Decimal geom/dim sum + intact input
    COMMON_RELEASE_MASK,  # FMT_SFC: free-comment CDR + post-repair withheld==0 + Decimal sum
    COMMON_RELEASE_MASK,  # FMT_P21: free-comment CDR + pure ASCII + withheld==0 + Decimal sum
    COMMON_RELEASE_MASK,  # FMT_JWW: v700 clean + withheld==0 byte-identical release
)

# JWW fail-closed hold mask: valid JWW v700 with withheld hidden text (>0) -> Exit 11
JWW_HOLD_BASE_MASK = (
    BIT_FORMAT_VALID
    | BIT_PATH_SAFE
    | BIT_ALIAS_FREE
    | BIT_INPUT_READABLE
    | BIT_STAGE1_CLEAN
    | BIT_ENCODING_STRICT
    | BIT_INPUT_SHA256_INTACT
)


def evaluate_release_gate(
    format_id: int,
    observed_mask: int,
    *,
    stage1_out_of_scope: bool = False,
) -> tuple[int, str, int]:
    """Single shared-index bitwise containment evaluator.

    Returns `(exit_code, release_status, required_mask)` with deterministic precedence:
      13 (SECURITY_VIOLATION) > 12 (ERROR) > 0 (OPEN_READY) > 11 (HOLD_MANUAL_REVIEW) > 10 (REJECT).
    """
    required_mask = (
        FORMAT_REQUIRED_MASKS[format_id]
        if 0 <= format_id < len(FORMAT_REQUIRED_MASKS)
        else COMMON_RELEASE_MASK
    )

    if (observed_mask & BIT_PATH_SAFE) == 0:
        return 13, "SECURITY_VIOLATION", required_mask

    if (observed_mask & IO_PREREQ_MASK) != IO_PREREQ_MASK or not (0 <= format_id < len(FORMAT_REQUIRED_MASKS)):
        return 12, "ERROR", required_mask

    # Primary single bitwise containment check
    if (observed_mask & required_mask) == required_mask:
        return 0, "OPEN_READY", required_mask

    # Fail-closed HOLD_MANUAL_REVIEW (Exit 11): unsupported version or JWW binary with withheld text
    if stage1_out_of_scope:
        return 11, "HOLD_MANUAL_REVIEW", required_mask
    if (
        format_id == FMT_JWW
        and (observed_mask & JWW_HOLD_BASE_MASK) == JWW_HOLD_BASE_MASK
        and (observed_mask & BIT_WITHHELD_ZERO) == 0
    ):
        return 11, "HOLD_MANUAL_REVIEW", required_mask

    return 10, "REJECT", required_mask


DXF_FORBIDDEN_SYMBOL_BYTES = set(b'<>/"\\:;?*|=,`')
DXF_GEOM_ENTITIES = frozenset({
    "LINE", "CIRCLE", "ARC", "LWPOLYLINE", "POLYLINE",
    "DIMENSION", "TEXT", "MTEXT", "INSERT", "SPLINE", "SOLID",
})
DXF_NUMERIC_CODES = frozenset({10, 20, 30, 11, 21, 31, 40, 41, 42})
STEP_ENTITY_LINE_RE = re.compile(rb"(?m)^\s*#\d+\s*=")
STEP_NUMBER_RE = re.compile(rb"(?<![A-Za-z0-9_#])[+-]?(?:\d+\.\d*|\.\d+)(?:[Ee][+-]?\d+)?")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _detect_format(path: Path, fmt: str) -> str | None:
    if fmt != "auto":
        return fmt if fmt in FORMAT_TO_ID else None
    return {".dxf": "dxf", ".sfc": "sfc", ".p21": "p21", ".jww": "jww"}.get(path.suffix.lower())


def _strip_sxf_free_comments(data: bytes) -> tuple[bytes, list[dict[str, Any]]]:
    """Non-destructively remove free `/* ... */` comments outside strings and `/*SXF ... SXF*/`."""
    out = bytearray()
    stripped: list[dict[str, Any]] = []
    n = len(data)
    i = 0
    in_str = False
    while i < n:
        b = data[i]
        if in_str:
            out.append(b)
            if b == 0x27:
                if i + 1 < n and data[i + 1] == 0x27:
                    out.append(data[i + 1])
                    i += 2
                    continue
                in_str = False
            i += 1
            continue

        if b == 0x27:
            in_str = True
            out.append(b)
            i += 1
            continue

        if b == 0x2F and i + 1 < n and data[i + 1] == 0x2A:
            if data[i:i + 5] == b"/*SXF":
                end = data.find(b"SXF*/", i + 5)
                if end == -1:
                    raise ValueError("unterminated_sxf_block")
                out.extend(data[i:end + 5])
                i = end + 5
                continue
            end = data.find(b"*/", i + 2)
            if end == -1:
                raise ValueError("unterminated_comment")
            raw_comment = data[i:end + 2]
            stripped.append({
                "offset": i,
                "byte_len": len(raw_comment),
                "sha256": _sha256_bytes(raw_comment),
            })
            nl_count = raw_comment.count(b"\n")
            if nl_count:
                out.extend(b"\n" * nl_count)
            i = end + 2
            continue

        out.append(b)
        i += 1

    return bytes(out), stripped


def _step_geometry_metrics(data: bytes) -> tuple[int, Decimal]:
    """Count STEP/SXF entity definitions (#id=...) and exact Decimal sum of floats outside comments."""
    cleaned, _ = _strip_sxf_free_comments(data)
    entity_count = len(STEP_ENTITY_LINE_RE.findall(cleaned))
    total = Decimal("0")
    for m in STEP_NUMBER_RE.finditer(cleaned):
        try:
            d = Decimal(m.group(0).decode("ascii"))
            if d.is_finite():
                total += d
        except (InvalidOperation, UnicodeDecodeError):
            pass
    return entity_count, total


def _split_dxf_lines(raw: bytes) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    start = 0
    n = len(raw)
    find = raw.find
    while start < n:
        nl = find(b"\n", start)
        if nl == -1:
            end = n - 1 if (n > start and raw[n - 1] == 0x0D) else n
            spans.append((start, end))
            break
        end = nl - 1 if (nl > start and raw[nl - 1] == 0x0D) else nl
        spans.append((start, end))
        start = nl + 1
    return spans


def _is_illegal_dxf_symbol(val: bytes) -> bool:
    return (not val) or any(b in DXF_FORBIDDEN_SYMBOL_BYTES or b < 0x20 or b == 0x7F for b in val)


def _sanitize_dxf_symbol(val: bytes, used_upper: set[bytes]) -> bytes:
    h = _sha256_bytes(val)[:8].upper().encode("ascii")
    cand = b"YR_SYM_" + h
    idx = 0
    while cand.upper() in used_upper:
        idx += 1
        cand = f"YR_SYM_{h.decode('ascii')}_{idx}".encode("ascii")
    used_upper.add(cand.upper())
    return cand


def _dxf_geometry_and_dim_metrics(raw: bytes) -> tuple[int, Decimal]:
    spans = _split_dxf_lines(raw)
    entity_count = 0
    dim_sum = Decimal("0")
    in_entities = False
    sec_open = False
    i = 0
    while i + 1 < len(spans):
        cs, ce = spans[i]
        vs, ve = spans[i + 1]
        i += 2
        try:
            code = int(raw[cs:ce].strip())
        except ValueError:
            break
        val = raw[vs:ve].strip()
        val_up = val.upper()
        if code == 0:
            if val_up == b"EOF":
                break
            if val_up == b"SECTION":
                sec_open = True
                in_entities = False
            elif val_up == b"ENDSEC":
                sec_open = False
                in_entities = False
            elif in_entities and val_up.decode("ascii", errors="ignore") in DXF_GEOM_ENTITIES:
                entity_count += 1
        elif code == 2 and sec_open:
            sec_open = False
            in_entities = (val_up == b"ENTITIES")
        elif in_entities and code in DXF_NUMERIC_CODES:
            try:
                d = Decimal(val.decode("ascii"))
                if d.is_finite():
                    dim_sum += d
            except (InvalidOperation, UnicodeDecodeError):
                pass
    return entity_count, dim_sum


def _is_supported_symbol_codepage(profile_id: str, dwgcodepage: str | None) -> bool:
    """Mirror Rust `dxf_profile::is_supported_symbol_codepage` (CP932/ANSI_932, ANSI_1252, UTF-8)."""
    if profile_id in ("DXF-P2-UTF8", "DXF-P0-LEGACY-ASCII"):
        return True
    if profile_id == "DXF-P1-CODEPAGE":
        if not dwgcodepage:
            return True
        up = dwgcodepage.upper()
        return (
            _classify_dwgcodepage(dwgcodepage) == "CP932"
            or up in ("ANSI_1252", "ASCII", "ISO8859_1", "ISO8859-1")
        )
    return False


_DXF_SYMBOL_TABLE_TYPES = frozenset(
    ("LAYER", "LTYPE", "STYLE", "DIMSTYLE", "UCS", "VIEW", "VPORT", "APPID")
)
_DXF_HEADER_DIMBLK_VARS = frozenset(("$DIMBLK", "$DIMBLK1", "$DIMBLK2", "$DIMLDRBLK"))
_DXF_HEADER_DIMLT_VARS = frozenset(("$DIMLTYPE", "$DIMLTEX1", "$DIMLTEX2"))
_DXF_HEADER_UCS_VARS = frozenset(
    ("$UCSNAME", "$PUCSNAME", "$UCSBASE", "$UCSORTHOREF", "$PUCSBASE", "$PUCSORTHOREF")
)


def _collect_dxf_symbol_spans(raw: bytes) -> list[tuple[int, int, str, bool]]:
    """Mirror Rust `dxf_repair::collect_symbol_spans` across HEADER/TABLES/BLOCKS/ENTITIES/OBJECTS."""
    spans = _split_dxf_lines(raw)
    out: list[tuple[int, int, str, bool]] = []
    section_open = False
    cur_section: str | None = None
    cur_header_var: str | None = None
    table_open = False
    cur_table_name: str | None = None
    cur_record_type: str | None = None
    cur_entity: str | None = None

    i = 0
    n_spans = len(spans)
    while i + 1 < n_spans:
        cs, ce = spans[i]
        vs, ve = spans[i + 1]
        i += 2
        try:
            code = int(raw[cs:ce].strip())
        except ValueError:
            break
        val_b = raw[vs:ve]
        val_up = val_b.strip().decode("ascii", errors="replace").upper()

        if code == 0:
            if val_up == "EOF":
                break
            if val_up == "SECTION":
                section_open = True
                cur_section = None
                cur_header_var = None
                table_open = False
                cur_table_name = None
                cur_record_type = None
                cur_entity = None
            elif val_up == "ENDSEC":
                section_open = False
                cur_section = None
                cur_header_var = None
                table_open = False
                cur_table_name = None
                cur_record_type = None
                cur_entity = None
            elif cur_section == "TABLES":
                if val_up == "TABLE":
                    table_open = True
                    cur_table_name = None
                    cur_record_type = None
                elif val_up == "ENDTAB":
                    table_open = False
                    cur_table_name = None
                    cur_record_type = None
                elif table_open:
                    cur_record_type = val_up
            elif cur_section in ("BLOCKS", "ENTITIES", "OBJECTS"):
                cur_entity = val_up
        elif code == 2 and section_open and cur_section is None:
            cur_section = val_up
            cur_entity = None
            cur_header_var = None
        elif cur_section == "HEADER":
            if code == 9:
                cur_header_var = val_up
            elif cur_header_var == "$CLAYER" and code == 8 and val_b:
                out.append((vs, ve, "LAYER", False))
            elif cur_header_var == "$CELTYPE" and code == 6 and val_b:
                out.append((vs, ve, "LTYPE", False))
            elif cur_header_var == "$TEXTSTYLE" and code == 7 and val_b:
                out.append((vs, ve, "STYLE", False))
            elif cur_header_var == "$DIMSTYLE" and code == 2 and val_b:
                out.append((vs, ve, "DIMSTYLE", False))
            elif cur_header_var in _DXF_HEADER_DIMBLK_VARS and code == 1 and val_b:
                out.append((vs, ve, "BLOCK", False))
            elif cur_header_var == "$DIMTXSTY" and code == 7 and val_b:
                out.append((vs, ve, "STYLE", False))
            elif cur_header_var in _DXF_HEADER_DIMLT_VARS and code == 6 and val_b:
                out.append((vs, ve, "LTYPE", False))
            elif cur_header_var in _DXF_HEADER_UCS_VARS and code == 2 and val_b:
                out.append((vs, ve, "UCS", False))
        elif cur_section == "TABLES":
            if code == 2 and table_open and cur_table_name is None:
                cur_table_name = val_up
            elif code == 2 and table_open and cur_record_type is not None:
                if cur_record_type == "BLOCK_RECORD":
                    out.append((vs, ve, "BLOCK", False))
                elif cur_record_type == "STYLE" and not val_b:
                    pass
                elif cur_record_type in _DXF_SYMBOL_TABLE_TYPES:
                    out.append((vs, ve, cur_record_type, True))
            elif code == 6 and table_open and cur_record_type == "LAYER":
                out.append((vs, ve, "LTYPE", False))
            elif code in (5, 6, 7) and table_open and cur_record_type == "DIMSTYLE" and val_b:
                out.append((vs, ve, "BLOCK", False))
            elif code == 1001 and val_b:
                out.append((vs, ve, "APPID", False))
            elif code == 1003 and val_b:
                out.append((vs, ve, "LAYER", False))
        elif cur_section == "BLOCKS":
            if code == 2 and cur_entity == "BLOCK":
                out.append((vs, ve, "BLOCK", True))
            elif code == 2 and cur_entity in ("INSERT", "DIMENSION"):
                out.append((vs, ve, "BLOCK", False))
            elif code == 3 and cur_entity in ("DIMENSION", "LEADER", "TOLERANCE") and val_b:
                out.append((vs, ve, "DIMSTYLE", False))
            elif ((code == 3 and cur_entity == "BLOCK") or (code == 2 and cur_entity == "ENDBLK")) and val_b:
                out.append((vs, ve, "BLOCK", False))
            elif code == 8 and cur_entity is not None:
                out.append((vs, ve, "LAYER", False))
            elif code == 6 and cur_entity is not None:
                out.append((vs, ve, "LTYPE", False))
            elif code == 7 and cur_entity is not None:
                out.append((vs, ve, "STYLE", False))
            elif code == 1001 and cur_entity is not None and val_b:
                out.append((vs, ve, "APPID", False))
            elif code == 1003 and cur_entity is not None and val_b:
                out.append((vs, ve, "LAYER", False))
        elif cur_section == "ENTITIES":
            if code == 2 and cur_entity in ("INSERT", "DIMENSION"):
                out.append((vs, ve, "BLOCK", False))
            elif code == 3 and cur_entity in ("DIMENSION", "LEADER", "TOLERANCE") and val_b:
                out.append((vs, ve, "DIMSTYLE", False))
            elif code == 8 and cur_entity is not None:
                out.append((vs, ve, "LAYER", False))
            elif code == 6 and cur_entity is not None:
                out.append((vs, ve, "LTYPE", False))
            elif code == 7 and cur_entity is not None:
                out.append((vs, ve, "STYLE", False))
            elif code == 1001 and cur_entity is not None and val_b:
                out.append((vs, ve, "APPID", False))
            elif code == 1003 and cur_entity is not None and val_b:
                out.append((vs, ve, "LAYER", False))
        elif cur_section == "OBJECTS":
            if code == 6 and cur_entity == "MLINESTYLE" and val_b:
                out.append((vs, ve, "LTYPE", False))
            elif code == 8 and cur_entity in ("LAYER_FILTER", "LAYER_INDEX") and val_b:
                out.append((vs, ve, "LAYER", False))
            elif code == 1001 and cur_entity is not None and val_b:
                out.append((vs, ve, "APPID", False))
            elif code == 1003 and cur_entity is not None and val_b:
                out.append((vs, ve, "LAYER", False))
    return out


def _check_dxf_post_repair_integrity(raw: bytes, sym_cp: str) -> str | None:
    """Mirror Rust `dxf_repair::check_post_repair_integrity` (duplicate symbol definitions)."""
    defs: dict[str, set[str]] = {}
    for vs, ve, ns, is_def in _collect_dxf_symbol_spans(raw):
        val_b = raw[vs:ve]
        dec, err = _decode_symbol_bytes(val_b, sym_cp)
        if err is not None or dec is None:
            return "post_check_decode_failed"
        key = dec.upper()
        if is_def:
            ns_defs = defs.setdefault(ns, set())
            if ns == "VPORT" and key == "*ACTIVE":
                ns_defs.add(key)
                continue
            if key in ns_defs:
                return f"duplicate_definition:{ns}"
            ns_defs.add(key)
    return None


def _repair_dxf_bytes(
    raw: bytes,
    *,
    profile_id: str = "DXF-P1-CODEPAGE",
    acadver: str | None = None,
    dwgcodepage: str | None = None,
) -> tuple[bytes, dict[str, Any]]:
    """Repair illegal DXF symbol names across HEADER/TABLES/BLOCKS/ENTITIES/OBJECTS."""
    if not raw or b"\x00" in raw:
        raise ValueError("invalid_or_binary_dxf")
    spans = _split_dxf_lines(raw)
    if len(spans) < 4:
        raise ValueError("truncated_dxf")

    sym_cp = _resolve_symbol_codepage(profile_id, dwgcodepage)
    r12_strict = _is_r12_strict_symbol_rules(profile_id, acadver)

    if sym_cp == "utf-8":
        try:
            raw.decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError("invalid_dxf_encoding")
    elif sym_cp == "cp932":
        if _validate_cp932_bytes(raw) is not None:
            raise ValueError("invalid_dxf_encoding")

    sym_spans = _collect_dxf_symbol_spans(raw)
    used_upper: dict[str, set[bytes]] = {}
    for vs, ve, ns, _ in sym_spans:
        used_upper.setdefault(ns, set()).add(raw[vs:ve].strip().upper())

    mapping: dict[tuple[str, bytes], bytes] = {}
    edits: list[tuple[int, int, bytes]] = []
    for vs, ve, ns, is_def in sym_spans:
        orig = raw[vs:ve]
        dec, err = _decode_symbol_bytes(orig, sym_cp)
        if err is not None or dec is None:
            raise ValueError("undecodable_dxf_symbol")
        if _check_symbol_name_bytes(ns, orig, sym_cp, r12_strict) is not None:
            if not orig and not is_def:
                default_ref = {
                    "LAYER": b"0",
                    "LTYPE": b"CONTINUOUS",
                    "STYLE": b"STANDARD",
                    "DIMSTYLE": b"STANDARD",
                }.get(ns)
                if default_ref is None:
                    raise ValueError(f"unrepairable_empty_ref:{ns}")
                edits.append((vs, ve, default_ref))
                continue
            folded = dec.upper().encode("utf-8")
            mkey = (ns, folded)
            if mkey not in mapping:
                mapping[mkey] = _sanitize_dxf_symbol(orig or b"EMPTY", used_upper.setdefault(ns, set()))
            edits.append((vs, ve, mapping[mkey]))

    if not edits:
        repaired = raw
    else:
        out = bytearray()
        cursor = 0
        for vs, ve, repl in edits:
            out.extend(raw[cursor:vs])
            out.extend(repl)
            cursor = ve
        out.extend(raw[cursor:])
        repaired = bytes(out)

    meta = {
        "encoding_detected": sym_cp,
        "profile_id": profile_id,
        "renamed_symbol_count": len(mapping),
        "edited_occurrence_count": len(edits),
        "renamed_symbol_hashes": [
            {"orig_sha256": _sha256_bytes(k[1]), "replacement": v.decode("ascii")}
            for k, v in mapping.items()
        ],
    }
    return repaired, meta


def _finalize_receipt(
    receipt: dict[str, Any],
    format_id: int,
    observed_mask: int,
    *,
    stage1_out_of_scope: bool = False,
) -> tuple[int, dict[str, Any]]:
    exit_code, status, req_mask = evaluate_release_gate(
        format_id, observed_mask, stage1_out_of_scope=stage1_out_of_scope
    )
    missing_mask = req_mask & ~observed_mask
    receipt["release_status"] = status
    receipt["exit_code"] = exit_code
    receipt["bit_plumbing"] = {
        "format_id": format_id,
        "required_mask_hex": f"0x{req_mask:03x}",
        "observed_mask_hex": f"0x{observed_mask:03x}",
        "missing_mask_hex": f"0x{missing_mask:03x}",
        "containment_passed": (observed_mask & req_mask) == req_mask,
    }
    return exit_code, receipt


def run_cad_repair_release(
    input_path: Path,
    out_dir: Path,
    fmt: str = "auto",
    json_out: Path | None = None,
) -> tuple[int, dict[str, Any]]:
    """Execute non-destructive quarantine -> repair -> shared-index bit-plumbing release."""
    observed = 0
    reason: str | None = None

    # Gate bit: PATH_SAFE
    path_hostile = False
    for label, p in (("out_dir", out_dir), ("json_out", json_out)):
        if p is not None:
            hr = hostile_reason(p)
            if hr is not None:
                path_hostile = True
                reason = f"{label}_{hr}"
                break
    if not path_hostile:
        observed |= BIT_PATH_SAFE

    # Gate bit: FORMAT_VALID
    det_fmt = _detect_format(input_path, fmt)
    format_id = FORMAT_TO_ID.get(det_fmt, FMT_UNKNOWN) if det_fmt else FMT_UNKNOWN
    if format_id >= 0:
        observed |= BIT_FORMAT_VALID
    elif reason is None:
        reason = "FORMAT_UNDETERMINED"

    # Early exit if hostile path or undetermined format
    if (observed & (BIT_PATH_SAFE | BIT_FORMAT_VALID)) != (BIT_PATH_SAFE | BIT_FORMAT_VALID):
        rec: dict[str, Any] = {"schema": SCHEMA, "time_anchor": _utc_now(), "reason": reason}
        return _finalize_receipt(rec, format_id, observed)

    # Gate bit: INPUT_READABLE
    try:
        raw_in = read_capped(input_path, MAX_INPUT_BYTES)
        observed |= BIT_INPUT_READABLE
    except ReadError as exc:
        rec = {"schema": SCHEMA, "time_anchor": _utc_now(), "reason": f"INPUT_UNREADABLE:{exc}"}
        return _finalize_receipt(rec, format_id, observed)

    in_sha_before = _sha256_bytes(raw_in)
    out_dir.mkdir(parents=True, exist_ok=True)
    target_name = f"{input_path.stem}.repaired{input_path.suffix.lower()}"
    target_path = out_dir / target_name

    # Gate bit: ALIAS_FREE
    alias_bad = paths_alias(input_path, target_path) or (
        json_out is not None and (paths_alias(input_path, json_out) or paths_alias(target_path, json_out))
    )
    if not alias_bad:
        observed |= BIT_ALIAS_FREE
    else:
        rec = {"schema": SCHEMA, "time_anchor": _utc_now(), "reason": "OUTPUT_OR_JSON_ALIASES_INPUT"}
        return _finalize_receipt(rec, format_id, observed)

    receipt: dict[str, Any] = {
        "schema": SCHEMA,
        "time_anchor": _utc_now(),
        "format": det_fmt,
        "input_sha256": in_sha_before,
        "input_bytes": len(raw_in),
        "input_preserved_untouched": True,
        "output_artifact_name": None,
        "output_sha256": None,
        "repair_actions": [],
        "geometry_sanity": {},
    }

    stage1_out_of_scope = False
    staged_output: bytes | None = None

    if format_id in (FMT_SFC, FMT_P21):
        q_rec, _ = run_stage1_quarantine(input_path, det_fmt)
        q_code = int(q_rec["exit_code"])
        if q_code == 0:
            observed |= BIT_STAGE1_CLEAN | BIT_ENCODING_STRICT
            ent_before, sum_before = _step_geometry_metrics(raw_in)
            try:
                repaired_bytes, stripped = _strip_sxf_free_comments(raw_in)
                observed |= BIT_CDR_APPLIED
                ent_after, sum_after = _step_geometry_metrics(repaired_bytes)
                sum_delta = sum_after - sum_before
                if ent_before == ent_after and sum_delta == Decimal("0"):
                    observed |= BIT_DECIMAL_INVARIANT
                    write_atomic(target_path, repaired_bytes)
                    post_rec, _ = run_stage1_quarantine(target_path, det_fmt)
                    post_code = int(post_rec["exit_code"])
                    post_withheld = (post_rec.get("cad_quarantine") or {}).get("withheld_count", -1)
                    if post_code == 0 and post_withheld == 0:
                        observed |= BIT_WITHHELD_ZERO
                        staged_output = repaired_bytes
                    else:
                        target_path.unlink(missing_ok=True)
                        receipt["reason"] = f"POST_REPAIR_VERIFY_FAILED(code={post_code},withheld={post_withheld})"
                else:
                    receipt["reason"] = "GEOMETRY_SANITY_MISMATCH"
                receipt["repair_actions"] = [{
                    "action": "strip_sxf_free_comments",
                    "stripped_count": len(stripped),
                    "stripped_comments": stripped,
                }]
                receipt["geometry_sanity"] = {
                    "entity_count_before": ent_before,
                    "entity_count_after": ent_after,
                    "numeric_sum_delta": str(sum_delta),
                    "post_repair_withheld_count": 0 if (observed & BIT_WITHHELD_ZERO) else -1,
                    "passed": bool(observed & BIT_DECIMAL_INVARIANT),
                }
            except ValueError as exc:
                receipt["reason"] = str(exc)
        else:
            stage1_out_of_scope = (q_code == 11)
            receipt["stage1_exit_code"] = q_code

    elif format_id == FMT_DXF:
        pre = validate_dxf_by_version_profile(raw_in)
        profile_id = pre["profile_id"]
        acadver = pre.get("acadver")
        dwgcodepage = pre.get("dwgcodepage")
        sym_cp = _resolve_symbol_codepage(profile_id, dwgcodepage)
        profile_repairable = profile_id in (
            "DXF-P0-LEGACY-ASCII",
            "DXF-P1-CODEPAGE",
            "DXF-P2-UTF8",
        )
        non_symbol_failures = [
            c["name"]
            for c in pre.get("checks", [])
            if c.get("name") != "dxf_valid_symbol_names" and not c.get("passed", False)
        ]

        if not _is_supported_symbol_codepage(profile_id, dwgcodepage):
            receipt["reason"] = f"unsupported_dxf_codepage:{dwgcodepage or 'NONE'}"
            receipt["stage1_profile"] = profile_id
        elif not profile_repairable or non_symbol_failures:
            fail_tag = ",".join(non_symbol_failures) if non_symbol_failures else profile_id
            receipt["reason"] = f"stage1_dxf_reject:{fail_tag}"
            receipt["stage1_profile"] = profile_id
        else:
            observed |= BIT_STAGE1_CLEAN | BIT_ENCODING_STRICT
            sym_pre_ok = all(
                c.get("passed", False)
                for c in pre.get("checks", [])
                if c.get("name") == "dxf_valid_symbol_names"
            )
            try:
                ent_before, sum_before = _dxf_geometry_and_dim_metrics(raw_in)
                if sym_pre_ok:
                    repaired_bytes = raw_in
                    meta = {
                        "encoding_detected": sym_cp,
                        "profile_id": profile_id,
                        "renamed_symbol_count": 0,
                        "edited_occurrence_count": 0,
                        "renamed_symbol_hashes": [],
                    }
                    observed |= BIT_CDR_APPLIED | BIT_DECIMAL_INVARIANT
                    ent_after, sum_after = ent_before, sum_before
                    sum_delta = Decimal("0")
                    integ_err = _check_dxf_post_repair_integrity(repaired_bytes, sym_cp)
                    if integ_err is None:
                        observed |= BIT_WITHHELD_ZERO
                        staged_output = raw_in
                    else:
                        receipt["reason"] = f"post_repair_integrity_failed:{integ_err}"
                else:
                    repaired_bytes, meta = _repair_dxf_bytes(
                        raw_in,
                        profile_id=profile_id,
                        acadver=acadver,
                        dwgcodepage=dwgcodepage,
                    )
                    observed |= BIT_CDR_APPLIED
                    ent_after, sum_after = _dxf_geometry_and_dim_metrics(repaired_bytes)
                    sum_delta = sum_after - sum_before
                    if ent_before == ent_after and sum_delta == Decimal("0"):
                        observed |= BIT_DECIMAL_INVARIANT
                    post = validate_dxf_by_version_profile(repaired_bytes)
                    post_ok = all(c.get("passed", False) for c in post.get("checks", []))
                    integ_err = _check_dxf_post_repair_integrity(repaired_bytes, sym_cp) if post_ok else "profile_failed"
                    if post_ok and integ_err is None:
                        observed |= BIT_WITHHELD_ZERO
                    else:
                        receipt["reason"] = f"post_repair_dxf_failed:{integ_err}"
                    if (observed & (BIT_DECIMAL_INVARIANT | BIT_WITHHELD_ZERO)) == (
                        BIT_DECIMAL_INVARIANT | BIT_WITHHELD_ZERO
                    ):
                        staged_output = repaired_bytes
                receipt["repair_actions"] = [{"action": "dxf_symbol_cdr", **meta}]
                receipt["geometry_sanity"] = {
                    "entity_count_before": ent_before,
                    "entity_count_after": ent_after,
                    "dimension_coord_sum_delta": str(sum_delta),
                    "passed": bool(observed & BIT_DECIMAL_INVARIANT),
                }
            except ValueError as exc:
                receipt["reason"] = str(exc)

    elif format_id == FMT_JWW:
        q_rec, _ = run_stage1_quarantine(input_path, "jww")
        q_code = int(q_rec["exit_code"])
        if q_code == 0:
            observed |= BIT_STAGE1_CLEAN | BIT_ENCODING_STRICT
            cq = q_rec.get("cad_quarantine") or {}
            withheld_count = cq.get("withheld_count", 0)
            if withheld_count == 0:
                observed |= BIT_CDR_APPLIED | BIT_WITHHELD_ZERO | BIT_DECIMAL_INVARIANT
                staged_output = raw_in
                receipt["repair_actions"] = [{"action": "jww_verified_byte_identical_release"}]
                receipt["geometry_sanity"] = {"byte_identical": True, "withheld_count": 0, "passed": True}
            else:
                receipt["reason"] = "JWW_BINARY_HAS_WITHHELD_HIDDEN_TEXT"
                receipt["withheld_count"] = withheld_count
                receipt["withheld_hashes"] = [w.get("text_sha256") for w in cq.get("withheld", [])]
        else:
            stage1_out_of_scope = (q_code == 11)
            receipt["stage1_exit_code"] = q_code

    # Gate bit: INPUT_SHA256_INTACT
    in_sha_after = _sha256_bytes(read_capped(input_path, MAX_INPUT_BYTES))
    if in_sha_before == in_sha_after:
        observed |= BIT_INPUT_SHA256_INTACT
    receipt["input_preserved_untouched"] = bool(observed & BIT_INPUT_SHA256_INTACT)

    exit_code, receipt = _finalize_receipt(
        receipt, format_id, observed, stage1_out_of_scope=stage1_out_of_scope
    )

    if exit_code == 0 and staged_output is not None:
        if not target_path.exists() or _sha256_bytes(target_path.read_bytes()) != _sha256_bytes(staged_output):
            write_atomic(target_path, staged_output)
        receipt["output_artifact_name"] = target_name
        receipt["output_sha256"] = _sha256_bytes(staged_output)
        receipt["output_bytes"] = len(staged_output)
    elif target_path.exists():
        target_path.unlink(missing_ok=True)

    if json_out is not None:
        write_atomic(json_out, (json.dumps(receipt, indent=2, ensure_ascii=True) + "\n").encode("utf-8"))

    return exit_code, receipt


def main(argv: list[str] | None = None) -> int:
    parser = UsageErrorParser(prog="cad_repair_release.py")
    parser.add_argument("input_file", type=nonempty_path)
    parser.add_argument("--out-dir", required=True, type=nonempty_path)
    parser.add_argument("--format", default="auto", choices=VALID_FORMATS)
    parser.add_argument("--json-out", default=None, type=nonempty_path)
    args = parser.parse_args(argv)

    code, receipt = run_cad_repair_release(
        Path(args.input_file),
        Path(args.out_dir),
        fmt=args.format,
        json_out=Path(args.json_out) if args.json_out else None,
    )
    sys.stdout.write(json.dumps(receipt, indent=2, ensure_ascii=True) + "\n")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
