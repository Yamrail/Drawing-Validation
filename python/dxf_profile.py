#!/usr/bin/env python3
"""Deterministic DXF Version-Profile Validator (MC0.0 -> AC1032, 1982-2026).

Python stdlib reference mirror of `rust/dxf-gate/src/dxf_profile.rs`.
Zero external dependencies; 100% golden parity with the Rust implementation.

Profiles:
  - DXF-PBIN-BINARY:      22-byte Binary DXF sentinel ("AutoCAD Binary DXF\\r\\n\\x1a\\x00")
                          + minimal binary SECTION start and EOF terminator check.
  - DXF-P0-LEGACY-ASCII:  MC0.0, AC1.2, AC1.40, AC1.50, AC2.10, AC1002, AC1003, AC1004, AC1006
  - DXF-P1-CODEPAGE:      AC1009, AC1012, AC1014, AC1015, AC1018 (strict $DWGCODEPAGE + TABLES guard)
  - DXF-P2-UTF8:          AC1021, AC1024, AC1027, AC1032 (strict UTF-8 mandatory)
  - DXF-PUNK-FAIL-CLOSED: Unknown $ACADVER -> Exit 11 (OUT_OF_SCOPE) ONLY when sole failure;
                          missing/corrupt or combined with other failures -> Exit 10 (REJECT).

DESIGN BOUNDARIES & LIMITATIONS (Honest Disclosure):
  1. CP932 byte validation (`_validate_cp932_bytes`) is a structural lead/trail byte state machine
     (ASCII + halfwidth katakana 0xA1..0xDF + 2-byte pairs [0x81..0x9F | 0xE0..0xFC] +
     [0x40..0x7E | 0x80..0xFC]). It does NOT embed a full JIS X 0208 code-point table;
     unassigned/user-defined CP932 byte pairs are structurally accepted.
  2. Short 2-3 byte sequences can be ambiguous between valid CP932 and valid UTF-8
     (e.g., 0xE3 0x81 0xA1 is both CP932 kanji+halfwidth-kana and UTF-8 U+3061; 0xC2 0xB0 is
     both CP932 halfwidth-kana pair and UTF-8 degree sign). To suppress false positives on
     short ambiguous CP932 sequences while catching mixed CP932+UTF-8 files, the P1 UTF-8
     mis-encoding guard evaluates per non-ASCII value line and triggers when any single line
     is strict UTF-8 with >= 2 CJK/Japanese chars (U+3000..U+9FFF, U+FF00..U+FFEF), or
     when all non-ASCII lines are strict UTF-8 with >= 2 total CJK chars.
  3. Non-CJK UTF-8 symbols outside U+3000..U+9FFF / U+FF00..U+FFEF (e.g., U+00B0, U+00B1,
     arrows, supplementary-plane kanji) are not flagged by the UTF-8 Japanese heuristic alone.
  4. DXF-P0-LEGACY-ASCII and DXF-P1-CODEPAGE without $DWGCODEPAGE default to `ansi_1252`
     (single-byte code page; symbol names decode as cp932 if $DWGCODEPAGE is absent under P1; CP932 byte
     validation runs only when a 932/SJIS code page is declared; the P1 UTF-8 Japanese guard still runs).
"""

from __future__ import annotations

import math
import re
from typing import Any

BINARY_DXF_SENTINEL = b"AutoCAD Binary DXF\r\n\x1a\x00"

P0_VERSIONS = frozenset(
    ("MC0.0", "AC1.2", "AC1.40", "AC1.50", "AC2.10", "AC1002", "AC1003", "AC1004", "AC1006")
)
P1_VERSIONS = frozenset(("AC1009", "AC1012", "AC1014", "AC1015", "AC1018"))
P1_R12_STRICT_VERSIONS = frozenset(("AC1009", "AC1012", "AC1014"))
P2_VERSIONS = frozenset(("AC1021", "AC1024", "AC1027", "AC1032"))
SYMBOL_TABLE_TYPES = frozenset(
    ("LAYER", "LTYPE", "STYLE", "DIMSTYLE", "UCS", "VIEW", "VPORT", "APPID")
)
_FORBIDDEN_COMMON_CHARS = frozenset('<>/"\\:;?*|,=`')
_FORBIDDEN_R12_EXTRA_CHARS = frozenset("~ ")


# $DWGCODEPAGE declaration classes (identical in the Rust implementation):
#   ABSENT        - no value (absent or empty)
#   CP932         - an exact member of _CP932_NAMES
#   UNRECOGNIZED  - non-ASCII, or mentions 932 / SJIS / SHIFT / JIS without being an exact member
#   OTHER         - any other ASCII value (decoded as a single-byte Windows code page)
_CP932_NAMES = frozenset(
    {
        "ANSI_932", "DOS932", "CP932", "MS932", "WINDOWS-31J",
        "SJIS", "SHIFT_JIS", "SHIFT-JIS", "SHIFTJIS", "X-SJIS",
    }
)


def _classify_dwgcodepage(dwgcodepage: str | None) -> str:
    if not dwgcodepage:
        return "ABSENT"
    up = "".join(chr(ord(c) - 32) if "a" <= c <= "z" else c for c in dwgcodepage)
    if up in _CP932_NAMES:
        return "CP932"
    if not up.isascii():
        return "UNRECOGNIZED"
    if "932" in up or "SJIS" in up or "SHIFT" in up or "JIS" in up:
        return "UNRECOGNIZED"
    return "OTHER"


def _resolve_symbol_codepage(profile_id: str, dwgcodepage: str | None) -> str:
    if profile_id == "DXF-P2-UTF8":
        return "utf-8"
    decl = _classify_dwgcodepage(dwgcodepage)
    if decl in ("CP932", "UNRECOGNIZED"):
        return "cp932"
    if decl == "OTHER":
        return "cp1252"
    if profile_id == "DXF-P1-CODEPAGE":
        return "cp932"
    return "cp1252"


def _decode_cp932_strict(raw: bytes) -> str:
    """Strict CP932 decode with the same acceptance set as the Rust implementation.

    Python's `cp932` codec maps the single bytes 0xA0 and 0xFD-0xFF to private-use code points;
    the WHATWG Shift_JIS decoder used by the Rust implementation rejects them. Reject them here.
    Two-byte sequences are identical in both decoders (checked exhaustively over all 11,280
    lead/trail pairs).
    """
    out: list[str] = []
    i = 0
    n = len(raw)
    while i < n:
        b0 = raw[i]
        if b0 < 0x80 or b0 == 0x80 or 0xA1 <= b0 <= 0xDF:
            out.append(bytes([b0]).decode("cp932"))
            i += 1
        elif (0x81 <= b0 <= 0x9F) or (0xE0 <= b0 <= 0xFC):
            if i + 1 >= n:
                raise UnicodeDecodeError("cp932", raw, i, n, "truncated")
            out.append(raw[i:i + 2].decode("cp932"))
            i += 2
        else:
            raise UnicodeDecodeError("cp932", raw, i, i + 1, "undefined single byte")
    return "".join(out)


def _is_r12_strict_symbol_rules(profile_id: str, acadver: str | None) -> bool:
    if profile_id == "DXF-P0-LEGACY-ASCII":
        return True
    if profile_id == "DXF-P1-CODEPAGE" and acadver:
        return acadver.upper() in P1_R12_STRICT_VERSIONS
    return False


def _decode_symbol_bytes(raw: bytes, cp: str) -> tuple[str | None, str | None]:
    try:
        if cp == "utf-8":
            return raw.decode("utf-8", errors="strict"), None
        if cp == "cp932":
            return _decode_cp932_strict(raw), None
        return raw.decode("cp1252", errors="strict"), None
    except UnicodeDecodeError:
        label = {"utf-8": "UTF-8", "cp932": "CP932", "cp1252": "CP1252"}[cp]
        return None, f"invalid {label} bytes"


def _check_symbol_name_bytes(namespace: str, raw: bytes, cp: str, r12_strict: bool) -> str | None:
    if not raw:
        return "empty symbol name"
    decoded, err = _decode_symbol_bytes(raw, cp)
    if err is not None or decoded is None:
        return f"undecodable {cp} symbol bytes ({err})"
    check_slice = (
        decoded[1:]
        if (namespace in ("BLOCK", "VPORT") and decoded.startswith("*"))
        else decoded
    )
    for ch in check_slice:
        oc = ord(ch)
        if oc <= 0x1F or oc == 0x7F or ch in _FORBIDDEN_COMMON_CHARS or (r12_strict and ch in _FORBIDDEN_R12_EXTRA_CHARS):
            return f"forbidden char U+{oc:04X}"
    if r12_strict:
        if len(raw) > 31:
            return f"encoded length {len(raw)} > 31 bytes"
    else:
        if len(decoded) > 255:
            return f"length {len(decoded)} > 255 chars"
    return None

_STRICT_ASCII_INT_RE = re.compile(rb"^[+-]?[0-9]+$")
_I32_MIN = -2147483648
_I32_MAX = 2147483647


def _trim_ascii_bytes(b: bytes) -> bytes:
    start = 0
    end = len(b)
    while start < end and b[start] in (0x20, 0x09, 0x0D, 0x0A):
        start += 1
    while end > start and b[end - 1] in (0x20, 0x09, 0x0D, 0x0A):
        end -= 1
    return b[start:end]


def _ascii_upper_lossy(b: bytes) -> str:
    chars: list[str] = []
    for byte in b:
        if byte < 0x80:
            if 97 <= byte <= 122:
                chars.append(chr(byte - 32))
            else:
                chars.append(chr(byte))
        else:
            chars.append("\uFFFD")
    return "".join(chars)


def _parse_strict_ascii_i32(b: bytes) -> int | None:
    if not _STRICT_ASCII_INT_RE.fullmatch(b):
        return None
    neg = b[0] == 0x2D
    digits = b[1:] if b[0] in (0x2B, 0x2D) else b
    digits = digits.lstrip(b"0")
    if not digits:
        return 0
    if len(digits) > 10:
        return None
    val = int(digits.decode("ascii"))
    if neg:
        val = -val
    if val < _I32_MIN or val > _I32_MAX:
        return None
    return val


def _split_lines_bytes(raw: bytes) -> list[bytes]:
    out: list[bytes] = []
    start = 0
    n = len(raw)
    i = 0
    while i < n:
        if raw[i] == 0x0A:
            end = i - 1 if (i > start and raw[i - 1] == 0x0D) else i
            out.append(raw[start:end])
            start = i + 1
        i += 1
    if start < n:
        end = n - 1 if (n > start and raw[n - 1] == 0x0D) else n
        out.append(raw[start:end])
    return out


def _validate_cp932_bytes(data: bytes) -> int | None:
    """Return None if structurally valid CP932, else the offending byte offset."""
    i = 0
    n = len(data)
    while i < n:
        b0 = data[i]
        if b0 < 0x80:
            if b0 == 0x00 or (b0 < 0x20 and b0 not in (0x09, 0x0A, 0x0D)) or b0 == 0x7F:
                return i
            i += 1
        elif 0xA1 <= b0 <= 0xDF:
            i += 1
        elif (0x81 <= b0 <= 0x9F) or (0xE0 <= b0 <= 0xFC):
            if i + 1 >= n:
                return i
            b1 = data[i + 1]
            if (0x40 <= b1 <= 0x7E) or (0x80 <= b1 <= 0xFC):
                i += 2
            else:
                return i
        else:
            return i
    return None


def _count_utf8_cjk_chars(s: str) -> int:
    cnt = 0
    for ch in s:
        cp = ord(ch)
        if (0x3000 <= cp <= 0x9FFF) or (0xFF00 <= cp <= 0xFFEF):
            cnt += 1
    return cnt


_STRICT_ASCII_FLOAT_RE = re.compile(r"^[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?$")


def _is_coord_group_code(code: int) -> bool:
    return (10 <= code <= 59) or (140 <= code <= 149) or (210 <= code <= 239)


def _is_valid_finite_dxf_float(val_ascii: str) -> bool:
    """Strict finite ASCII decimal float check (matches Rust is_valid_finite_dxf_float)."""
    if not _STRICT_ASCII_FLOAT_RE.fullmatch(val_ascii):
        return False
    try:
        v = float(val_ascii)
    except ValueError:
        return False
    return math.isfinite(v)


def _classify_profile(acadver: str | None) -> str:
    if not acadver:
        return "DXF-PUNK-FAIL-CLOSED"
    up = acadver.upper()
    if up in P0_VERSIONS:
        return "DXF-P0-LEGACY-ASCII"
    if up in P1_VERSIONS:
        return "DXF-P1-CODEPAGE"
    if up in P2_VERSIONS:
        return "DXF-P2-UTF8"
    return "DXF-PUNK-FAIL-CLOSED"


def validate_dxf_by_version_profile(raw: bytes) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    reasons: list[str] = []
    advisories: list[str] = []

    # 1. Binary DXF 22-byte sentinel + minimal structure & EOF verification (fail-closed)
    if len(raw) >= 22 and raw[:22] == BINARY_DXF_SENTINEL:
        rest = raw[22:]
        has_section_start = rest.startswith(b"\x00SECTION\x00") or rest.startswith(
            b"\x00\x00SECTION\x00"
        )
        has_eof_end = rest.endswith(b"\x00EOF\x00")
        bin_ok = bool(rest) and has_section_start and has_eof_end

        checks.append({"name": "dxf_binary_sentinel", "passed": True})
        checks.append({"name": "dxf_binary_structure", "passed": bin_ok})
        if not bin_ok:
            reasons.append(
                "Binary DXF sentinel present but missing valid SECTION start or EOF terminator"
            )
        else:
            advisories.append(
                "Binary DXF sentinel and SECTION/EOF framing verified; text UTF-8 validator bypassed"
            )
        return {
            "profile_id": "DXF-PBIN-BINARY",
            "acadver": None,
            "dwgcodepage": None,
            "effective_encoding": "binary_dxf",
            "insunits_present": False,
            "advisories": advisories,
            "checks": checks,
            "reasons": reasons,
            "out_of_scope": False,
        }

    # 2. Reject NUL bytes in text DXF
    has_nul = b"\x00" in raw
    checks.append({"name": "no_nul_bytes", "passed": not has_nul})
    if has_nul:
        reasons.append("NUL byte (0x00) detected in text DXF payload")

    has_utf8_bom = raw.startswith(b"\xef\xbb\xbf")
    has_utf16_bom = raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff")
    if has_utf16_bom:
        checks.append({"name": "no_utf16_bom", "passed": False})
        reasons.append("UTF-16 BOM detected in text DXF payload")

    body = raw[3:] if has_utf8_bom else raw
    lines = _split_lines_bytes(body)

    # 3. Pair framing + section/TABLES structural scan
    acadver: str | None = None
    duplicate_acadver = False
    dwgcodepage: str | None = None
    duplicate_dwgcodepage = False
    insunits_present = False
    insunits_outside_header = False
    illegal_tables_gc65_line: int | None = None
    nan_inf_coord_line: int | None = None
    bad_group_code_line: int | None = None
    section_open = False
    current_section: str | None = None
    current_header_var: str | None = None
    table_open = False
    unclosed_table = False
    current_table_name: str | None = None
    current_record_type: str | None = None
    current_entity: str | None = None
    has_eof = False
    seen_sections: list[str] = []
    non_ascii_val_lines: list[tuple[int, bytes]] = []
    symbol_occurrences: list[tuple[int, str, bytes]] = []

    i = 0
    while i + 1 < len(lines):
        code_b = _trim_ascii_bytes(lines[i])
        val_b = lines[i + 1]
        code_line_no = i + 1
        i += 2

        code = _parse_strict_ascii_i32(code_b)
        if code is None:
            bad_group_code_line = code_line_no
            break

        if any(b >= 0x80 for b in val_b):
            non_ascii_val_lines.append((code_line_no + 1, val_b))

        val_trim_upper = _ascii_upper_lossy(_trim_ascii_bytes(val_b))

        if (
            _is_coord_group_code(code)
            and nan_inf_coord_line is None
            and not _is_valid_finite_dxf_float(val_trim_upper)
        ):
            nan_inf_coord_line = code_line_no + 1

        if code == 0:
            if val_trim_upper == "EOF":
                has_eof = True
                break
            elif val_trim_upper == "SECTION":
                if section_open:
                    reasons.append(f"Nested SECTION without ENDSEC near line {code_line_no}")
                if table_open:
                    unclosed_table = True
                section_open = True
                current_section = None
                current_header_var = None
                table_open = False
                current_table_name = None
                current_record_type = None
                current_entity = None
            elif val_trim_upper == "ENDSEC":
                if not section_open:
                    reasons.append(f"Unexpected ENDSEC without SECTION near line {code_line_no}")
                if table_open:
                    unclosed_table = True
                section_open = False
                current_section = None
                current_header_var = None
                table_open = False
                current_table_name = None
                current_record_type = None
                current_entity = None
            elif current_section == "TABLES":
                if val_trim_upper == "TABLE":
                    if table_open:
                        unclosed_table = True
                    table_open = True
                    current_table_name = None
                    current_record_type = None
                elif val_trim_upper == "ENDTAB":
                    table_open = False
                    current_table_name = None
                    current_record_type = None
                elif table_open:
                    current_record_type = val_trim_upper
            elif current_section in ("BLOCKS", "ENTITIES", "OBJECTS"):
                current_entity = val_trim_upper
        elif code == 2 and section_open and current_section is None:
            seen_sections.append(val_trim_upper)
            current_section = val_trim_upper
            current_entity = None
        elif current_section == "HEADER":
            if code == 9:
                current_header_var = val_trim_upper
            elif current_header_var == "$ACADVER" and code == 1:
                if val_trim_upper:
                    if acadver is not None:
                        duplicate_acadver = True
                    else:
                        acadver = val_trim_upper
            elif current_header_var == "$DWGCODEPAGE" and code == 3:
                if val_trim_upper:
                    if dwgcodepage is not None:
                        duplicate_dwgcodepage = True
                    else:
                        dwgcodepage = val_trim_upper
            elif current_header_var == "$INSUNITS" and code == 70:
                insunits_present = True
            elif current_header_var == "$CLAYER" and code == 8 and val_b:
                symbol_occurrences.append((code_line_no + 1, "LAYER", val_b))
            elif current_header_var == "$CELTYPE" and code == 6 and val_b:
                symbol_occurrences.append((code_line_no + 1, "LTYPE", val_b))
            elif current_header_var == "$TEXTSTYLE" and code == 7 and val_b:
                symbol_occurrences.append((code_line_no + 1, "STYLE", val_b))
            elif current_header_var == "$DIMSTYLE" and code == 2 and val_b:
                symbol_occurrences.append((code_line_no + 1, "DIMSTYLE", val_b))
            elif current_header_var in ("$DIMBLK", "$DIMBLK1", "$DIMBLK2", "$DIMLDRBLK") and code == 1 and val_b:
                symbol_occurrences.append((code_line_no + 1, "BLOCK", val_b))
            elif current_header_var == "$DIMTXSTY" and code == 7 and val_b:
                symbol_occurrences.append((code_line_no + 1, "STYLE", val_b))
            elif current_header_var in ("$DIMLTYPE", "$DIMLTEX1", "$DIMLTEX2") and code == 6 and val_b:
                symbol_occurrences.append((code_line_no + 1, "LTYPE", val_b))
            elif current_header_var in ("$UCSNAME", "$PUCSNAME", "$UCSBASE", "$UCSORTHOREF", "$PUCSBASE", "$PUCSORTHOREF") and code == 2 and val_b:
                symbol_occurrences.append((code_line_no + 1, "UCS", val_b))
        else:
            if code == 9 and val_trim_upper == "$INSUNITS":
                insunits_outside_header = True
            if current_section == "TABLES":
                if code == 2 and table_open and current_table_name is None:
                    current_table_name = val_trim_upper
                elif code == 2 and table_open and current_record_type == "BLOCK_RECORD":
                    symbol_occurrences.append((code_line_no + 1, "BLOCK", val_b))
                elif code == 2 and table_open and current_record_type == "STYLE" and not val_b:
                    # F-02: AutoCAD legitimately allows empty STYLE record names for SHX shape files (GC 70 bit 1).
                    pass
                elif code == 2 and table_open and current_record_type in SYMBOL_TABLE_TYPES:
                    symbol_occurrences.append((code_line_no + 1, current_record_type, val_b))
                elif code == 6 and table_open and current_record_type == "LAYER":
                    symbol_occurrences.append((code_line_no + 1, "LTYPE", val_b))
                elif code in (5, 6, 7) and table_open and current_record_type == "DIMSTYLE" and val_b:
                    symbol_occurrences.append((code_line_no + 1, "BLOCK", val_b))
                elif code == 1001 and val_b:
                    symbol_occurrences.append((code_line_no + 1, "APPID", val_b))
                elif code == 1003 and val_b:
                    symbol_occurrences.append((code_line_no + 1, "LAYER", val_b))
                elif code == 65 and illegal_tables_gc65_line is None:
                    is_vport = current_table_name == "VPORT" or current_record_type == "VPORT"
                    if not is_vport:
                        illegal_tables_gc65_line = code_line_no
            elif current_section == "BLOCKS":
                if (code == 2 and current_entity in ("BLOCK", "INSERT", "DIMENSION")) or (
                    code == 3 and current_entity == "BLOCK" and val_b
                ) or (code == 2 and current_entity == "ENDBLK" and val_b):
                    symbol_occurrences.append((code_line_no + 1, "BLOCK", val_b))
                elif code == 3 and current_entity in ("DIMENSION", "LEADER", "TOLERANCE") and val_b:
                    symbol_occurrences.append((code_line_no + 1, "DIMSTYLE", val_b))
                elif code == 8 and current_entity is not None:
                    symbol_occurrences.append((code_line_no + 1, "LAYER", val_b))
                elif code == 6 and current_entity is not None:
                    symbol_occurrences.append((code_line_no + 1, "LTYPE", val_b))
                elif code == 7 and current_entity is not None:
                    symbol_occurrences.append((code_line_no + 1, "STYLE", val_b))
                elif code == 1001 and current_entity is not None and val_b:
                    symbol_occurrences.append((code_line_no + 1, "APPID", val_b))
                elif code == 1003 and current_entity is not None and val_b:
                    symbol_occurrences.append((code_line_no + 1, "LAYER", val_b))
            elif current_section == "ENTITIES":
                if code == 2 and current_entity in ("INSERT", "DIMENSION"):
                    symbol_occurrences.append((code_line_no + 1, "BLOCK", val_b))
                elif code == 3 and current_entity in ("DIMENSION", "LEADER", "TOLERANCE") and val_b:
                    symbol_occurrences.append((code_line_no + 1, "DIMSTYLE", val_b))
                elif code == 8 and current_entity is not None:
                    symbol_occurrences.append((code_line_no + 1, "LAYER", val_b))
                elif code == 6 and current_entity is not None:
                    symbol_occurrences.append((code_line_no + 1, "LTYPE", val_b))
                elif code == 7 and current_entity is not None:
                    symbol_occurrences.append((code_line_no + 1, "STYLE", val_b))
                elif code == 1001 and current_entity is not None and val_b:
                    symbol_occurrences.append((code_line_no + 1, "APPID", val_b))
                elif code == 1003 and current_entity is not None and val_b:
                    symbol_occurrences.append((code_line_no + 1, "LAYER", val_b))
            elif current_section == "OBJECTS":
                if code == 6 and current_entity == "MLINESTYLE" and val_b:
                    symbol_occurrences.append((code_line_no + 1, "LTYPE", val_b))
                elif code == 8 and current_entity in ("LAYER_FILTER", "LAYER_INDEX") and val_b:
                    symbol_occurrences.append((code_line_no + 1, "LAYER", val_b))
                elif code == 1001 and current_entity is not None and val_b:
                    symbol_occurrences.append((code_line_no + 1, "APPID", val_b))
                elif code == 1003 and current_entity is not None and val_b:
                    symbol_occurrences.append((code_line_no + 1, "LAYER", val_b))

    unpaired_trailing_line = (not has_eof) and (bad_group_code_line is None) and (i < len(lines))
    any_unclosed_table = table_open or unclosed_table
    framing_ok = (
        bad_group_code_line is None
        and not unpaired_trailing_line
        and not section_open
        and not any_unclosed_table
        and has_eof
        and len(seen_sections) > 0
    )
    checks.append({"name": "dxf_pair_and_section_framing", "passed": framing_ok})
    if bad_group_code_line is not None:
        reasons.append(f"Corrupted DXF group-code integer at line {bad_group_code_line}")
    if unpaired_trailing_line:
        reasons.append("Odd-line truncation: unpaired trailing DXF line")
    if section_open:
        reasons.append("Unclosed DXF SECTION (missing ENDSEC)")
    if any_unclosed_table:
        reasons.append("Unclosed DXF TABLE (missing ENDTAB)")
    if not has_eof:
        reasons.append("DXF missing EOF marker")
    if len(seen_sections) == 0:
        reasons.append("DXF contains no valid SECTION block")

    checks.append({"name": "dxf_no_duplicate_acadver", "passed": not duplicate_acadver})
    if duplicate_acadver:
        reasons.append("Duplicate $ACADVER declaration detected in HEADER section")

    checks.append({"name": "dxf_no_duplicate_dwgcodepage", "passed": not duplicate_dwgcodepage})
    if duplicate_dwgcodepage:
        reasons.append("Duplicate $DWGCODEPAGE declaration detected in HEADER section")

    checks.append({"name": "dxf_no_nan_inf_coords", "passed": nan_inf_coord_line is None})
    if nan_inf_coord_line is not None:
        reasons.append(f"Non-finite coordinate value (NAN/INF) detected at line {nan_inf_coord_line}")

    checks.append({"name": "dxf_insunits_in_header_only", "passed": not insunits_outside_header})
    if insunits_outside_header:
        reasons.append("$INSUNITS variable appeared outside HEADER section")

    checks.append(
        {"name": "dxf_tables_no_illegal_gc65", "passed": illegal_tables_gc65_line is None}
    )
    if illegal_tables_gc65_line is not None:
        reasons.append(
            f"Illegal group code 65 inside non-VPORT TABLES record at line {illegal_tables_gc65_line}"
        )

    # 4. Dispatch by $ACADVER profile
    profile_id = _classify_profile(acadver)
    effective_encoding = "unknown"
    out_of_scope = False

    if profile_id == "DXF-PUNK-FAIL-CLOSED":
        if acadver is not None:
            sole_failure = len(reasons) == 0 and all(bool(c.get("passed")) for c in checks)
            out_of_scope = sole_failure
            checks.append({"name": "dxf_acadver_supported", "passed": False, "measured": acadver})
            reasons.append(f"Unknown/unsupported $ACADVER '{acadver}' (DXF-PUNK-FAIL-CLOSED)")
        else:
            checks.append({"name": "dxf_acadver_present", "passed": False})
            reasons.append("Missing $ACADVER in HEADER section (DXF-PUNK-FAIL-CLOSED)")

    elif profile_id == "DXF-P0-LEGACY-ASCII":
        effective_encoding = dwgcodepage.lower() if dwgcodepage else "ansi_1252"
        checks.append({"name": "dxf_p0_no_utf8_bom", "passed": not has_utf8_bom})
        if has_utf8_bom:
            reasons.append("UTF-8 BOM rejected in DXF-P0-LEGACY-ASCII profile")
        p0_ascii_ok = not any(b >= 0x80 for b in body)
        checks.append({"name": "dxf_p0_strict_ascii", "passed": p0_ascii_ok})
        if not p0_ascii_ok:
            reasons.append("Non-ASCII byte (>= 0x80) rejected in DXF-P0-LEGACY-ASCII profile")
        if not insunits_present:
            advisories.append("$INSUNITS absent (advisory for legacy DXF-P0)")

    elif profile_id == "DXF-P1-CODEPAGE":
        cp = dwgcodepage if dwgcodepage else "ANSI_1252"
        decl = _classify_dwgcodepage(dwgcodepage)
        is_cp932 = decl == "CP932"
        effective_encoding = "cp932" if is_cp932 else cp.lower()

        checks.append({"name": "dxf_p1_no_utf8_bom", "passed": not has_utf8_bom})
        if has_utf8_bom:
            reasons.append("UTF-8 BOM rejected in DXF-P1-CODEPAGE profile")

        checks.append({"name": "dxf_p1_dwgcodepage_recognized", "passed": decl != "UNRECOGNIZED"})
        if decl == "UNRECOGNIZED":
            reasons.append(
                f"Unrecognized $DWGCODEPAGE value '{cp}' (non-ASCII or an inexact CP932-family name)"
            )
        elif decl == "ABSENT":
            advisories.append(
                "$DWGCODEPAGE absent: encoding undeclared; CP932 byte validation not run, "
                "symbol names decoded as CP932"
            )

        if is_cp932:
            bad_off = _validate_cp932_bytes(body)
            checks.append({"name": "dxf_p1_cp932_valid_bytes", "passed": bad_off is None})
            if bad_off is not None:
                reasons.append(
                    f"Invalid CP932 byte sequence at offset {bad_off} under declared $DWGCODEPAGE={cp}"
                )

        if non_ascii_val_lines:
            all_strict_utf8 = True
            any_line_utf8_jp = False
            total_cjk = 0
            for _, vb in non_ascii_val_lines:
                try:
                    s = vb.decode("utf-8", errors="strict")
                    c = _count_utf8_cjk_chars(s)
                    total_cjk += c
                    if c >= 2:
                        any_line_utf8_jp = True
                except UnicodeDecodeError:
                    all_strict_utf8 = False
            utf8_mismatch = any_line_utf8_jp or (all_strict_utf8 and total_cjk >= 2)
            checks.append(
                {"name": "dxf_p1_no_utf8_codepage_mismatch", "passed": not utf8_mismatch}
            )
            if utf8_mismatch:
                reasons.append(
                    f"UTF-8 multi-byte Japanese payload detected under legacy $ACADVER={acadver or '?'} / $DWGCODEPAGE={cp} (may cause mojibake/AUDIT errors in AutoCAD)"
                )

        if not insunits_present:
            advisories.append("$INSUNITS absent (advisory warning, non-fatal for DXF-P1 / R12)")

    elif profile_id == "DXF-P2-UTF8":
        effective_encoding = "utf-8"
        try:
            body.decode("utf-8", errors="strict")
            utf8_ok = True
        except UnicodeDecodeError:
            utf8_ok = False
        checks.append({"name": "dxf_p2_strict_utf8", "passed": utf8_ok})
        if not utf8_ok:
            reasons.append(
                f"Non-UTF-8 byte sequence detected under {acadver or 'AC1021+'} (DXF-P2-UTF8 requires strict UTF-8)"
            )
        if not insunits_present:
            advisories.append("$INSUNITS absent (advisory)")

    # 5. CP932/UTF-8-aware symbol table name validation (dxf_valid_symbol_names)
    if profile_id in ("DXF-P0-LEGACY-ASCII", "DXF-P1-CODEPAGE", "DXF-P2-UTF8"):
        sym_cp = _resolve_symbol_codepage(profile_id, dwgcodepage)
        r12_strict = _is_r12_strict_symbol_rules(profile_id, acadver)
        reason_code = (
            "DXF_INVALID_SYMBOL_NAME_P2"
            if profile_id == "DXF-P2-UTF8"
            else "DXF_INVALID_SYMBOL_NAME_P1"
        )
        first_violation: tuple[int, str, str] | None = None
        violation_count = 0
        for line_no, ns, vb in symbol_occurrences:
            detail = _check_symbol_name_bytes(ns, vb, sym_cp, r12_strict)
            if detail is not None:
                violation_count += 1
                if first_violation is None:
                    first_violation = (line_no, ns, detail)
        sym_ok = violation_count == 0
        checks.append({"name": "dxf_valid_symbol_names", "passed": sym_ok})
        if first_violation is not None:
            ln, ns, detail = first_violation
            reasons.append(
                f"{reason_code}: invalid {ns} symbol name at line {ln} ({detail}; total {violation_count} violation(s))"
            )

    return {
        "profile_id": profile_id,
        "acadver": acadver,
        "dwgcodepage": dwgcodepage,
        "effective_encoding": effective_encoding,
        "insunits_present": insunits_present,
        "advisories": advisories,
        "checks": checks,
        "reasons": reasons,
        "out_of_scope": out_of_scope,
    }
