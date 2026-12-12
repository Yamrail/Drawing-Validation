#!/usr/bin/env python3
"""CAD_QUARANTINE_V1 - Gate 1 (Ingress) deterministic quarantine for JWW / SFC / P21 (stage 1).

Zero external dependencies (Python 3.11+ standard library only). Rust twin: `dxf-gate cad-quarantine`
(`rust/dxf-gate/src/cad_quarantine.rs`); the two implementations must produce identical receipts
(apart from `time_anchor`) - see `tests/test_cad_quarantine.py`.

Formats and scope (see docs/CAD_QUARANTINE.md):
  * JWW (.jww, Jw_cad binary, version 700 only): full parse to the end of the file. Text entities
    (CDataMoji and the text inside CDataSunpou) on a hidden layer group or hidden layer are
    *withheld* (reported by hash, never echoed); the rest is *visible text*.
  * SFC / P21 (SXF, ISO 10303-21 family): comment layer only. Free comments (`/* ... */` that are not
    `/*SXF ... SXF*/` blocks and not inside a quoted string) are withheld. Annotation strings inside the
    SXF entities are NOT extracted.

Withheld items are advisories: a file that is structurally valid and has withheld items still exits 0.

Exit codes (same precedence as every other command: 13 > 11 > 10 > 12 > 0):
  0 PASS, 10 REJECT (malformed / not parseable), 11 OUT_OF_SCOPE (JWW version other than 700),
  12 ERROR (unreadable input, usage error, receipt not writable), 13 SECURITY_VIOLATION (hostile output path).
"""

from __future__ import annotations

import hashlib
import json
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    from dxf_profile import _decode_cp932_strict, _validate_cp932_bytes
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from dxf_profile import _decode_cp932_strict, _validate_cp932_bytes
from pathguard import (
    MAX_INPUT_BYTES,
    ReadError,
    hostile_reason,
    paths_alias,
    read_capped,
    write_atomic,
)
from yr_common import UsageErrorParser, nonempty_path, utf8_lossy

SCHEMA = "yamrail.geom_precheck.v1"
EXIT_CODES = {"PASS": 0, "REJECT": 10, "OUT_OF_SCOPE": 11, "ERROR": 12}
VALID_FORMATS = ("auto", "jww", "sfc", "p21")
MAX_WITHHELD_LISTED = 10000
JWW_SUPPORTED_VERSION = 700


class Hold(Exception):
    """Structural failure. `reason` is a stable code, `off` the byte offset."""

    def __init__(self, reason: str, off: int):
        super().__init__(reason)
        self.reason = reason
        self.off = off


class Reader:
    def __init__(self, data: bytes):
        self.d = data
        self.p = 0

    def _u(self, n: int, fmt: str):
        if self.p + n > len(self.d):
            raise Hold("truncated", self.p)
        v = struct.unpack_from(fmt, self.d, self.p)[0]
        self.p += n
        return v

    def dw(self) -> int:
        return self._u(4, "<I")

    def wd(self) -> int:
        return self._u(2, "<H")

    def u8(self) -> int:
        return self._u(1, "<B")

    def dbl(self) -> float:
        return self._u(8, "<d")

    def skip(self, n: int) -> None:
        if self.p + n > len(self.d):
            raise Hold("truncated", self.p)
        self.p += n

    def cstring(self) -> bytes:
        o = self.p
        n = self.u8()
        if n == 0xFF:
            n = self.wd()
        if self.p + n > len(self.d):
            raise Hold("cstring_len_exceeds", o)
        b = self.d[self.p:self.p + n]
        self.p += n
        return b


def _parse_header(r: Reader) -> dict[str, Any]:
    d = r.d
    if d[:8] != b"JwwData.":
        raise Hold("bad_magic", 0)
    r.p = 8
    ver = r.dw()
    if ver != JWW_SUPPORTED_VERSION:
        raise Hold("unsupported_version", 8)
    r.cstring()  # memo
    r.skip(8)  # paper size, write group
    groups = []
    for _ in range(16):
        state = r.dw()
        r.skip(4)  # write layer
        r.skip(8)  # scale
        prot = r.dw()
        lay = []
        for _ in range(16):
            lay.append((r.dw(), r.dw()))
        groups.append({"state": state, "prot": prot, "lay": lay})
    r.skip(14 * 4 + 5 * 4 + 4 + 4)  # dummies, sunpou values, dummy, max width
    r.skip(8 * 3)
    r.skip(4 + 4)
    r.skip(8 * 5)
    for _ in range(16 * 16):
        r.cstring()
    for _ in range(16):
        r.cstring()
    r.skip(8 * 2 + 4 + 8 * 3 + 4 + 8 * 6)  # kage / tenkuu / genten / hanni
    r.skip(8 * (3 * 8 + 4))  # zoom / jump
    r.skip(3 * 8 + 4 + 2 * 8 + 8 + 4)
    r.skip(10 * 8 + 8)  # fukusen
    r.skip(10 * 8)  # pens
    r.skip(10 * 16)
    r.skip(8 * 16)
    r.skip(5 * 20)
    r.skip(4 * 16)
    r.skip(12 * 4)  # flags
    r.skip(4 * 4 + 9 * 8)  # eye
    r.skip(2 * 4)  # solid
    r.skip(257 * 8)
    for _ in range(257):
        r.cstring()
        r.skip(4 + 4 + 8)
    r.skip(33 * 16)
    for _ in range(33):
        r.cstring()
        r.skip(4 + 80)
    r.skip(10 * 28)
    r.skip(8 * 3 + 4 * 2 + 8 * 2 + 4 + 8 * 6)
    return {"groups": groups}


def _base(r: Reader) -> dict[str, int]:
    r.skip(4)  # group
    pstyle = r.u8()
    r.skip(2 + 2)  # pen colour, pen width
    lay = r.wd()
    lgrp = r.wd()
    r.skip(2)  # flag
    return {"pstyle": pstyle, "lay": lay, "lgrp": lgrp}


def _read_moji(r: Reader, b: dict[str, int]) -> bytes:
    r.skip(8 * 4)
    r.skip(4)
    r.skip(8 * 3)
    r.skip(8)
    r.cstring()  # font
    return r.cstring()


def _read_body(r: Reader, name: bytes, b: dict[str, int]):
    """Consume one entity body. Returns (is_list, member_count, text_bytes_or_None)."""
    if name == b"CDataSen":
        r.skip(8 * 4)
    elif name == b"CDataEnko":
        r.skip(8 * 7 + 4)
    elif name == b"CDataTen":
        r.skip(8 * 2 + 4)
        if b["pstyle"] == 100:
            r.skip(4 + 8 + 8)
    elif name == b"CDataMoji":
        return False, 0, _read_moji(r, b)
    elif name == b"CDataBlock":
        r.skip(8 * 2 + 8 * 2 + 8 + 4)
    elif name == b"CDataSunpou":
        inner = _base(r)
        r.skip(8 * 4)  # sen
        inner = _base(r)
        text = _read_moji(r, inner)
        r.skip(2)
        for _ in range(2):  # two Sen
            _base(r)
            r.skip(8 * 4)
        for _ in range(4):  # four Ten
            tb = _base(r)
            r.skip(8 * 2 + 4)
            if tb["pstyle"] == 100:
                r.skip(4 + 8 + 8)
        return False, 0, text
    elif name == b"CDataList":
        r.skip(4 + 4 + 4)
        r.cstring()
        m = r.wd()
        if m == 0xFFFF:
            m = r.dw()
        return True, m, None
    else:
        raise Hold("unsupported_class", r.p)
    return False, 0, None


def parse_jww(raw: bytes) -> list[dict[str, Any]]:
    """Parse a version-700 JWW file completely. Returns the text items in stream order.

    Each item: {source: 'moji'|'dimension', offset, lgrp, lay, text: bytes, reasons: [..]}
    Raises Hold on any structural problem (fail-closed).
    """
    r = Reader(raw)
    hdr = _parse_header(r)
    groups = hdr["groups"]
    c = r.wd()  # top-level entity count
    if c == 0xFFFF:
        c = r.dw()
    classes: dict[int, bytes] = {}
    idx = 1
    pend = 0
    counted_list_count = False  # the block-definition count WORD has been read
    block_defs = 0
    top_n = 0
    lists_n = 0
    items: list[dict[str, Any]] = []
    n = len(raw)
    while r.p < n:
        off = r.p
        t = r.wd()
        if t == 0:
            if not counted_list_count and top_n == c:
                counted_list_count = True  # block-definition count 0
            continue
        if t == 0xFFFF:
            r.wd()  # schema
            ln = r.wd()
            if not 3 <= ln <= 40 or r.p + ln > n:
                raise Hold("bad_class_tag", off)
            name = bytes(raw[r.p:r.p + ln])
            r.p += ln
            classes[idx] = name
            j = idx
            idx += 1
        elif t in (0x7FFF, 0xFF7F):
            j = r.dw() & 0x7FFFFFFF
        elif t & 0x8000:
            j = t & 0x7FFF
        else:
            # the block-definition count WORD that precedes the first list
            if counted_list_count:
                raise Hold("unknown_tag", off)
            if r.p + 2 <= n:
                nxt = struct.unpack_from("<H", raw, r.p)[0]
                if nxt == 0 or nxt == 0xFFFF or nxt & 0x8000:
                    counted_list_count = True
                    block_defs = t
                    continue
            raise Hold("unknown_tag", off)
        name = classes.get(j)
        if name is None:
            raise Hold("undefined_class_ref", off)
        if name == b"CDataList":
            if pend:
                raise Hold("block_member_count_mismatch", off)
        elif pend:
            pend -= 1
        if name == b"CDataList":
            lists_n += 1
        elif not counted_list_count:
            top_n += 1
        b = _base(r)
        is_list, members, text = _read_body(r, name, b)
        idx += 1
        if is_list:
            pend = members
        if text is not None:
            if b["lgrp"] > 15 or b["lay"] > 15:
                raise Hold("layer_index_out_of_range", off)
            src = "moji" if name == b"CDataMoji" else "dimension"
            g = groups[b["lgrp"]]
            ls = g["lay"][b["lay"]][0]
            reasons: list[str] = []
            if g["state"] == 0:
                reasons.append("hidden_group")
            elif ls == 0:
                reasons.append("hidden_layer")
            if g["prot"] != 0 or g["lay"][b["lay"]][1] != 0:
                reasons.append("protected")
            items.append({"source": src, "offset": off, "lgrp": b["lgrp"], "lay": b["lay"], "text": text, "reasons": reasons})
    if pend:
        raise Hold("block_member_count_mismatch_at_eof", r.p)
    if not counted_list_count:
        raise Hold("block_definition_count_missing", r.p)
    if top_n != c:
        raise Hold("entity_count_mismatch", r.p)
    if lists_n != block_defs:
        raise Hold("block_definition_count_mismatch", r.p)
    return items


def _scan_sxf(raw: bytes) -> list[dict[str, Any]]:
    """Return free comments in stream order. Raises Hold on an unterminated comment or string."""
    out: list[dict[str, Any]] = []
    n = len(raw)
    i = 0
    in_str = False
    while i < n:
        c = raw[i]
        if c == 0x27:  # '
            in_str = not in_str
            i += 1
            continue
        if not in_str and c == 0x2F and i + 1 < n and raw[i + 1] == 0x2A:  # /*
            if raw[i + 2:i + 5] == b"SXF":
                end = raw.find(b"SXF*/", i + 5)
                if end < 0:
                    raise Hold("unterminated_sxf_block", i)
                i = end + 5
                continue
            end = raw.find(b"*/", i + 2)
            if end < 0:
                raise Hold("unterminated_comment", i)
            out.append({"source": "comment", "offset": i, "text": raw[i + 2:end], "reasons": ["free_comment"]})
            i = end + 2
            continue
        i += 1
    if in_str:
        raise Hold("unterminated_string", n)
    return out


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _norm_line(s: str) -> str:
    return s.replace("\r", " ").replace("\n", " ")


def _detect_format(path: Path, fmt: str) -> str | None:
    if fmt != "auto":
        return fmt
    ext = path.suffix.lower()
    return {".jww": "jww", ".sfc": "sfc", ".p21": "p21"}.get(ext)


def _base_record(path: Path, eff: str, raw: bytes | None, t_start: str) -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "gate_stage": "GATE_1_INGRESS_GEOM",
        "input_path": str(path).replace("\\", "/"),
        "input_kind": eff,
        "input_bytes": len(raw) if raw is not None else 0,
        "input_sha256": _sha(raw) if raw is not None else None,
    }


def _finish(rec: dict[str, Any], status: str, rule: str | None, checks: list, reasons: list, t_start: str) -> dict[str, Any]:
    t_end = max(t_start, _utc_now_iso())
    rec.update({
        "geom_precheck_status": status,
        "verdict": "ACCEPT" if status == "PASS" else status,
        "exit_code": EXIT_CODES[status],
        "violated_rule": rule,
        "retryable": status != "PASS",
        "checks": checks,
        "reasons": reasons,
        "time_anchor": {"retrieval_time": t_start, "execution_time": t_start, "receipt_time": t_end},
        "authority_effect": "NONE",
        "canonical_effect": "NONE",
        "human_gate": "NOT_EXECUTED",
        "external_effect_allowed": False,
    })
    return rec


def quarantine(input_path: Path, fmt: str = "auto") -> tuple[dict[str, Any], list[str] | None]:
    """Return (receipt, visible_lines). visible_lines is None unless the format yields visible text."""
    t_start = _utc_now_iso()
    p = Path(input_path)
    checks: list[dict[str, Any]] = []
    reasons: list[str] = []
    try:
        raw = read_capped(p, MAX_INPUT_BYTES)
    except ReadError as exc:
        rec = _base_record(p, fmt, None, t_start)
        return _finish(rec, "ERROR", "INPUT_UNREADABLE", [{"name": "file_readable", "passed": False}],
                       [f"Input unreadable: {exc}"], t_start), None
    eff = _detect_format(p, fmt)
    if eff is None:
        rec = _base_record(p, fmt, raw, t_start)
        return _finish(rec, "ERROR", "FORMAT_UNDETERMINED", [{"name": "format_determined", "passed": False}],
                       ["Cannot determine the format from the file extension; pass --format"], t_start), None
    rec = _base_record(p, eff, raw, t_start)
    if len(raw) == 0:
        return _finish(rec, "REJECT", "GATE_1_QUARANTINE_REJECT", [{"name": "non_empty_file", "passed": False}],
                       ["Input file is 0 bytes"], t_start), None
    checks.append({"name": "non_empty_file", "passed": True})
    items: list[dict[str, Any]] = []
    status = "PASS"
    rule: str | None = None
    advisories: list[str] = []
    jww_version: int | None = None
    profile = {"jww": "CAD-JWW-V700", "sfc": "CAD-SXF-SFC", "p21": "CAD-SXF-P21"}[eff]
    try:
        if eff == "jww":
            has_sig = raw.startswith(b"JwwData.")
            checks.append({"name": "jww_signature", "passed": has_sig})
            if not has_sig:
                raise Hold("bad_magic", 0)
            ver = struct.unpack_from("<I", raw, 8)[0] if len(raw) >= 12 else None
            if ver is None:
                raise Hold("truncated", 8)
            jww_version = ver
            ok_ver = ver == JWW_SUPPORTED_VERSION
            checks.append({"name": "jww_version_supported", "passed": ok_ver})
            if not ok_ver:
                status, rule = "OUT_OF_SCOPE", "GATE_1_CAD_UNSUPPORTED_VERSION"
                reasons.append(f"JWW version {ver} is not supported (only {JWW_SUPPORTED_VERSION})")
            else:
                items = parse_jww(raw)
                checks.append({"name": "jww_structure_closed", "passed": True})
                bad = None
                for it in items:
                    try:
                        _decode_cp932_strict(it["text"])
                    except UnicodeDecodeError:
                        bad = it["offset"]
                        break
                checks.append({"name": "jww_text_cp932_valid", "passed": bad is None})
                if bad is not None:
                    status, rule = "REJECT", "GATE_1_QUARANTINE_REJECT"
                    reasons.append(f"JWW text is not valid CP932 (entity at byte offset {bad})")
        else:
            hdr_ok = raw.startswith(b"ISO-10303-21;")
            checks.append({"name": "sxf_header_signature", "passed": hdr_ok})
            if not hdr_ok:
                raise Hold("bad_header", 0)
            if eff == "p21":
                nonascii = next((i for i, b in enumerate(raw) if b >= 0x80), None)
                checks.append({"name": "p21_ascii_only", "passed": nonascii is None})
                if nonascii is not None:
                    status, rule = "REJECT", "GATE_1_QUARANTINE_REJECT"
                    reasons.append(f"P21 contains a non-ASCII byte at offset {nonascii}")
            if status == "PASS":
                bad_off = _first_bad_cp932(raw)
                checks.append({"name": "sxf_cp932_valid_bytes", "passed": bad_off is None})
                if bad_off is not None:
                    status, rule = "REJECT", "GATE_1_QUARANTINE_REJECT"
                    reasons.append(f"Invalid CP932 byte sequence at offset {bad_off}")
            if status == "PASS":
                items = _scan_sxf(raw)
                checks.append({"name": "sxf_comments_terminated", "passed": True})
                advisories.append("SFC/P21 annotation strings are not extracted; only the comment layer is checked")
    except Hold as h:
        status, rule = "REJECT", "GATE_1_QUARANTINE_REJECT"
        name = "jww_structure_closed" if eff == "jww" and h.reason not in ("bad_magic",) else (
            "jww_signature" if eff == "jww" else "sxf_comments_terminated" if h.reason.startswith("unterminated") else "sxf_header_signature")
        if not any(c["name"] == name for c in checks):
            checks.append({"name": name, "passed": False})
        reasons.append(f"{eff.upper()} structure rejected: {h.reason} at byte offset {h.off}")
        items = []

    visible: list[str] | None = None
    withheld = [it for it in items if any(r in ("hidden_group", "hidden_layer", "free_comment") for r in it["reasons"])]
    if eff == "jww" and status == "PASS":
        vis_items = [it for it in items if it not in withheld]
        visible = [_norm_line(_decode_cp932_strict(it["text"])) for it in vis_items]
    q: dict[str, Any] = {
        "format": eff,
        "profile_id": profile,
        "jww_version": jww_version,
        "visible_text_count": len(visible) if visible is not None else None,
        "visible_text_sha256": _sha("".join(s + "\n" for s in visible).encode("utf-8")) if visible is not None else None,
        "withheld_count": len(withheld) if status == "PASS" else 0,
        "protected_visible_count": sum(1 for it in items if "protected" in it["reasons"] and it not in withheld) if status == "PASS" else 0,
        "withheld": [],
        "withheld_truncated": False,
        "withheld_text_echoed": False,
        "advisories": advisories,
    }
    if status == "PASS":
        for k, it in enumerate(withheld[:MAX_WITHHELD_LISTED]):
            q["withheld"].append({
                "ordinal": k,
                "offset": it["offset"],
                "source": it["source"],
                "reasons": [r for r in it["reasons"] if r != "protected"],
                "text_bytes": len(it["text"]),
                "text_sha256": _sha(it["text"]),
            })
        q["withheld_truncated"] = len(withheld) > MAX_WITHHELD_LISTED
    rec["cad_quarantine"] = q
    return _finish(rec, status, rule, checks, reasons, t_start), visible


def _first_bad_cp932(raw: bytes) -> int | None:
    return _validate_cp932_bytes(raw)


def main(argv: list[str] | None = None) -> int:
    try:
        return _main(argv)
    except SystemExit:
        raise
    except Exception as exc:  # noqa: BLE001 - deliberate fail-closed catch-all
        rec = {
            "schema": SCHEMA, "gate_stage": "GATE_1_INGRESS_GEOM", "geom_precheck_status": "ERROR",
            "verdict": "INCONCLUSIVE", "exit_code": 12, "violated_rule": "UNHANDLED_GATE_ERROR", "retryable": False,
            "checks": [{"name": "no_unhandled_error", "passed": False}],
            "reasons": [f"Unhandled error: {type(exc).__name__}"],
            "authority_effect": "NONE", "canonical_effect": "NONE", "human_gate": "NOT_EXECUTED",
            "external_effect_allowed": False,
        }
        print(json.dumps(rec, ensure_ascii=False, indent=2))
        print(f"[ERROR] unhandled error: {type(exc).__name__}", file=sys.stderr)
        return 12


def _guard_out(out_p: Path, input_p: Path, rec: dict[str, Any], what: str, tag: str, data: bytes | None, inapplicable: bool = False) -> None:
    """Output-path guards shared with geom-precheck: hostile path -> 13; collision, write failure or an
    inapplicable request -> 12 (only when nothing worse already stands). `data` None means: check only."""
    flag = "--" + what.replace("_", "-")
    why = hostile_reason(out_p)
    note: tuple[str, str, str] | None = None
    hostile = False
    if why is not None:
        hostile = True
        note = (f"{tag}_HOSTILE_PATH", f"{what}_safe_path", f"{flag} refused: {why}")
    elif paths_alias(out_p, input_p):
        note = (f"{tag}_COLLISION", f"{what}_no_collision",
                f"{flag} must not alias the input file (same path, hard link, symlink or junction)")
    elif inapplicable:
        note = (f"{tag}_NOT_APPLICABLE", f"{what}_applicable", f"{flag} is only valid for a format that yields visible text (jww)")
    elif data is not None:
        try:
            write_atomic(out_p, data)
        except OSError as exc:
            note = (f"{tag}_WRITE_FAILED", f"{what}_written", f"{flag} could not be written: {exc}")
    if note is None:
        return
    rule, check, reason = note
    print(f"[ERROR] {reason}", file=sys.stderr)
    rec["checks"].append({"name": check, "passed": False})
    rec["reasons"].append(reason)
    if hostile:
        rec.update(geom_precheck_status="ERROR", verdict="SECURITY_VIOLATION", exit_code=13, violated_rule=rule, retryable=False)
    elif rec["exit_code"] == 0:
        rec.update(geom_precheck_status="ERROR", verdict="INCONCLUSIVE", exit_code=12, violated_rule=rule, retryable=True)


def _main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
    ap = UsageErrorParser(description="Gate 1 deterministic quarantine for JWW / SFC / P21 (stage 1).")
    ap.add_argument("input_file", type=nonempty_path)
    ap.add_argument("--format", choices=VALID_FORMATS, default="auto")
    ap.add_argument("--json-out", type=nonempty_path)
    ap.add_argument("--text-out", type=nonempty_path)
    args = ap.parse_args(argv)
    in_p = Path(args.input_file)
    rec, visible = quarantine(in_p, args.format)
    if args.text_out:
        ok_fmt = rec.get("input_kind") == "jww"
        data = None
        if visible is not None and rec["exit_code"] == 0:
            data = "".join(s + "\n" for s in visible).encode("utf-8")
        _guard_out(Path(args.text_out), in_p, rec, "text_out", "TEXT_OUT", data,
                   inapplicable=(not ok_fmt and rec["exit_code"] in (0, 10, 11)))
    if args.json_out:
        out_p = Path(args.json_out)
        pre_hostile = hostile_reason(out_p) is not None or paths_alias(out_p, in_p)
        data = None
        if not pre_hostile:
            data = utf8_lossy(json.dumps(rec, ensure_ascii=False, indent=2, allow_nan=False) + "\n")
        _guard_out(out_p, in_p, rec, "json_out", "JSON_OUT", data)
    print(json.dumps(rec, ensure_ascii=False, indent=2, allow_nan=False))
    return int(rec["exit_code"])


if __name__ == "__main__":
    sys.exit(main())
