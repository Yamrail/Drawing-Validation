#!/usr/bin/env python3
"""GEOM_PRECHECK_V1 - Gate 1 (Ingress) Pre-LLM quarantine & geometry precheck CLI.

Zero external dependencies (Python 3.11+ standard library only).
Runs BEFORE any LLM or downstream solver to quarantine dirty raw inputs:
  - Encoding/line-ending quarantine: rejects Shift-JIS / invalid UTF-8, NUL bytes,
    CRLF / bare CR, and disallowed ASCII control characters.
  - Strict JSON quarantine: rejects duplicate keys and NaN / Infinity.
  - Minimal geometry metadata precheck:
      * STEP (.step/.stp): ISO-10303-21 header/footer, explicit unit entity,
        rejects open-shell-only (non-manifold) without CLOSED_SHELL / MANIFOLD_SOLID_BREP.
      * DXF (.dxf): Deterministic Version-Profile Validator (MC0.0 -> AC1032, Binary DXF
        sentinel+SECTION/EOF, $DWGCODEPAGE/UTF-8 enforcement, TABLES framing; $INSUNITS advisory).
      * STL (.stl): ASCII solid..endsolid with facet normal, or binary STL exact size check.
      * JWW (.jww): JWW binary header signature ('JwwData.').

Emits `yamrail.geom_precheck.v1` JSON receipt containing `input_sha256` and
`geom_precheck_status` ('PASS' | 'REJECT' | 'OUT_OF_SCOPE' | 'ERROR') for cryptographic
hash-chain binding into Gate 3 (`python/sieve_gate.py --geom-receipt`).

Exit Codes:
  0  = PASS
  10 = REJECT (quarantined input)
  11 = OUT_OF_SCOPE (unknown $ACADVER as sole failure)
  12 = ERROR (unreadable / missing file / invalid arguments)
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import math
import re
import struct
import sys
from pathlib import Path
from typing import Any

try:
    from dxf_profile import validate_dxf_by_version_profile
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from dxf_profile import validate_dxf_by_version_profile
from pathguard import (
    MAX_INPUT_BYTES,
    MAX_JSON_BYTES,
    ReadError,
    hostile_reason,
    paths_alias,
    read_capped,
    write_atomic,
)
from yr_common import UsageErrorParser, strict_json_loads, utf8_lossy

__all__ = ["GEOM_PRECHECK_SCHEMA", "EXIT_CODES", "precheck_input"]

GEOM_PRECHECK_SCHEMA = "yamrail.geom_precheck.v1"
EXIT_CODES = {"PASS": 0, "REJECT": 10, "OUT_OF_SCOPE": 11, "ERROR": 12}
VALID_KINDS = ("auto", "text", "json", "step", "dxf", "stl", "jww")

_DISALLOWED_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _detect_kind(path: Path, kind: str) -> str:
    if kind != "auto":
        return kind
    ext = path.suffix.lower()
    if ext == ".json":
        return "json"
    if ext in (".step", ".stp"):
        return "step"
    if ext == ".dxf":
        return "dxf"
    if ext == ".stl":
        return "stl"
    if ext == ".jww":
        return "jww"
    return "text"


def _strict_json_loads(raw: str) -> Any:
    return strict_json_loads(raw)


_ASCII_UPPER = {i: i - 32 for i in range(97, 123)}


def _ascii_upper(text: str) -> str:
    """ASCII-only upper-casing (str.upper() would also fold e.g. U+017F to 'S')."""
    return text.translate(_ASCII_UPPER)


def _check_text_hygiene(raw_bytes: bytes, checks: list[dict[str, Any]], reasons: list[str]) -> str | None:
    has_nul = b"\x00" in raw_bytes
    checks.append({"name": "no_nul_bytes", "passed": not has_nul})
    if has_nul:
        reasons.append("NUL byte (0x00) detected in text/CAD payload")

    try:
        text = raw_bytes.decode("utf-8", errors="strict")
        checks.append({"name": "strict_utf8", "passed": True})
    except UnicodeDecodeError as exc:
        checks.append({"name": "strict_utf8", "passed": False})
        reasons.append(f"Invalid UTF-8 (possible Shift-JIS/binary corruption): {exc}")
        return None

    has_cr = "\r" in text
    checks.append({"name": "lf_only_no_crlf", "passed": not has_cr})
    if has_cr:
        reasons.append("CR/CRLF line ending detected (LF-only required)")

    ctrl_match = _DISALLOWED_CTRL_RE.search(text)
    checks.append({"name": "no_control_chars", "passed": ctrl_match is None})
    if ctrl_match is not None:
        reasons.append(f"Disallowed ASCII control char 0x{ord(ctrl_match.group(0)):02x} detected")

    return text


def precheck_input(input_path: Path, kind: str = "auto") -> dict[str, Any]:
    """Run Gate 1 quarantine & minimal geometry precheck on a single raw input file."""
    if kind not in VALID_KINDS:
        raise ValueError(f"Unsupported kind '{kind}'. Choose from {VALID_KINDS}")

    t_start = _utc_now_iso()
    p = Path(input_path)
    checks: list[dict[str, Any]] = []
    reasons: list[str] = []

    try:
        raw_bytes = read_capped(p, MAX_INPUT_BYTES)
    except ReadError as exc:
        t_end = _utc_now_iso()
        return {
            "schema": GEOM_PRECHECK_SCHEMA,
            "input_path": str(p).replace("\\", "/"),
            "gate_stage": "GATE_1_INGRESS_GEOM",
            "input_kind": kind,
            "input_bytes": 0,
            "input_sha256": None,
            "geom_precheck_status": "ERROR",
            "verdict": "INCONCLUSIVE",
            "exit_code": EXIT_CODES["ERROR"],
            "violated_rule": "INPUT_UNREADABLE",
            "retryable": False,
            "checks": [{"name": "file_readable", "passed": False}],
            "reasons": [f"Input unreadable: {exc}"],
            "time_anchor": {"retrieval_time": t_start, "execution_time": t_start, "receipt_time": max(t_start, t_end)},
            "authority_effect": "NONE",
            "canonical_effect": "NONE",
            "human_gate": "NOT_EXECUTED",
            "external_effect_allowed": False,
        }

    input_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    eff_kind = _detect_kind(p, kind)

    dxf_profile_obj: dict[str, Any] | None = None
    out_of_scope = False

    if len(raw_bytes) == 0:
        checks.append({"name": "non_empty_file", "passed": False})
        reasons.append("Input file is 0 bytes")
    else:
        checks.append({"name": "non_empty_file", "passed": True})

        if eff_kind == "dxf":
            dxf_res = validate_dxf_by_version_profile(raw_bytes)
            checks.extend(dxf_res["checks"])
            reasons.extend(dxf_res["reasons"])
            out_of_scope = bool(dxf_res["out_of_scope"])
            dxf_profile_obj = {
                "profile_id": dxf_res["profile_id"],
                "acadver": dxf_res["acadver"],
                "dwgcodepage": dxf_res["dwgcodepage"],
                "effective_encoding": dxf_res["effective_encoding"],
                "insunits_present": dxf_res["insunits_present"],
                "advisories": dxf_res["advisories"],
            }

        elif eff_kind == "jww":
            has_sig = raw_bytes.startswith(b"JwwData.")
            checks.append({"name": "jww_signature", "passed": has_sig})
            if not has_sig:
                reasons.append("Missing JWW binary signature 'JwwData.'")

        elif eff_kind == "stl":
            # Detect ASCII vs binary STL
            is_ascii = raw_bytes.lstrip(b" \t\n\x0c\r").startswith(b"solid") and b"facet normal" in raw_bytes and b"endsolid" in raw_bytes
            if is_ascii:
                txt = _check_text_hygiene(raw_bytes, checks, reasons)
                if txt is not None:
                    has_facet = "facet normal" in txt and "endsolid" in txt
                    checks.append({"name": "stl_ascii_structure", "passed": has_facet})
                    if not has_facet:
                        reasons.append("ASCII STL missing facet normal / endsolid")
            else:
                if len(raw_bytes) < 84:
                    checks.append({"name": "stl_binary_size", "passed": False})
                    reasons.append("Binary STL smaller than 84-byte header")
                else:
                    n_tri = struct.unpack("<I", raw_bytes[80:84])[0]
                    expected_len = 84 + 50 * n_tri
                    ok_stl = (n_tri >= 1) and (len(raw_bytes) == expected_len)
                    checks.append({"name": "stl_binary_size", "passed": ok_stl, "triangles": n_tri})
                    if not ok_stl:
                        reasons.append(f"Binary STL invalid triangle count/size (n_tri={n_tri}, bytes={len(raw_bytes)}, expected={expected_len})")

        else:
            txt = _check_text_hygiene(raw_bytes, checks, reasons)
            if txt is not None:
                if eff_kind == "json" and len(raw_bytes) > MAX_JSON_BYTES:
                    checks.append({"name": "strict_json_parse", "passed": False})
                    reasons.append(f"Strict JSON validation failed: JSON input exceeds the {MAX_JSON_BYTES} byte limit")
                elif eff_kind == "json":
                    try:
                        _strict_json_loads(txt)
                        checks.append({"name": "strict_json_parse", "passed": True})
                    except (ValueError, json.JSONDecodeError, RecursionError) as exc:
                        checks.append({"name": "strict_json_parse", "passed": False})
                        reasons.append(f"Strict JSON validation failed: {exc}")

                elif eff_kind == "step":
                    up = _ascii_upper(txt)
                    has_hdr = "ISO-10303-21;" in up and "END-ISO-10303-21;" in up
                    has_unit = any(tok in up for tok in ("SI_UNIT", "LENGTH_UNIT", "CONVERSION_BASED_UNIT"))
                    has_solid = any(tok in up for tok in ("MANIFOLD_SOLID_BREP", "CLOSED_SHELL"))
                    has_open_only = ("OPEN_SHELL" in up) and (not has_solid)
                    checks.extend([
                        {"name": "step_iso_framing", "passed": has_hdr},
                        {"name": "step_unit_present", "passed": has_unit},
                        {"name": "step_manifold_solid", "passed": has_solid and not has_open_only},
                    ])
                    if not has_hdr:
                        reasons.append("STEP missing ISO-10303-21 header/footer")
                    if not has_unit:
                        reasons.append("STEP missing unit declaration (SI_UNIT/LENGTH_UNIT/CONVERSION_BASED_UNIT)")
                    if not has_solid or has_open_only:
                        reasons.append("STEP missing MANIFOLD_SOLID_BREP/CLOSED_SHELL (possible non-manifold / open shell)")

    passed = len(reasons) == 0 and all(c["passed"] for c in checks)
    if passed:
        status = "PASS"
    elif out_of_scope:
        status = "OUT_OF_SCOPE"
    else:
        status = "REJECT"
    t_end = _utc_now_iso()
    if t_end < t_start:
        t_end = t_start

    rule: str | None
    if status == "PASS":
        rule = None
    elif status == "OUT_OF_SCOPE":
        rule = "GATE_1_DXF_UNKNOWN_ACADVER"
    else:
        rule = "GATE_1_QUARANTINE_REJECT"
    rec = {
        "schema": GEOM_PRECHECK_SCHEMA,
        "gate_stage": "GATE_1_INGRESS_GEOM",
        "input_path": str(p).replace("\\", "/"),
        "input_kind": eff_kind,
        "input_bytes": len(raw_bytes),
        "input_sha256": input_sha256,
        "geom_precheck_status": status,
        "verdict": "ACCEPT" if status == "PASS" else status,
        "exit_code": EXIT_CODES[status],
        "violated_rule": rule,
        "retryable": status != "PASS",
        "checks": checks,
        "reasons": reasons,
        "time_anchor": {
            "retrieval_time": t_start,
            "execution_time": t_start,
            "receipt_time": t_end,
        },
        "authority_effect": "NONE",
        "canonical_effect": "NONE",
        "human_gate": "NOT_EXECUTED",
        "external_effect_allowed": False,
    }
    if dxf_profile_obj is not None:
        rec["dxf_profile"] = dxf_profile_obj
    return rec


def main(argv: list[str] | None = None) -> int:
    """Fail-closed boundary: any unexpected error is exit 12 with a record, never a traceback / exit 1."""
    try:
        return _main(argv)
    except SystemExit:
        raise
    except Exception as exc:  # noqa: BLE001 - deliberate fail-closed catch-all
        rec = {
            "schema": "yamrail.geom_precheck.v1",
            "gate_stage": "GATE_1_INGRESS_GEOM",
            "geom_precheck_status": "ERROR",
            "verdict": "INCONCLUSIVE",
            "exit_code": 12,
            "violated_rule": "UNHANDLED_GATE_ERROR",
            "retryable": False,
            "checks": [{"name": "no_unhandled_error", "passed": False}],
            "reasons": [f"Unhandled error: {type(exc).__name__}"],
            "authority_effect": "NONE",
            "canonical_effect": "NONE",
            "human_gate": "NOT_EXECUTED",
            "external_effect_allowed": False,
        }
        print(json.dumps(rec, ensure_ascii=False, indent=2))
        print(f"[ERROR] unhandled error: {type(exc).__name__}", file=sys.stderr)
        return 12


def _main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass

    ap = UsageErrorParser(description="Gate 1 (Ingress) Pre-LLM quarantine & geometry precheck CLI.")
    from yr_common import nonempty_path

    ap.add_argument("input_file", type=nonempty_path, help="Path to raw input file to quarantine-check")
    ap.add_argument("--kind", choices=VALID_KINDS, default="auto", help="Explicit input format (default: auto)")
    ap.add_argument("--json-out", type=nonempty_path, help="Optional path to write yamrail.geom_precheck.v1 receipt JSON")
    args = ap.parse_args(argv)

    receipt = precheck_input(Path(args.input_file), kind=args.kind)
    final_rc = int(receipt["exit_code"])
    if args.json_out:
        out_p = Path(args.json_out)
        hostile = False
        note: tuple[str, str, str] | None = None
        why = hostile_reason(out_p)
        if why is not None:
            hostile = True
            note = ("GEOM_OUT_HOSTILE_PATH", "json_out_safe_path", f"--json-out refused: {why}")
        elif paths_alias(out_p, args.input_file):
            note = (
                "JSON_OUT_COLLISION",
                "json_out_no_collision",
                "--json-out must not alias the input file (same path, hard link, symlink or junction)",
            )
        else:
            rendered_ok = json.dumps(receipt, ensure_ascii=False, indent=2, allow_nan=False)
            try:
                write_atomic(out_p, utf8_lossy(rendered_ok + "\n"))
            except OSError as exc:
                note = ("JSON_OUT_WRITE_FAILED", "json_out_written", f"--json-out receipt could not be written: {exc}")
        if note is not None:
            rule, check, reason = note
            print(f"[ERROR] {reason}", file=sys.stderr)
            receipt["checks"].append({"name": check, "passed": False})
            receipt["reasons"].append(reason)
            if hostile:
                receipt.update(geom_precheck_status="ERROR", verdict="SECURITY_VIOLATION", exit_code=13,
                               violated_rule=rule, retryable=False)
                final_rc = 13
            elif final_rc == 0:
                receipt.update(geom_precheck_status="ERROR", verdict="INCONCLUSIVE", exit_code=12,
                               violated_rule=rule, retryable=True)
                final_rc = 12
    print(json.dumps(receipt, ensure_ascii=False, indent=2, allow_nan=False))
    return final_rc


if __name__ == "__main__":
    sys.exit(main())
