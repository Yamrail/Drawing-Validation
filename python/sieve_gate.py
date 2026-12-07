#!/usr/bin/env python3
"""SIEVE_GATE_V1 - Standardized fail-closed deterministic gate wrapper (v1.1).

Implements the `sieve.gate.v1` contract
with yr.binding/1 non-authority invariants and zero external dependencies
(Python 3.11+ standard library only).

Hardening (DEF-01..DEF-06):
  - Strict JSON parser: rejects duplicate keys (object_pairs_hook), NaN/Infinity
    (parse_constant & parse_float), and RecursionError/OverflowError.
  - Strict boolean checks: degraded_mode / probabilistic_fallback (if present)
    must be boolean False; cadsmith hard_fail must be present and boolean False.
  - Cross-field consistency: ALL present verdict / status / passed fields must
    unanimously pass across every adapter.
  - Byte-level + decoded JSON blind-eval leak guard (UTF-8 / UTF-16LE / UTF-16BE
    on stdio, ALL evidence artifacts regardless of extension, and parsed JSON
    strings/keys), executed EVEN on timeout (Exit 13 > Exit 12).
  - Process-tree termination on timeout (Popen + taskkill /F /T on Windows /
    process group kill on POSIX) with bounded wait.
  - Fail-closed main() boundary (UTF-8 stdout, Exit 12 + non-authority envelope
    on unexpected error) and atomic non-ACCEPT sentinel for --json-out.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import math
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

try:
    from pathguard import (
        MAX_ARTIFACT_BYTES,
        MAX_CHILD_OUTPUT_BYTES,
        MAX_INPUT_BYTES,
        MAX_RECEIPT_BYTES,
        ReadError,
        hostile_reason,
        paths_alias,
        read_capped,
        write_atomic,
    )
    from yr_common import UsageErrorParser, strict_json_loads
except ImportError:  # imported from another directory
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from pathguard import (
        MAX_ARTIFACT_BYTES,
        MAX_CHILD_OUTPUT_BYTES,
        MAX_INPUT_BYTES,
        MAX_RECEIPT_BYTES,
        ReadError,
        hostile_reason,
        paths_alias,
        read_capped,
        write_atomic,
    )
    from yr_common import UsageErrorParser, strict_json_loads

__all__ = ["SIEVE_SCHEMA", "EXIT_CODES", "ADAPTERS", "run_sieve_gate"]

SIEVE_SCHEMA = "sieve.gate.v1"
MAX_TIMEOUT_SEC = 300
LEGACY_HOLD_EXIT_CODE = 78

EXIT_CODES = {
    "ACCEPT": 0,
    "REJECT": 10,
    "OUT_OF_SCOPE": 11,
    "INCONCLUSIVE": 12,
    "SECURITY_VIOLATION": 13,
}

ADAPTERS = (
    "generic_json",
    "cfd-simulation-setup",
    "engineering-calc-report",
    "cadsmith-text-to-cad",
    "quick-fea",
)

DEFAULT_FORBIDDEN_LEAK_MARKERS = (
    "BLIND_REFERENCE_KEY",
    "HELD_OUT_ANSWER_KEY",
    "PRIVATE_EVAL_SECRET",
)

_FORBIDDEN_WIN_SHELL_EXTS = {".bat", ".cmd"}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _is_finite_number(val: Any) -> bool:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return False
    try:
        return math.isfinite(val)
    except OverflowError:
        return False


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_strict_bool(val: Any) -> bool:
    return isinstance(val, bool)


def _strict_json_loads(raw: str) -> Any:
    return strict_json_loads(raw)


_ASCII_WS = " \t\n\r\x0b\x0c"
_ASCII_UPPER = {i: i - 32 for i in range(97, 123)}


def _ascii_strip(text: str) -> str:
    """Trim exactly the ASCII whitespace set shared with the Rust implementation."""
    return text.strip(_ASCII_WS)


def _ascii_upper(text: str) -> str:
    """ASCII-only upper-casing (str.upper() would also fold e.g. U+017F to 'S')."""
    return text.translate(_ASCII_UPPER)


def _is_blank(text: str) -> bool:
    return all(c in _ASCII_WS for c in text)


import re

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_UESCAPE_RE = re.compile(r"\\u([0-9a-fA-F]{4})")


def _decode_json_uescapes(text: str) -> str:
    """DEF-B03/B04: Decode \\uXXXX escapes even when JSON parsing fails (e.g., duplicate keys)."""
    return _UESCAPE_RE.sub(lambda m: chr(int(m.group(1), 16)), text)


def _scan_text_uescapes_for_leaks(text: str, label: str, forbidden_keys: tuple[str, ...]) -> list[str]:
    decoded = _decode_json_uescapes(text)
    hits: list[str] = []
    for key in forbidden_keys:
        if key and key in decoded:
            hits.append(f"{label}[unescaped]:{_redact_key_id(key)}")
    return hits


def _redact_reasons(reasons: list[str], forbidden_keys: tuple[str, ...]) -> list[str]:
    """DEF-B03: Final scrub guaranteeing no raw forbidden key can ever appear in receipt reasons."""
    out: list[str] = []
    for r in reasons:
        s = r
        for key in forbidden_keys:
            if key and key in s:
                s = s.replace(key, _redact_key_id(key))
        out.append(s)
    return out


def _redact_key_id(key: str) -> str:
    """DEF-A05: Never echo raw forbidden secret values into receipts/logs; emit 12-hex SHA-256 fingerprint only."""
    return "sha256:" + hashlib.sha256(key.encode("utf-8", errors="replace")).hexdigest()[:12]


def _scan_bytes_for_leaks(data: bytes, label: str, forbidden_keys: tuple[str, ...]) -> list[str]:
    hits: list[str] = []
    for key in forbidden_keys:
        if not key:
            continue
        for enc in ("utf-8", "utf-16-le", "utf-16-be"):
            try:
                needle = key.encode(enc)
            except UnicodeEncodeError:
                continue
            if needle and needle in data:
                hits.append(f"{label}[{enc}]:{_redact_key_id(key)}")
                break
    return hits


def _scan_json_obj_for_leaks(obj: Any, forbidden_keys: tuple[str, ...], depth: int = 0) -> list[str]:
    if depth > 64:
        raise RecursionError("JSON nesting depth exceeded 64")
    hits: list[str] = []
    if isinstance(obj, str):
        for key in forbidden_keys:
            if key and key in obj:
                hits.append(f"json_str:{_redact_key_id(key)}")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):
                for key in forbidden_keys:
                    if key and key in k:
                        hits.append(f"json_key:{_redact_key_id(key)}")
            hits.extend(_scan_json_obj_for_leaks(v, forbidden_keys, depth + 1))
    elif isinstance(obj, list):
        for item in obj:
            hits.extend(_scan_json_obj_for_leaks(item, forbidden_keys, depth + 1))
    return hits


def _kill_process_tree(proc: subprocess.Popen) -> None:
    try:
        if os.name == "nt":
            sys32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
            taskkill = str(sys32 / "taskkill.exe")
            subprocess.run(
                [taskkill, "/F", "/T", "/PID", str(proc.pid)],
                shell=False,
                capture_output=True,
                timeout=5,
            )
        else:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def _run_subprocess_bounded(cmd: list[str], timeout_sec: int) -> tuple[int | None, bytes, bytes, bool, bool]:
    """Run subprocess with process-tree termination and bounded stdio collection via temp files.

    Returns (returncode, stdout, stderr, timed_out, output_truncated). A child that writes more
    than MAX_CHILD_OUTPUT_BYTES to stdout or stderr is stopped and flagged as truncated.
    """
    with tempfile.TemporaryDirectory(prefix="yr_sieve_io_") as io_dir:
        out_p = Path(io_dir) / "stdout.bin"
        err_p = Path(io_dir) / "stderr.bin"
        popen_kwargs: dict[str, Any] = {"shell": False, "stdin": subprocess.DEVNULL}
        if os.name == "nt":
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        else:
            popen_kwargs["start_new_session"] = True

        def _size(p: Path) -> int:
            try:
                return p.stat().st_size
            except OSError:
                return 0

        truncated = False
        timed_out = False
        with out_p.open("wb") as f_out, err_p.open("wb") as f_err:
            proc = subprocess.Popen(cmd, stdout=f_out, stderr=f_err, **popen_kwargs)
            deadline = time.monotonic() + timeout_sec
            while True:
                try:
                    proc.wait(timeout=0.02)
                    break
                except subprocess.TimeoutExpired:
                    pass
                if _size(out_p) > MAX_CHILD_OUTPUT_BYTES or _size(err_p) > MAX_CHILD_OUTPUT_BYTES:
                    truncated = True
                elif time.monotonic() >= deadline:
                    timed_out = True
                else:
                    continue
                _kill_process_tree(proc)
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
                break
            rc = None if (timed_out or truncated) else proc.returncode

        truncated = truncated or _size(out_p) > MAX_CHILD_OUTPUT_BYTES or _size(err_p) > MAX_CHILD_OUTPUT_BYTES
        with out_p.open("rb") as f:
            stdout_bytes = f.read(MAX_CHILD_OUTPUT_BYTES)
        with err_p.open("rb") as f:
            stderr_bytes = f.read(MAX_CHILD_OUTPUT_BYTES)
        if truncated:
            rc = None
        return rc, stdout_bytes, stderr_bytes, timed_out, truncated


def _bind_chain(
    chain_obj: dict[str, Any], verdict: str, exit_code: int, evidence_artifacts: list[dict[str, str]]
) -> dict[str, Any]:
    """DEF-B02: Bind Gate 1 + Gate 2 + Gate 3 (verdict & artifact hashes) into chain_sha256."""
    base = {k: v for k, v in chain_obj.items() if k != "chain_sha256"}
    payload = {
        **base,
        "gate_3_verdict": verdict,
        "gate_3_exit_code": exit_code,
        "gate_3_artifact_sha256s": [a["sha256"] for a in evidence_artifacts],
    }
    from yr_common import utf8_lossy

    canonical = utf8_lossy(json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False))
    return {**base, "chain_sha256": hashlib.sha256(canonical).hexdigest()}


def _build_envelope(
    *,
    gate_id: str,
    source_skill: str,
    source_commit: str,
    adapter: str,
    verdict: str,
    checks: list[dict[str, Any]],
    validity_bounds_checked: bool,
    evidence_artifacts: list[dict[str, str]],
    retrieval_time: str,
    execution_time: str,
    mono_start_ns: int,
    child_exit_code: int | None,
    reasons: list[str],
    gate_chain: dict[str, Any] | None = None,
    gate_stage: str = "GATE_3_EGRESS_SIEVE",
    violated_rule: str | None = None,
    retryable: bool = False,
) -> dict[str, Any]:
    receipt_time = _utc_now_iso()
    if receipt_time < execution_time:
        receipt_time = execution_time
    exit_code = EXIT_CODES[verdict]
    chain_obj = gate_chain or {
        "gate_1_input_sha256": None,
        "gate_1_geom_precheck_status": "NOT_PROVIDED",
        "gate_1_receipt_sha256": None,
        "gate_2_pre_gate_status": "UNINITIALIZED",
        "gate_2_receipt_sha256": None,
        "gate_2_override_fingerprint": None,
    }
    chain_obj = _bind_chain(chain_obj, verdict, exit_code, evidence_artifacts)
    return {
        "schema": SIEVE_SCHEMA,
        "gate_id": gate_id,
        "gate_stage": gate_stage,
        "source_skill": source_skill,
        "source_commit": source_commit,
        "adapter": adapter,
        "verdict": verdict,
        "exit_code": exit_code,
        "violated_rule": violated_rule,
        "retryable": retryable,
        "child_exit_code": child_exit_code,
        "checks": checks,
        "validity_bounds_checked": validity_bounds_checked,
        "evidence_artifacts": evidence_artifacts,
        "gate_chain": chain_obj,
        "reasons": reasons,
        "time_anchor": {
            "retrieval_time": retrieval_time,
            "execution_time": execution_time,
            "receipt_time": receipt_time,
            "elapsed_monotonic_ms": round((time.monotonic_ns() - mono_start_ns) / 1_000_000, 3),
        },
        "authority_effect": "NONE",
        "canonical_effect": "NONE",
        "human_gate": "NOT_EXECUTED",
        "external_effect_allowed": False,
    }


def _check_cross_field_consistency(payload: dict[str, Any], checks: list[dict[str, Any]], reasons: list[str]) -> str | None:
    """DEF-02: Every present field among verdict, status, passed MUST agree on PASS/ACCEPT/True."""
    for field in ("verdict", "status"):
        if field in payload:
            val = payload[field]
            if not isinstance(val, str):
                checks.append({"name": f"consistent_{field}", "threshold": "PASS|ACCEPT", "measured": type(val).__name__, "passed": False})
                reasons.append(f"Field '{field}' must be a string, got {type(val).__name__}")
                return "REJECT"
            up = _ascii_upper(_ascii_strip(val))
            if up not in ("ACCEPT", "PASS"):
                checks.append({"name": f"consistent_{field}", "threshold": "PASS|ACCEPT", "measured": up, "passed": False})
                if up == "OUT_OF_SCOPE":
                    reasons.append(f"Field '{field}' declared OUT_OF_SCOPE")
                    return "OUT_OF_SCOPE"
                if up in ("INCONCLUSIVE", "HOLD", ""):
                    reasons.append(f"Field '{field}' declared non-conclusive '{up}'")
                    return "INCONCLUSIVE"
                reasons.append(f"Field '{field}' rejected with '{up}'")
                return "REJECT"
    if "passed" in payload:
        pval = payload["passed"]
        if not (_is_strict_bool(pval) and pval is True):
            checks.append({"name": "consistent_passed", "threshold": True, "measured": pval, "passed": False})
            reasons.append(f"Field 'passed' is not strict boolean True: {pval!r}")
            return "REJECT"
    return None


def _evaluate_adapter(adapter: str, payload: dict[str, Any]) -> tuple[str, list[dict[str, Any]], bool, list[str]]:
    """Fail-closed adapter normalization. Returns (verdict, checks, validity_bounds_checked, reasons)."""
    checks: list[dict[str, Any]] = []
    reasons: list[str] = []

    # DEF-01: Strict boolean False enforcement on degraded_mode / probabilistic_fallback if present
    for flag in ("degraded_mode", "probabilistic_fallback"):
        if flag in payload:
            fval = payload[flag]
            ok_flag = _is_strict_bool(fval) and fval is False
            checks.append({"name": f"no_{flag}", "threshold": False, "measured": fval, "passed": ok_flag})
            if not ok_flag:
                reasons.append(f"Field '{flag}' must be strict boolean false when present, got {fval!r}")
                return "INCONCLUSIVE", checks, False, reasons

    vb_raw = payload.get("validity_bounds_checked")
    validity_bounds_checked = _is_strict_bool(vb_raw) and vb_raw is True
    checks.append({
        "name": "validity_bounds_checked",
        "threshold": True,
        "measured": vb_raw,
        "passed": validity_bounds_checked,
    })
    if not validity_bounds_checked:
        reasons.append("validity_bounds_checked must be explicitly boolean true")
        return "OUT_OF_SCOPE", checks, False, reasons

    if adapter == "cfd-simulation-setup":
        scope_ok = _is_strict_bool(payload.get("scope_gate")) and payload.get("scope_gate") is True
        checks.append({"name": "scope_gate", "threshold": True, "measured": payload.get("scope_gate"), "passed": scope_ok})
        if not scope_ok:
            reasons.append("CFD scope_gate is false or missing (OOD)")
            return "OUT_OF_SCOPE", checks, validity_bounds_checked, reasons
        raw_v = payload.get("verdict")
        v_ok = isinstance(raw_v, str) and _ascii_upper(_ascii_strip(raw_v)) == "ACCEPT"
        checks.append({"name": "cfd_validate_verdict", "threshold": "ACCEPT", "measured": raw_v, "passed": v_ok})
        if not v_ok:
            up = _ascii_upper(_ascii_strip(raw_v)) if isinstance(raw_v, str) else ""
            if up == "OUT_OF_SCOPE":
                reasons.append("CFD validator returned OUT_OF_SCOPE")
                return "OUT_OF_SCOPE", checks, validity_bounds_checked, reasons
            if up in ("INCONCLUSIVE", "HOLD", ""):
                reasons.append(f"CFD validator returned non-conclusive verdict {raw_v!r}")
                return "INCONCLUSIVE", checks, validity_bounds_checked, reasons
            reasons.append(f"CFD validator rejected run with verdict {raw_v!r}")
            return "REJECT", checks, validity_bounds_checked, reasons

    elif adapter == "engineering-calc-report":
        ms = payload.get("ms")
        ms_ok = _is_finite_number(ms) and ms >= 0.0
        checks.append({"name": "margin_of_safety_ms", "threshold": ">= 0.0", "measured": ms, "passed": ms_ok})
        has_status = "status" in payload or "verdict" in payload
        checks.append({"name": "calc_report_status_present", "threshold": True, "measured": has_status, "passed": has_status})
        if not (ms_ok and has_status):
            reasons.append(f"Calculation gate failed (ms={ms!r}, has_status={has_status})")
            return "REJECT", checks, validity_bounds_checked, reasons

    elif adapter == "cadsmith-text-to-cad":
        is_valid = _is_strict_bool(payload.get("is_valid")) and payload.get("is_valid") is True
        n_solids = payload.get("n_solids")
        solids_ok = _is_strict_int(n_solids) and n_solids >= 1
        # DEF-01: hard_fail MUST be present and strict boolean False
        hard_fail_ok = ("hard_fail" in payload) and _is_strict_bool(payload["hard_fail"]) and (payload["hard_fail"] is False)
        passed_flag = _is_strict_bool(payload.get("passed")) and payload.get("passed") is True
        checks.extend([
            {"name": "ocp_is_valid", "threshold": True, "measured": payload.get("is_valid"), "passed": is_valid},
            {"name": "n_solids", "threshold": ">= 1", "measured": n_solids, "passed": solids_ok},
            {"name": "hard_fail_absent", "threshold": False, "measured": payload.get("hard_fail", "<MISSING>"), "passed": hard_fail_ok},
            {"name": "cad_passed", "threshold": True, "measured": payload.get("passed"), "passed": passed_flag},
        ])
        if not (is_valid and solids_ok and hard_fail_ok and passed_flag):
            reasons.append(
                f"CAD geometry gate failed (is_valid={is_valid}, n_solids={n_solids!r}, "
                f"hard_fail_ok={hard_fail_ok}, passed={passed_flag})"
            )
            return "REJECT", checks, validity_bounds_checked, reasons

    elif adapter == "quick-fea":
        eq_err = payload.get("equilibrium_error_pct")
        eq_ok = _is_finite_number(eq_err) and 0.0 <= eq_err < 1.0
        hand_ok = _is_strict_bool(payload.get("hand_calc_ok")) and payload.get("hand_calc_ok") is True
        mesh_ok = _is_strict_bool(payload.get("mesh_converged")) and payload.get("mesh_converged") is True
        checks.extend([
            {"name": "equilibrium_error_pct", "threshold": "< 1.0", "measured": eq_err, "passed": eq_ok},
            {"name": "hand_calc_crosscheck", "threshold": True, "measured": payload.get("hand_calc_ok"), "passed": hand_ok},
            {"name": "mesh_convergence", "threshold": True, "measured": payload.get("mesh_converged"), "passed": mesh_ok},
        ])
        if not (eq_ok and hand_ok and mesh_ok):
            reasons.append(f"Quick-FEA gate failed (eq_err={eq_err!r}, hand_calc_ok={hand_ok}, mesh_converged={mesh_ok})")
            return "REJECT", checks, validity_bounds_checked, reasons

    else:  # generic_json
        if "verdict" not in payload and "status" not in payload:
            checks.append({"name": "generic_verdict_present", "threshold": True, "measured": False, "passed": False})
            reasons.append("Missing required 'verdict' or 'status' field")
            return "INCONCLUSIVE", checks, validity_bounds_checked, reasons

    # DEF-02: Universal cross-field consistency check across ALL adapters
    conflict_verdict = _check_cross_field_consistency(payload, checks, reasons)
    if conflict_verdict is not None:
        return conflict_verdict, checks, validity_bounds_checked, reasons

    return "ACCEPT", checks, validity_bounds_checked, reasons


def _verify_gate_1_and_gate_2(
    *,
    geom_receipt_path: Path | None,
    input_file_path: Path | None,
    pre_gate_receipt_path: Path | None,
    human_override_token: str | None,
    forbidden_leak_keys: tuple[str, ...],
) -> tuple[str | None, dict[str, Any], list[dict[str, Any]], list[str], str, str | None, bool]:
    """Enforce Gate 1 (MANDATORY geom_precheck + TOCTOU re-hash) and Gate 2 (Pravda v0.5 HOLD lock).

    Returns (block_verdict, chain, checks, reasons, gate_stage, violated_rule, retryable).
    """
    checks: list[dict[str, Any]] = []
    reasons: list[str] = []
    g1_input_sha: str | None = None
    g1_status = "MISSING"
    g1_receipt_sha: str | None = None
    g2_status = "HOLD_PRAVDA_V04_UNPROMOTED_EXIT_78"
    g2_receipt_sha: str | None = None
    g2_override_fp: str | None = None

    def _mk_chain() -> dict[str, Any]:
        return {
            "gate_1_input_sha256": g1_input_sha,
            "gate_1_geom_precheck_status": g1_status,
            "gate_1_receipt_sha256": g1_receipt_sha,
            "gate_2_pre_gate_status": g2_status,
            "gate_2_receipt_sha256": g2_receipt_sha,
            "gate_2_override_fingerprint": g2_override_fp,
        }

    # --- GATE 1: MANDATORY geom_precheck receipt validation (DEF-B01) ---
    if geom_receipt_path is None:
        checks.append({"name": "gate_1_geom_precheck", "threshold": "PASS", "measured": "MISSING", "passed": False})
        reasons.append("Gate 1 (--geom-receipt) is mandatory for 3-stage serial gate; blocked fail-closed before solver")
        g2_status = "SKIPPED_AFTER_GATE_1_MISSING"
        return "INCONCLUSIVE", _mk_chain(), checks, reasons, "GATE_1_INGRESS_GEOM", "MISSING_GATE_1_RECEIPT", True

    def _g1_error(rule: str, why: str):
        nonlocal g1_status, g2_status
        checks.append({"name": "gate_1_geom_precheck", "threshold": "PASS", "measured": "INVALID_RECEIPT", "passed": False})
        reasons.append(why)
        g1_status = "ERROR"
        g2_status = "SKIPPED_AFTER_GATE_1_ERROR"
        return "INCONCLUSIVE", _mk_chain(), checks, reasons, "GATE_1_INGRESS_GEOM", rule, True

    try:
        raw = read_capped(geom_receipt_path, MAX_RECEIPT_BYTES)
    except ReadError:
        return _g1_error("UNREADABLE_GATE_1_RECEIPT", "Gate 1 receipt unreadable")
    g1_receipt_sha = hashlib.sha256(raw).hexdigest()
    g1_leaks = _scan_bytes_for_leaks(raw, "geom_receipt", forbidden_leak_keys)
    g1_leaks.extend(_scan_text_uescapes_for_leaks(raw.decode("utf-8", errors="replace"), "geom_receipt", forbidden_leak_keys))
    if g1_leaks:
        checks.append({"name": "gate_1_blind_leak_guard", "threshold": 0, "measured": len(g1_leaks), "passed": False})
        reasons.append(f"Forbidden key leaked in Gate 1 receipt: {g1_leaks}")
        g1_status = "SECURITY_VIOLATION"
        g2_status = "SKIPPED_AFTER_GATE_1_LEAK"
        return "SECURITY_VIOLATION", _mk_chain(), checks, reasons, "GATE_1_INGRESS_GEOM", "BLIND_KEY_LEAK_GATE_1", False

    try:
        g1_obj = _strict_json_loads(raw.decode("utf-8", errors="strict"))
        if not isinstance(g1_obj, dict) or g1_obj.get("schema") != "yamrail.geom_precheck.v1":
            raise ValueError("Invalid geom_precheck receipt schema")
    except (ValueError, UnicodeDecodeError):
        return _g1_error("INVALID_GATE_1_SCHEMA", "Invalid Gate 1 receipt schema")
    raw_st = g1_obj.get("geom_precheck_status")
    g1_status = raw_st if raw_st in ("PASS", "REJECT", "OUT_OF_SCOPE", "ERROR") else "INVALID_ENUM"
    in_sha = g1_obj.get("input_sha256")
    if isinstance(in_sha, str) and _HEX64_RE.fullmatch(in_sha):
        g1_input_sha = in_sha
    g1_ok = (g1_status == "PASS") and (g1_input_sha is not None)
    checks.append({"name": "gate_1_geom_precheck", "threshold": "PASS", "measured": g1_status, "passed": g1_ok})
    if not g1_ok:
        reasons.append(f"Gate 1 (geom_precheck) did not PASS (status={g1_status}); blocking before solver")
        g2_status = "SKIPPED_AFTER_GATE_1_FAIL"
        return (
            (g1_status if g1_status in ("REJECT", "OUT_OF_SCOPE") else "INCONCLUSIVE"),
            _mk_chain(), checks, reasons, "GATE_1_INGRESS_GEOM", "GATE_1_REJECTED", True,
        )

    # TC-COMB-01 & SEC-01: Mandatory TOCTOU input file re-hash verification against Gate 1 input_sha256
    if input_file_path is None:
        checks.append({"name": "gate_1_toctou_rehash", "threshold": g1_input_sha, "measured": "MISSING_INPUT_FILE", "passed": False})
        reasons.append("SEC-01: --input-file is mandatory for Gate 1 TOCTOU re-hash verification")
        g2_status = "SKIPPED_AFTER_MISSING_INPUT_FILE"
        return "INCONCLUSIVE", _mk_chain(), checks, reasons, "GATE_1_TOCTOU_CHECK", "SEC_01_MISSING_INPUT_FILE", True
    try:
        actual_in_sha = hashlib.sha256(read_capped(input_file_path, MAX_INPUT_BYTES)).hexdigest()
    except ReadError as exc:
        checks.append({"name": "gate_1_toctou_rehash", "threshold": g1_input_sha, "measured": "UNREADABLE", "passed": False})
        reasons.append(f"TOCTOU input file unreadable ({exc})")
        g2_status = "SKIPPED_AFTER_TOCTOU_READ_ERROR"
        return "INCONCLUSIVE", _mk_chain(), checks, reasons, "GATE_1_TOCTOU_CHECK", "TOCTOU_INPUT_UNREADABLE", True
    toctou_ok = actual_in_sha == g1_input_sha
    checks.append({"name": "gate_1_toctou_rehash", "threshold": g1_input_sha, "measured": actual_in_sha, "passed": toctou_ok})
    if not toctou_ok:
        reasons.append("TC-COMB-01 TOCTOU detected: input file SHA-256 mutated after Gate 1 precheck")
        g1_status = "TOCTOU_HASH_MISMATCH"
        g2_status = "SKIPPED_AFTER_TOCTOU_VIOLATION"
        return "SECURITY_VIOLATION", _mk_chain(), checks, reasons, "GATE_1_TOCTOU_CHECK", "TC_COMB_01_TOCTOU_HASH_MISMATCH", False

    # --- GATE 2: Pravda Screen v0.5 HOLD lock (DEF-B05) ---
    if pre_gate_receipt_path is not None:
        try:
            raw_p = read_capped(pre_gate_receipt_path, MAX_RECEIPT_BYTES)
        except ReadError:
            raw_p = None
        if raw_p is not None:
            g2_receipt_sha = hashlib.sha256(raw_p).hexdigest()
            g2_leaks = _scan_bytes_for_leaks(raw_p, "pre_gate_receipt", forbidden_leak_keys)
            g2_leaks.extend(_scan_text_uescapes_for_leaks(raw_p.decode("utf-8", errors="replace"), "pre_gate_receipt", forbidden_leak_keys))
            if g2_leaks:
                checks.append({"name": "gate_2_blind_leak_guard", "threshold": 0, "measured": len(g2_leaks), "passed": False})
                reasons.append(f"Forbidden key leaked in Gate 2 receipt: {g2_leaks}")
                g2_status = "SECURITY_VIOLATION"
                return "SECURITY_VIOLATION", _mk_chain(), checks, reasons, "GATE_2_PRE_SOLVER_PRAVDA", "BLIND_KEY_LEAK_GATE_2", False
        g2_status = "HOLD_PRAVDA_V05_NOT_YET_PROMOTED_EXIT_78"
        checks.append({"name": "gate_2_pravda_v05_pre_gate", "threshold": "PROMOTED_V05_OR_HUMAN_OVERRIDE", "measured": g2_status, "passed": False})
        reasons.append("Gate 2 (Pravda Screen v0.5) is not yet promoted in YamRail/Drawing-Validation; self-declared receipts are locked to HOLD (78 -> 12). Use --human-override-token for interim execution.")
        return "INCONCLUSIVE", _mk_chain(), checks, reasons, "GATE_2_PRE_SOLVER_PRAVDA", "PRAVDA_V05_NOT_PROMOTED_HOLD", False

    if isinstance(human_override_token, str) and not _is_blank(human_override_token):
        g2_override_fp = _redact_key_id(_ascii_strip(human_override_token))
        g2_status = "HUMAN_OVERRIDE_INTERIM_V04_HOLD"
        checks.append({"name": "gate_2_pravda_v05_pre_gate", "threshold": "PROMOTED_V05_OR_HUMAN_OVERRIDE", "measured": g2_status, "passed": True})
        return None, _mk_chain(), checks, reasons, "GATE_3_EGRESS_SIEVE", None, False

    g2_status = "HOLD_PRAVDA_V04_UNPROMOTED_EXIT_78"
    checks.append({"name": "gate_2_pravda_v05_pre_gate", "threshold": "PROMOTED_V05_OR_HUMAN_OVERRIDE", "measured": g2_status, "passed": False})
    reasons.append(
        "Gate 2 (Pravda Screen) is unpromoted (v0.4 FINDING-V04-01); blocked fail-closed with HOLD (Exit 78 -> Exit 12). "
        "Supply an explicit --human-override-token for interim execution."
    )
    return "INCONCLUSIVE", _mk_chain(), checks, reasons, "GATE_2_PRE_SOLVER_PRAVDA", "PRAVDA_V04_UNPROMOTED_HOLD", False


def _check_chain_taint(
    parent_receipt_paths: list[Path] | None,
    payload: dict[str, Any] | None,
    forbidden_leak_keys: tuple[str, ...],
) -> tuple[bool, list[str], list[str]]:
    """TC-COMB-03: Detect synthetic/degraded/unverified/non-ACCEPT taint across parent_receipts and parent_dependencies.

    Returns (is_tainted, taint_reasons, leak_hits).
    """
    taint_reasons: list[str] = []
    leak_hits: list[str] = []
    taint_flags = ("synthetic", "degraded_mode", "probabilistic_fallback", "unverified", "tainted")

    def _inspect_dep_obj(obj: Any, label: str):
        if not isinstance(obj, dict):
            taint_reasons.append(f"{label}: non-object dependency entry")
            return
        for fl in taint_flags:
            if fl in obj and not (_is_strict_bool(obj[fl]) and obj[fl] is False):
                taint_reasons.append(f"{label}: taint flag '{fl}'={obj[fl]!r}")
        if "verdict" in obj:
            if not isinstance(obj["verdict"], str):
                taint_reasons.append(f"{label}: upstream verdict is not a string")
            elif _ascii_upper(obj["verdict"]) not in ("ACCEPT", "PASS"):
                taint_reasons.append(f"{label}: upstream verdict={obj['verdict']!r}")
        if "exit_code" in obj and not (_is_strict_int(obj["exit_code"]) and obj["exit_code"] == 0):
            taint_reasons.append(f"{label}: upstream exit_code is not integer 0")

    for pr in (parent_receipt_paths or []):
        try:
            raw = read_capped(pr, MAX_RECEIPT_BYTES)
            leak_hits.extend(_scan_bytes_for_leaks(raw, f"parent:{pr.name}", forbidden_leak_keys))
            txt = raw.decode("utf-8", errors="strict")
            leak_hits.extend(_scan_text_uescapes_for_leaks(txt, f"parent:{pr.name}", forbidden_leak_keys))
            pobj = _strict_json_loads(txt)
            _inspect_dep_obj(pobj, pr.name)
        except (ReadError, ValueError, UnicodeDecodeError) as exc:
            taint_reasons.append(f"{pr.name}: unreadable or invalid parent receipt ({type(exc).__name__})")

    if isinstance(payload, dict) and "parent_dependencies" in payload:
        deps = payload["parent_dependencies"]
        if not isinstance(deps, list):
            taint_reasons.append("parent_dependencies must be a list")
        else:
            for idx, dep in enumerate(deps):
                _inspect_dep_obj(dep, f"parent_dependencies[{idx}]")

    return len(taint_reasons) > 0, taint_reasons, leak_hits


def _escalate(env: dict[str, Any], verdict: str, rule: str, retryable: bool) -> None:
    """Replace the verdict of an assembled envelope and rebind the hash chain to it."""
    env["verdict"] = verdict
    env["exit_code"] = EXIT_CODES[verdict]
    env["violated_rule"] = rule
    env["retryable"] = retryable
    env["gate_chain"] = _bind_chain(env["gate_chain"], verdict, env["exit_code"], env["evidence_artifacts"])


def _escalate_input_leaks(
    env: dict[str, Any],
    receipts: list[Any],
    evidence: list[Any],
    keys: tuple[str, ...],
) -> dict[str, Any]:
    """R4-2: 13 outranks every other verdict, including returns made before the leak scan."""
    if env["verdict"] == "SECURITY_VIOLATION":
        return env
    hits: list[str] = []
    for item, is_evidence in [(p, False) for p in receipts if p] + [(p, True) for p in evidence]:
        p = Path(item)
        try:
            raw = read_capped(p, MAX_ARTIFACT_BYTES)
        except ReadError:
            continue
        hits.extend(_scan_bytes_for_leaks(raw, p.name, keys))
        if not is_evidence or p.suffix.lower() in (".json", ".jsonl"):
            hits.extend(_scan_text_uescapes_for_leaks(raw.decode("utf-8", errors="replace"), p.name, keys))
    if hits:
        _escalate(env, "SECURITY_VIOLATION", "BLIND_KEY_LEAK", False)
        env["checks"].append({"name": "blind_leak_guard", "threshold": 0, "measured": len(hits), "passed": False})
        env["reasons"].extend(_redact_reasons([f"Forbidden blind-evaluation key leaked: {hits}"], keys))
    return env


def run_sieve_gate(**kwargs: Any) -> dict[str, Any]:
    """Run the gate, then apply the exit precedence to every declared receipt and evidence file."""
    env = _run_sieve_gate(**kwargs)
    return _escalate_input_leaks(
        env,
        list(kwargs.get("parent_receipt_paths") or [])
        + [kwargs.get("geom_receipt_path"), kwargs.get("pre_gate_receipt_path")],
        list(kwargs.get("evidence_paths") or []),
        kwargs.get("forbidden_leak_keys", DEFAULT_FORBIDDEN_LEAK_MARKERS),
    )


def _run_sieve_gate(
    *,
    gate_id: str,
    source_skill: str,
    source_commit: str,
    cmd: list[str],
    adapter: str = "generic_json",
    timeout_sec: int = 30,
    evidence_paths: list[Path] | None = None,
    forbidden_leak_keys: tuple[str, ...] = DEFAULT_FORBIDDEN_LEAK_MARKERS,
    geom_receipt_path: Path | None = None,
    input_file_path: Path | None = None,
    pre_gate_receipt_path: Path | None = None,
    human_override_token: str | None = None,
    parent_receipt_paths: list[Path] | None = None,
) -> dict[str, Any]:
    """Execute Gate 1/2 chain checks, then run downstream validator in an isolated subprocess (Gate 3)."""
    if not isinstance(gate_id, str) or not gate_id.strip():
        raise ValueError("gate_id must be a non-empty string")
    if not isinstance(source_skill, str) or not source_skill.strip():
        raise ValueError("source_skill must be a non-empty string")
    if not isinstance(source_commit, str) or not source_commit.strip():
        raise ValueError("source_commit must be a non-empty string")
    if adapter not in ADAPTERS:
        raise ValueError(f"Unsupported adapter '{adapter}'. Choose from {ADAPTERS}")
    if not _is_strict_int(timeout_sec) or timeout_sec <= 0 or timeout_sec > MAX_TIMEOUT_SEC:
        raise ValueError(f"timeout_sec must be int in [1, {MAX_TIMEOUT_SEC}], got {timeout_sec!r}")
    if not isinstance(cmd, list) or not cmd or not all(isinstance(x, str) and x for x in cmd):
        raise ValueError("cmd must be a non-empty list of non-empty strings")
    if os.name == "nt" and Path(cmd[0]).suffix.lower() in _FORBIDDEN_WIN_SHELL_EXTS:
        raise ValueError(f"Entry guard rejected Windows shell script target: {cmd[0]}")

    mono_start_ns = time.monotonic_ns()
    retrieval_time = _utc_now_iso()
    execution_time = _utc_now_iso()
    if execution_time < retrieval_time:
        execution_time = retrieval_time

    # SEC-02: Scan ALL parent receipts for blind-eval key leaks BEFORE any Gate 1/2 early return (strict 13 > 11 > 10 > 12 > 0)
    early_parent_leaks: list[str] = []
    for pr in (parent_receipt_paths or []):
        try:
            raw_pr = read_capped(pr, MAX_RECEIPT_BYTES)
            early_parent_leaks.extend(_scan_bytes_for_leaks(raw_pr, f"parent:{pr.name}", forbidden_leak_keys))
            early_parent_leaks.extend(_scan_text_uescapes_for_leaks(raw_pr.decode("utf-8", errors="replace"), f"parent:{pr.name}", forbidden_leak_keys))
        except ReadError:
            pass
    if early_parent_leaks:
        return _build_envelope(
            gate_id=gate_id,
            source_skill=source_skill,
            source_commit=source_commit,
            adapter=adapter,
            verdict="SECURITY_VIOLATION",
            checks=[{"name": "parent_blind_leak_guard", "threshold": 0, "measured": len(early_parent_leaks), "passed": False}],
            validity_bounds_checked=False,
            evidence_artifacts=[],
            retrieval_time=retrieval_time,
            execution_time=execution_time,
            mono_start_ns=mono_start_ns,
            child_exit_code=None,
            reasons=_redact_reasons([f"Forbidden key leaked in parent receipt: {early_parent_leaks}"], forbidden_leak_keys),
            gate_stage="GATE_3_PARENT_LEAK_GUARD",
            violated_rule="BLIND_KEY_LEAK_PARENT",
            retryable=False,
        )

    # Enforce Gate 1 (MANDATORY geom_precheck + TOCTOU) & Gate 2 (Pravda Screen v0.5 HOLD lock) BEFORE spawning child solver
    block_verdict, gate_chain, pre_checks, pre_reasons, blk_stage, blk_rule, blk_retry = _verify_gate_1_and_gate_2(
        geom_receipt_path=geom_receipt_path,
        input_file_path=input_file_path,
        pre_gate_receipt_path=pre_gate_receipt_path,
        human_override_token=human_override_token,
        forbidden_leak_keys=forbidden_leak_keys,
    )
    if block_verdict is not None:
        return _build_envelope(
            gate_id=gate_id,
            source_skill=source_skill,
            source_commit=source_commit,
            adapter=adapter,
            verdict=block_verdict,
            checks=pre_checks,
            validity_bounds_checked=False,
            evidence_artifacts=[],
            retrieval_time=retrieval_time,
            execution_time=execution_time,
            mono_start_ns=mono_start_ns,
            child_exit_code=None,
            reasons=pre_reasons,
            gate_chain=gate_chain,
            gate_stage=blk_stage,
            violated_rule=blk_rule,
            retryable=blk_retry,
        )

    try:
        child_rc, stdout_bytes, stderr_bytes, timed_out, out_truncated = _run_subprocess_bounded(cmd, timeout_sec)
    except OSError as exc:
        return _build_envelope(
            gate_id=gate_id,
            source_skill=source_skill,
            source_commit=source_commit,
            adapter=adapter,
            verdict="INCONCLUSIVE",
            checks=pre_checks + [{"name": "subprocess_spawn", "threshold": "OK", "measured": type(exc).__name__, "passed": False}],
            validity_bounds_checked=False,
            evidence_artifacts=[],
            retrieval_time=retrieval_time,
            execution_time=execution_time,
            mono_start_ns=mono_start_ns,
            child_exit_code=None,
            reasons=[f"Failed to execute isolated validator: {exc}"],
            gate_chain=gate_chain,
            violated_rule="SUBPROCESS_SPAWN_ERROR",
            retryable=True,
        )

    # DEF-03, DEF-04, DEF-B03, DEF-B04: Single-read byte hashing + raw-byte UTF-8/UTF-16 + \uXXXX unescape leak scan
    leak_hits: list[str] = []
    leak_hits.extend(_scan_bytes_for_leaks(stdout_bytes, "stdout", forbidden_leak_keys))
    leak_hits.extend(_scan_bytes_for_leaks(stderr_bytes, "stderr", forbidden_leak_keys))
    stdout_text = _ascii_strip(stdout_bytes.decode("utf-8", errors="replace"))
    stderr_text = stderr_bytes.decode("utf-8", errors="replace")
    leak_hits.extend(_scan_text_uescapes_for_leaks(stdout_text, "stdout", forbidden_leak_keys))
    leak_hits.extend(_scan_text_uescapes_for_leaks(stderr_text, "stderr", forbidden_leak_keys))

    evidence_artifacts: list[dict[str, str]] = []
    missing_artifacts: list[str] = []
    for ep in (evidence_paths or []):
        p = Path(ep)
        try:
            raw_bytes = read_capped(p, MAX_ARTIFACT_BYTES)
        except ReadError:
            missing_artifacts.append(str(p).replace("\\", "/"))
            continue
        evidence_artifacts.append({
            "path": str(p).replace("\\", "/"),
            "sha256": hashlib.sha256(raw_bytes).hexdigest(),
        })
        leak_hits.extend(_scan_bytes_for_leaks(raw_bytes, p.name, forbidden_leak_keys))
        if p.suffix.lower() in (".json", ".jsonl"):
            leak_hits.extend(_scan_text_uescapes_for_leaks(raw_bytes.decode("utf-8", errors="replace"), p.name, forbidden_leak_keys))

    parsed_payload: Any = None
    parse_error: str | None = None
    if stdout_text:
        try:
            parsed_payload = _strict_json_loads(stdout_text)
            leak_hits.extend(_scan_json_obj_for_leaks(parsed_payload, forbidden_leak_keys))
        except (ValueError, json.JSONDecodeError, RecursionError, OverflowError) as exc:
            parse_error = f"{type(exc).__name__}: {_redact_reasons([str(exc)], forbidden_leak_keys)[0]}"
    else:
        parse_error = "Empty validator stdout"

    if leak_hits:
        return _build_envelope(
            gate_id=gate_id,
            source_skill=source_skill,
            source_commit=source_commit,
            adapter=adapter,
            verdict="SECURITY_VIOLATION",
            checks=pre_checks + [{"name": "blind_leak_guard", "threshold": 0, "measured": len(leak_hits), "passed": False}],
            validity_bounds_checked=False,
            evidence_artifacts=evidence_artifacts,
            retrieval_time=retrieval_time,
            execution_time=execution_time,
            mono_start_ns=mono_start_ns,
            child_exit_code=child_rc,
            reasons=[f"Forbidden blind-evaluation key leaked: {leak_hits}"],
            gate_chain=gate_chain,
            violated_rule="BLIND_KEY_LEAK",
            retryable=False,
        )

    # R4-2: a declared OUT_OF_SCOPE (11) or REJECT (10) outranks an INCONCLUSIVE (12) hold.
    held_verdict = "INCONCLUSIVE"
    if isinstance(parsed_payload, dict):
        declared = _evaluate_adapter(adapter, parsed_payload)[0]
        if declared in ("OUT_OF_SCOPE", "REJECT"):
            held_verdict = declared

    if timed_out:
        return _build_envelope(
            gate_id=gate_id,
            source_skill=source_skill,
            source_commit=source_commit,
            adapter=adapter,
            verdict=held_verdict,
            checks=pre_checks + [{"name": "subprocess_timeout", "threshold": f"<= {timeout_sec}s", "measured": "TIMEOUT", "passed": False}],
            validity_bounds_checked=False,
            evidence_artifacts=evidence_artifacts,
            retrieval_time=retrieval_time,
            execution_time=execution_time,
            mono_start_ns=mono_start_ns,
            child_exit_code=None,
            reasons=[f"Isolated validator timed out after {timeout_sec}s (process tree terminated)"],
            gate_chain=gate_chain,
            violated_rule="SUBPROCESS_TIMEOUT",
            retryable=True,
        )

    if out_truncated:
        return _build_envelope(
            gate_id=gate_id,
            source_skill=source_skill,
            source_commit=source_commit,
            adapter=adapter,
            verdict="INCONCLUSIVE",
            checks=pre_checks + [{"name": "child_output_within_limit", "threshold": True, "measured": False, "passed": False}],
            validity_bounds_checked=False,
            evidence_artifacts=evidence_artifacts,
            retrieval_time=retrieval_time,
            execution_time=execution_time,
            mono_start_ns=mono_start_ns,
            child_exit_code=None,
            reasons=["Child output exceeded the capture limit; the child was stopped"],
            gate_chain=gate_chain,
            violated_rule="CHILD_OUTPUT_TOO_LARGE",
            retryable=True,
        )

    if missing_artifacts:
        return _build_envelope(
            gate_id=gate_id,
            source_skill=source_skill,
            source_commit=source_commit,
            adapter=adapter,
            verdict=held_verdict,
            checks=pre_checks + [{"name": "evidence_artifacts_present", "threshold": True, "measured": False, "passed": False}],
            validity_bounds_checked=False,
            evidence_artifacts=evidence_artifacts,
            retrieval_time=retrieval_time,
            execution_time=execution_time,
            mono_start_ns=mono_start_ns,
            child_exit_code=child_rc,
            reasons=[f"Declared evidence artifacts missing or unreadable: {missing_artifacts}"],
            gate_chain=gate_chain,
            violated_rule="MISSING_EVIDENCE_ARTIFACT",
            retryable=True,
        )

    if child_rc == LEGACY_HOLD_EXIT_CODE:
        return _build_envelope(
            gate_id=gate_id,
            source_skill=source_skill,
            source_commit=source_commit,
            adapter=adapter,
            verdict=held_verdict,
            checks=pre_checks + [{"name": "legacy_hold_exit_78_bridge", "threshold": 0, "measured": 78, "passed": False}],
            validity_bounds_checked=False,
            evidence_artifacts=evidence_artifacts,
            retrieval_time=retrieval_time,
            execution_time=execution_time,
            mono_start_ns=mono_start_ns,
            child_exit_code=child_rc,
            reasons=["Child emitted legacy HOLD exit code 78; bridged fail-closed to INCONCLUSIVE (Exit 12)"],
            gate_chain=gate_chain,
            violated_rule="LEGACY_HOLD_EXIT_78",
            retryable=False,
        )

    if parse_error is not None or not isinstance(parsed_payload, dict):
        detail = parse_error or "Validator JSON root must be an object"
        return _build_envelope(
            gate_id=gate_id,
            source_skill=source_skill,
            source_commit=source_commit,
            adapter=adapter,
            verdict="INCONCLUSIVE",
            checks=pre_checks + [{"name": "validator_json_parse", "threshold": "valid_json_object", "measured": "INVALID", "passed": False}],
            validity_bounds_checked=False,
            evidence_artifacts=evidence_artifacts,
            retrieval_time=retrieval_time,
            execution_time=execution_time,
            mono_start_ns=mono_start_ns,
            child_exit_code=child_rc,
            reasons=[f"Malformed or missing validator JSON output: {detail}"],
            gate_chain=gate_chain,
            violated_rule="MALFORMED_VALIDATOR_JSON",
            retryable=True,
        )

    verdict, checks, vb_checked, reasons = _evaluate_adapter(adapter, parsed_payload)

    # TC-COMB-03: Chain taint propagation (parent receipts & parent_dependencies)
    is_tainted, taint_reasons, parent_leaks = _check_chain_taint(parent_receipt_paths, parsed_payload, forbidden_leak_keys)
    if parent_leaks:
        return _build_envelope(
            gate_id=gate_id,
            source_skill=source_skill,
            source_commit=source_commit,
            adapter=adapter,
            verdict="SECURITY_VIOLATION",
            checks=pre_checks + [{"name": "parent_blind_leak_guard", "threshold": 0, "measured": len(parent_leaks), "passed": False}],
            validity_bounds_checked=False,
            evidence_artifacts=evidence_artifacts,
            retrieval_time=retrieval_time,
            execution_time=execution_time,
            mono_start_ns=mono_start_ns,
            child_exit_code=child_rc,
            reasons=_redact_reasons([f"Forbidden key leaked in parent receipt: {parent_leaks}"], forbidden_leak_keys),
            gate_chain=gate_chain,
            violated_rule="BLIND_KEY_LEAK_PARENT",
            retryable=False,
        )
    if is_tainted:
        checks.append({"name": "chain_taint_free", "threshold": True, "measured": False, "passed": False})
        reasons.extend(taint_reasons)
        # Monotonic precedence: 13 > 11 > 10 > 12 > 0 (never downgrade worse errors, always block ACCEPT)
        if verdict == "ACCEPT":
            verdict = "INCONCLUSIVE"

    if child_rc != 0 and verdict == "ACCEPT":
        checks.append({"name": "child_exit_code_zero", "threshold": 0, "measured": child_rc, "passed": False})
        reasons.append(f"Child exited with non-zero code {child_rc}; ACCEPT downgraded fail-closed to INCONCLUSIVE")
        verdict = "INCONCLUSIVE"

    return _build_envelope(
        gate_id=gate_id,
        source_skill=source_skill,
        source_commit=source_commit,
        adapter=adapter,
        verdict=verdict,
        checks=pre_checks + checks,
        validity_bounds_checked=vb_checked,
        evidence_artifacts=evidence_artifacts,
        retrieval_time=retrieval_time,
        execution_time=execution_time,
        mono_start_ns=mono_start_ns,
        child_exit_code=child_rc,
        reasons=_redact_reasons(reasons, forbidden_leak_keys),
        gate_chain=gate_chain,
        violated_rule=None if verdict == "ACCEPT" else verdict,
        retryable=verdict in ("REJECT", "OUT_OF_SCOPE", "INCONCLUSIVE"),
    )


def _atomic_write_json(target: Path, data: dict[str, Any]) -> None:
    rendered = json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
    from yr_common import utf8_lossy

    write_atomic(target, utf8_lossy(rendered))


def _is_windows_shell_script(cmd0: str) -> bool:
    return os.name == "nt" and cmd0.lower().endswith((".bat", ".cmd"))


def _strict_i64(text: str) -> int:
    """Parse like Rust's i64::from_str: optional sign, ASCII digits only, 64-bit range."""
    if re.fullmatch(r"[+-]?[0-9]+", text) is None:
        raise argparse.ArgumentTypeError(f"invalid integer value '{text}'")
    value = int(text)
    if not -(1 << 63) <= value < (1 << 63):
        raise argparse.ArgumentTypeError(f"integer value '{text}' is out of range")
    return value


def main(argv: list[str] | None = None) -> int:
    # DEF-05: Force UTF-8 output to prevent cp932 UnicodeEncodeError
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass

    mono_start_ns = time.monotonic_ns()
    now_iso = _utc_now_iso()
    ap = UsageErrorParser(
        description="SIEVE deterministic gate wrapper (sieve.gate.v1). Pass child command after '--'."
    )
    ap.add_argument("--gate-id", required=True, help="Unique gate execution ID")
    ap.add_argument("--source-skill", required=True, help="Upstream skill identifier")
    ap.add_argument("--source-commit", required=True, help="Pinned upstream commit SHA")
    ap.add_argument("--adapter", choices=ADAPTERS, default="generic_json", help="Deterministic validator adapter")
    ap.add_argument("--timeout", type=_strict_i64, default=30, help=f"Hard subprocess timeout in seconds (1..{MAX_TIMEOUT_SEC})")
    from yr_common import nonempty_path

    ap.add_argument("--evidence-artifact", action="append", type=nonempty_path, default=[], help="Evidence file path to SHA-256 bind (repeatable)")
    ap.add_argument("--forbidden-key", action="append", default=[], help="Additional blind-eval forbidden leak key (repeatable)")
    ap.add_argument("--geom-receipt", type=nonempty_path, help="Mandatory Gate 1 (geom_precheck.py) receipt JSON to bind into cryptographic hash chain")
    ap.add_argument("--input-file", type=nonempty_path, help="Raw input file path for Gate 3 TOCTOU SHA-256 re-verification against Gate 1")
    ap.add_argument("--pre-gate-receipt", type=nonempty_path, help="Optional Gate 2 (Pravda Screen v0.5+) receipt JSON")
    ap.add_argument("--human-override-token", help="Explicit human override token while Pravda Screen v0.4 is unpromoted")
    ap.add_argument("--parent-receipt", action="append", type=nonempty_path, default=[], help="Upstream receipt JSON for TC-COMB-03 taint propagation (repeatable)")
    ap.add_argument("--json-out", type=nonempty_path, help="Optional path to write sieve.gate.v1 receipt JSON")
    ap.add_argument("child_cmd", nargs=argparse.REMAINDER, help="Child command after '--'")
    args = ap.parse_args(argv)
    _raw_argv = list(sys.argv[1:] if argv is None else argv)
    if args.child_cmd and "--" not in _raw_argv:
        ap.error("the child command must follow '--'")

    json_out_path = Path(args.json_out) if args.json_out else None
    evidence_paths = [Path(p) for p in args.evidence_artifact]
    forbidden = tuple(DEFAULT_FORBIDDEN_LEAK_MARKERS) + tuple(args.forbidden_key)

    # Collision guard (DEF-06, DEF-A01, DEF-B06, TC-COMB-04): --json-out must never alias any
    # input, receipt or evidence file (same path, hard link, symlink or junction).
    protected_inputs = list(evidence_paths)
    if args.geom_receipt:
        protected_inputs.append(Path(args.geom_receipt))
    if args.input_file:
        protected_inputs.append(Path(args.input_file))
    if args.pre_gate_receipt:
        protected_inputs.append(Path(args.pre_gate_receipt))
    for pr in args.parent_receipt:
        protected_inputs.append(Path(pr))

    collision_detected = False
    hostile_out: str | None = None
    write_failed: str | None = None
    write_out_allowed = json_out_path is not None
    if json_out_path is not None:
        hostile_out = hostile_reason(json_out_path)
        if hostile_out is not None:
            write_out_allowed = False
        elif any(paths_alias(ep, json_out_path) for ep in protected_inputs):
            collision_detected = True
            write_out_allowed = False
        if write_out_allowed:
            try:
                _atomic_write_json(
                    json_out_path,
                    _build_envelope(
                        gate_id=args.gate_id,
                        source_skill=args.source_skill,
                        source_commit=args.source_commit,
                        adapter=args.adapter,
                        verdict="INCONCLUSIVE",
                        checks=[{"name": "execution_in_progress_sentinel", "threshold": True, "measured": False, "passed": False}],
                        validity_bounds_checked=False,
                        evidence_artifacts=[],
                        retrieval_time=now_iso,
                        execution_time=now_iso,
                        mono_start_ns=mono_start_ns,
                        child_exit_code=None,
                        reasons=["Non-ACCEPT sentinel written prior to execution"],
                        violated_rule="SENTINEL_IN_PROGRESS",
                        retryable=True,
                    ),
                )
            except OSError as exc:
                write_failed = str(exc)
                write_out_allowed = False

    def _finish(env: dict[str, Any]) -> int:
        """Apply the precedence rules, write the receipt (never silently), print, return the exit code."""
        _escalate_input_leaks(
            env,
            list(args.parent_receipt) + [args.geom_receipt, args.pre_gate_receipt],
            evidence_paths,
            forbidden,
        )
        if hostile_out is not None:
            env["checks"].append({"name": "json_out_safe_path", "threshold": True, "measured": False, "passed": False})
            env["reasons"].append(f"--json-out refused: {hostile_out}")
            if env["verdict"] != "SECURITY_VIOLATION":
                _escalate(env, "SECURITY_VIOLATION", "JSON_OUT_HOSTILE_PATH", False)
        if collision_detected:
            env["checks"].append({"name": "json_out_no_collision", "threshold": True, "measured": False, "passed": False})
            env["reasons"].append("Entry guard blocked --json-out write due to collision with protected input/evidence")
            if env["verdict"] == "ACCEPT":
                _escalate(env, "INCONCLUSIVE", "JSON_OUT_COLLISION", True)
        write_err = write_failed
        if write_out_allowed and json_out_path is not None:
            try:
                _atomic_write_json(json_out_path, env)
            except OSError as exc:
                write_err = str(exc)
        if write_err is not None:
            # Never silent: a receipt that could not be written cannot back an ACCEPT.
            print(f"[ERROR] --json-out receipt not written: {write_err}", file=sys.stderr)
            env["checks"].append({"name": "json_out_written", "threshold": True, "measured": False, "passed": False})
            env["reasons"].append(f"--json-out receipt could not be written: {write_err}")
            if env["verdict"] == "ACCEPT":
                _escalate(env, "INCONCLUSIVE", "JSON_OUT_WRITE_FAILED", True)
        print(json.dumps(env, ensure_ascii=False, indent=2, allow_nan=False))
        return int(env["exit_code"])

    def _entry_guard(rule: str, checks: list[dict[str, Any]], reason: str) -> int:
        env = _build_envelope(
            gate_id=args.gate_id,
            source_skill=args.source_skill,
            source_commit=args.source_commit,
            adapter=args.adapter,
            verdict="INCONCLUSIVE",
            checks=checks,
            validity_bounds_checked=False,
            evidence_artifacts=[],
            retrieval_time=now_iso,
            execution_time=now_iso,
            mono_start_ns=mono_start_ns,
            child_exit_code=None,
            reasons=[reason],
            gate_stage="ENTRY_GUARD",
            violated_rule=rule,
            retryable=True,
        )
        return _finish(env)

    cmd = list(args.child_cmd)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]

    # Entry guards (same order and rules as the Rust implementation)
    if _is_blank(args.gate_id) or _is_blank(args.source_skill) or _is_blank(args.source_commit):
        return _entry_guard(
            "INVALID_ARGUMENT",
            [{"name": "identity_arguments_non_blank", "threshold": True, "measured": False, "passed": False}],
            "gate_id, source_skill and source_commit must be non-blank",
        )
    if args.timeout <= 0 or args.timeout > MAX_TIMEOUT_SEC:
        return _entry_guard(
            "INVALID_TIMEOUT",
            [{"name": "timeout_bounds", "threshold": "1..300", "measured": args.timeout, "passed": False}],
            f"timeout_sec must be in 1..={MAX_TIMEOUT_SEC}, got {args.timeout}",
        )
    if not cmd:
        return _entry_guard("MISSING_CHILD_CMD", [], "Missing child command after '--'")
    if any(a == "" for a in cmd) or _is_windows_shell_script(cmd[0]):
        return _entry_guard(
            "INVALID_CHILD_CMD",
            [{"name": "child_cmd_well_formed", "threshold": True, "measured": False, "passed": False}],
            "Child command must be non-empty strings and must not be a Windows shell script (.bat/.cmd)",
        )

    try:
        receipt = run_sieve_gate(
            gate_id=args.gate_id,
            source_skill=args.source_skill,
            source_commit=args.source_commit,
            cmd=cmd,
            adapter=args.adapter,
            timeout_sec=args.timeout,
            evidence_paths=evidence_paths,
            forbidden_leak_keys=forbidden,
            geom_receipt_path=Path(args.geom_receipt) if args.geom_receipt else None,
            input_file_path=Path(args.input_file) if args.input_file else None,
            pre_gate_receipt_path=Path(args.pre_gate_receipt) if args.pre_gate_receipt else None,
            human_override_token=args.human_override_token,
            parent_receipt_paths=[Path(p) for p in args.parent_receipt],
        )
        return _finish(receipt)
    except Exception as exc:  # fail-closed main() boundary
        return _entry_guard(
            "UNHANDLED_GATE_ERROR",
            [{"name": "gate_runtime_boundary", "threshold": "OK", "measured": "FAIL_CLOSED", "passed": False}],
            f"Unhandled gate error ({type(exc).__name__}): {exc}",
        )


if __name__ == "__main__":
    sys.exit(main())
