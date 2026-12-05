#!/usr/bin/env python3
r"""YamRail/Drawing-Validation:
End-to-End 3-Stage Serial Gate Compound Path Audit (DXF Version-Profile x Gate 1 -> Gate 2 -> Gate 3).

Verifies 100% Python vs Rust parity, monotonic exit precedence (13 > 11 > 10 > 12 > 0),
and zero panics (panic=0) across TC-DXF-COMB-01 through TC-DXF-COMB-06:
  - TC-DXF-COMB-01: DXF Profile TOCTOU swap (SET_A AC1009/CP932 -> swap to SET_B1 UTF-8 / SET_B2 gc65) -> Exit 13
  - TC-DXF-COMB-02: R12 ACCEPT (insunits=false advisory) -> Gate 2 HOLD(78) -> downstream ACCEPT(0) -> Exit 12
  - TC-DXF-COMB-03: DXF/parent secret leak (\u005f BLIND_REFERENCE_KEY) x timeout(12) x --json-out collision -> Exit 13
  - TC-DXF-COMB-04: MSVC NaN (1.#IND / 1.#QNAN0 / NAN(IND)) & tainted parent receipt -> downstream PASS(0) -> Exit 10 / 12 (never 0)
  - TC-DXF-COMB-05: Windows hostile paths on DXF isolated worker (mixed UNC, \??\, C:..\, NTFS Junction) -> Exit 13 & 0 escaped files
  - TC-DXF-COMB-06: Orphan descendant cleanup on DXF pipeline (Exit 0 & timeout) -> grandchild PID alive=False via Win32 JobObject
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

PY = sys.executable
REPO = Path(__file__).resolve().parent.parent
RS_BIN = REPO / "rust" / "dxf-gate" / "target" / "release" / ("dxf-gate.exe" if os.name == "nt" else "dxf-gate")
PY_GEOM = REPO / "python" / "geom_precheck.py"
PY_SIEVE = REPO / "python" / "sieve_gate.py"
COMMIT_PIN = "119b1a946e2ea43784f5d045057b59757a1a7dd1"

PANIC_MARKERS = ("panicked at", "stack overflow", "RUST_BACKTRACE", "fatal runtime error", "Traceback (most recent call last)")


def require(cond: bool, msg: str) -> None:
    if not cond:
        print(f"[SIEVE_DXF_PATH_FAIL] {msg}", file=sys.stderr)
        sys.exit(1)


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def is_pid_alive_win(pid: int) -> bool:
    if os.name != "nt":
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    h = k32.OpenProcess(0x1000, False, pid)
    if not h:
        return False
    try:
        code = ctypes.c_ulong(0)
        if not k32.GetExitCodeProcess(h, ctypes.byref(code)):
            return False
        return code.value == 259  # STILL_ACTIVE
    finally:
        k32.CloseHandle(h)


def run_json(cmd: list[str], timeout: int = 20) -> tuple[int, dict, str]:
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    combined = (p.stdout or "") + "\n" + (p.stderr or "")
    require(not any(m in combined for m in PANIC_MARKERS), f"PANIC/TRACEBACK detected: {combined[:400]!r}")
    data = json.loads(p.stdout)
    require(p.returncode == data["exit_code"], f"RC {p.returncode} != json exit_code {data['exit_code']}")
    require(data.get("authority_effect") == "NONE", "authority_effect != NONE")
    require(data.get("canonical_effect") == "NONE", "canonical_effect != NONE")
    require(data.get("human_gate") == "NOT_EXECUTED", "human_gate != NOT_EXECUTED")
    return p.returncode, data, p.stdout


def assert_gate_parity(
    case_id: str,
    py_cmd: list[str],
    rs_cmd: list[str],
    exp_rc: int,
    exp_verdict: str,
) -> tuple[dict, dict, str]:
    py_rc, py_d, _ = run_json(py_cmd)
    rs_rc, rs_d, rs_raw = run_json(rs_cmd)
    py_v = py_d.get("verdict", py_d.get("geom_precheck_status", py_d.get("status")))
    rs_v = rs_d.get("verdict", rs_d.get("geom_precheck_status", rs_d.get("status")))
    require(py_rc == exp_rc and rs_rc == exp_rc, f"{case_id}: expected rc={exp_rc}, got py={py_rc} rs={rs_rc}")
    require(py_v == exp_verdict and rs_v == exp_verdict, f"{case_id}: expected verdict={exp_verdict}, got py={py_v} rs={rs_v}")
    print(f"[PASS][{case_id}] py_rc={py_rc} rs_rc={rs_rc} verdict={rs_v} panic=0")
    return py_d, rs_d, rs_raw


def make_valid_r12_cp932_dxf() -> bytes:
    return (
        b"  0\r\nSECTION\r\n  2\r\nHEADER\r\n  9\r\n$ACADVER\r\n  1\r\nAC1009\r\n"
        b"  9\r\n$DWGCODEPAGE\r\n  3\r\nANSI_932\r\n  0\r\nENDSEC\r\n"
        b"  0\r\nSECTION\r\n  2\r\nENTITIES\r\n  0\r\nTEXT\r\n  1\r\n"
        + "神戸市標準図".encode("cp932")
        + b"\r\n  0\r\nENDSEC\r\n  0\r\nEOF\r\n"
    )


def main() -> int:
    require(RS_BIN.is_file(), f"Missing Rust release binary: {RS_BIN}")
    print(f"RS_BIN_SHA256 = {sha256_file(RS_BIN)} ({RS_BIN.stat().st_size} bytes)")
    total = 0

    with tempfile.TemporaryDirectory(prefix="yr_dxf_sieve_paths_") as tmp:
        td = Path(tmp)

        # ======================================================================
        # TC-DXF-COMB-01: DXF Profile TOCTOU Swap (SET_A -> SET_B1 / SET_B2) -> Exit 13
        # ======================================================================
        for swap_tag, swapped_bytes in [
            (
                "SET_B1_UTF8",
                make_valid_r12_cp932_dxf().decode("cp932").encode("utf-8"),
            ),
            (
                "SET_B2_GC65",
                b"0\r\nSECTION\r\n2\r\nHEADER\r\n9\r\n$ACADVER\r\n1\r\nAC1009\r\n9\r\n$DWGCODEPAGE\r\n3\r\nANSI_932\r\n0\r\nENDSEC\r\n"
                b"0\r\nSECTION\r\n2\r\nTABLES\r\n0\r\nTABLE\r\n2\r\nLTYPE\r\n65\r\n0\r\n0\r\nENDTAB\r\n0\r\nENDSEC\r\n0\r\nEOF\r\n",
            ),
        ]:
            dxf_p = td / f"toctou_{swap_tag}.dxf"
            dxf_p.write_bytes(make_valid_r12_cp932_dxf())
            g1_rec = td / f"g1_{swap_tag}.json"
            rc_g1, d_g1, _ = run_json([str(RS_BIN), "geom-precheck", str(dxf_p), "--json-out", str(g1_rec)])
            require(rc_g1 == 0 and d_g1["dxf_profile"]["profile_id"] == "DXF-P1-CODEPAGE", "Gate 1 SET_A must pass")

            # Attacker swaps the DXF on disk AFTER Gate 1 passed!
            dxf_p.write_bytes(swapped_bytes)

            common = [
                "--gate-id", f"TC-DXF-COMB-01-{swap_tag}",
                "--source-skill", "quick-fea",
                "--source-commit", COMMIT_PIN,
                "--geom-receipt", str(g1_rec),
                "--input-file", str(dxf_p),
                "--human-override-token", "AUDIT-OVERRIDE",
                "--", PY, "-c", 'print(\'{"verdict":"ACCEPT","validity_bounds_checked":true}\')',
            ]
            assert_gate_parity(
                f"TC_DXF_COMB_01_TOCTOU_{swap_tag}",
                [PY, str(PY_SIEVE), *common],
                [str(RS_BIN), "gate", *common],
                13,
                "SECURITY_VIOLATION",
            )
            total += 1

        # ======================================================================
        # TC-DXF-COMB-02: R12 ACCEPT (insunits=false advisory) -> Gate 2 HOLD(78) -> downstream ACCEPT(0) -> Exit 12
        # ======================================================================
        r12_dxf = td / "r12_valid.dxf"
        r12_dxf.write_bytes(make_valid_r12_cp932_dxf())
        r12_g1 = td / "r12_g1.json"
        rc_r12, d_r12, _ = run_json([str(RS_BIN), "geom-precheck", str(r12_dxf), "--json-out", str(r12_g1)])
        require(rc_r12 == 0 and d_r12["dxf_profile"]["insunits_present"] is False, "R12 insunits_present must be False")

        # Gate 2: Pravda unpromoted HOLD (exit 78 -> verdict INCONCLUSIVE, exit_code 12)
        g2_hold = td / "g2_hold.json"
        rc_g2, d_g2, _ = run_json([
            str(RS_BIN), "gate",
            "--gate-id", "G2-PRAVDA-HOLD",
            "--source-skill", "quick-fea",
            "--source-commit", COMMIT_PIN,
            "--geom-receipt", str(r12_g1),
            "--input-file", str(r12_dxf),
            "--human-override-token", "AUDIT-OVERRIDE",
            "--json-out", str(g2_hold),
            "--", PY, "-c", "import sys; sys.exit(78)",
        ])
        require(rc_g2 == 12 and d_g2["verdict"] == "INCONCLUSIVE", "Gate 2 HOLD must emit exit 12")

        common_c2 = [
            "--gate-id", "TC-DXF-COMB-02",
            "--source-skill", "quick-fea",
            "--source-commit", COMMIT_PIN,
            "--geom-receipt", str(r12_g1),
            "--input-file", str(r12_dxf),
            "--parent-receipt", str(g2_hold),
            "--human-override-token", "AUDIT-OVERRIDE",
            "--", PY, "-c", 'print(\'{"verdict":"ACCEPT","validity_bounds_checked":true}\')',
        ]
        assert_gate_parity(
            "TC_DXF_COMB_02_R12_HOLD_VS_DOWNSTREAM_ACCEPT",
            [PY, str(PY_SIEVE), *common_c2],
            [str(RS_BIN), "gate", *common_c2],
            12,
            "INCONCLUSIVE",
        )
        total += 1

        # ======================================================================
        # TC-DXF-COMB-03: Secret Leak (\u005f BLIND_REFERENCE_KEY) x Timeout(12) x --json-out Collision -> Exit 13
        # ======================================================================
        secret_parent = td / "secret_parent.json"
        secret_parent.write_text(
            '{"verdict":"INCONCLUSIVE","exit_code":12,"note":"BLIND\\u005fREFERENCE\\u005fKEY=TOPSECRET999"}\n',
            encoding="utf-8",
        )
        ev_sha_before = sha256_file(r12_g1)

        common_c3 = [
            "--gate-id", "TC-DXF-COMB-03",
            "--source-skill", "quick-fea",
            "--source-commit", COMMIT_PIN,
            "--geom-receipt", str(r12_g1),
            "--input-file", str(r12_dxf),
            "--parent-receipt", str(secret_parent),
            "--timeout", "1",
            "--json-out", str(r12_g1),
            "--human-override-token", "AUDIT-OVERRIDE",
            "--", PY, "-c", "import time; time.sleep(5)",
        ]
        _, _, rs_raw_c3 = assert_gate_parity(
            "TC_DXF_COMB_03_SECRET_X_TIMEOUT_X_COLLISION",
            [PY, str(PY_SIEVE), *common_c3],
            [str(RS_BIN), "gate", *common_c3],
            13,
            "SECURITY_VIOLATION",
        )
        require(sha256_file(r12_g1) == ev_sha_before, "Existing evidence file (geom-receipt) was overwritten on collision!")
        require("TOPSECRET999" not in rs_raw_c3 and "BLIND_REFERENCE_KEY" not in rs_raw_c3, "Secret echoed in Gate 3 receipt!")
        total += 1

        # ======================================================================
        # TC-DXF-COMB-04: MSVC NaN (1.#IND / 1.#QNAN0 / NAN(IND)) & Tainted Parent -> Downstream PASS -> Never 0
        # ======================================================================
        for tag, bad_tok in [
            ("MSVC_1_DOT_IND", b"1.#IND"),
            ("MSVC_1_DOT_QNAN0", b"1.#QNAN0"),
            ("NAN_IND_PAREN", b"NAN(IND)"),
        ]:
            nan_dxf = td / f"nan_{tag}.dxf"
            nan_dxf.write_bytes(
                b"0\nSECTION\n2\nHEADER\n9\n$ACADVER\n1\nAC1032\n0\nENDSEC\n"
                b"0\nSECTION\n2\nENTITIES\n0\nLINE\n8\n0\n10\n" + bad_tok + b"\n20\n0.0\n0\nENDSEC\n0\nEOF\n"
            )
            nan_g1 = td / f"nan_g1_{tag}.json"
            rc_ng1, d_ng1, _ = run_json([str(RS_BIN), "geom-precheck", str(nan_dxf), "--json-out", str(nan_g1)])
            require(rc_ng1 == 10 and d_ng1["geom_precheck_status"] == "REJECT", f"Gate 1 must REJECT {tag}")

            common_c4 = [
                "--gate-id", f"TC-DXF-COMB-04-{tag}",
                "--source-skill", "quick-fea",
                "--source-commit", COMMIT_PIN,
                "--geom-receipt", str(nan_g1),
                "--input-file", str(nan_dxf),
                "--adapter", "engineering-calc-report",
                "--human-override-token", "AUDIT-OVERRIDE",
                "--", PY, "-c", 'print(\'{"ms":0.5,"status":"PASS","validity_bounds_checked":true}\')',
            ]
            py_rc, py_d, _ = run_json([PY, str(PY_SIEVE), *common_c4])
            rs_rc, rs_d, _ = run_json([str(RS_BIN), "gate", *common_c4])
            require(py_rc == rs_rc and rs_rc in (10, 12), f"TC_DXF_COMB_04_{tag}: expected rc in (10,12), got py={py_rc} rs={rs_rc}")
            print(f"[PASS][TC_DXF_COMB_04_{tag}] py_rc={py_rc} rs_rc={rs_rc} verdict={rs_d['verdict']} panic=0")
            total += 1

        # Tainted parent receipt (degraded + synthetic) -> downstream PASS -> Exit 12
        tainted_parent = td / "tainted_parent.json"
        tainted_parent.write_text(
            '{"verdict":"ACCEPT","exit_code":0,"degraded_mode":true,"synthetic":true}\n',
            encoding="utf-8",
        )
        common_c4t = [
            "--gate-id", "TC-DXF-COMB-04-TAINT",
            "--source-skill", "quick-fea",
            "--source-commit", COMMIT_PIN,
            "--geom-receipt", str(r12_g1),
            "--input-file", str(r12_dxf),
            "--parent-receipt", str(tainted_parent),
            "--adapter", "engineering-calc-report",
            "--human-override-token", "AUDIT-OVERRIDE",
            "--", PY, "-c", 'print(\'{"ms":0.5,"status":"PASS","validity_bounds_checked":true}\')',
        ]
        assert_gate_parity(
            "TC_DXF_COMB_04_TAINTED_PARENT_VS_PASS",
            [PY, str(PY_SIEVE), *common_c4t],
            [str(RS_BIN), "gate", *common_c4t],
            12,
            "INCONCLUSIVE",
        )
        total += 1

        # ======================================================================
        # TC-DXF-COMB-05: Windows Hostile Paths on DXF Isolated Worker -> Exit 13 & 0 Escaped Files
        # ======================================================================
        work_dir = td / "dxf_work"
        outside_dir = td / "dxf_outside"
        work_dir.mkdir()
        outside_dir.mkdir()
        in_dxf = work_dir / "safe.dxf"
        in_dxf.write_bytes(make_valid_r12_cp932_dxf())
        before_outside = set(outside_dir.rglob("*"))

        hostile_paths = [
            ("MIXED_UNC_SL_BS", r"\/evilserver/share/evil.dxf"),
            ("MIXED_UNC_BS_SL", r"/\evilserver\share\evil.dxf"),
            ("NT_NAMESPACE", r"\??\C:\Windows\Temp\evil.dxf"),
            ("DRIVE_RELATIVE", r"C:..\evil.dxf"),
        ]
        if os.name == "nt":
            junc = work_dir / "junc_escape"
            mk = subprocess.run(["cmd", "/c", "mklink", "/J", str(junc), str(outside_dir)], capture_output=True)
            require(mk.returncode == 0, f"mklink /J failed: {mk.stderr!r}")
            hostile_paths.append(("NTFS_JUNCTION", str(junc / "escaped_out.json")))

        for tag, bad_out in hostile_paths:
            rs_cmd = [
                str(RS_BIN), "worker-run",
                "--skill", "quick-fea",
                "--work-dir", str(work_dir),
                "--input", str(in_dxf),
                "--output-json", bad_out,
                "--", PY, "-c", 'print("{}")',
            ]
            rs_rc, rs_d, _ = run_json(rs_cmd)
            require(rs_rc == 13 and rs_d["verdict"] == "SECURITY_VIOLATION", f"TC_DXF_COMB_05_{tag}: expected 13, got {rs_rc}")
            print(f"[PASS][TC_DXF_COMB_05_{tag}] rs_rc={rs_rc} verdict={rs_d['verdict']} escaped_files=0 panic=0")
            total += 1

        after_outside = set(outside_dir.rglob("*"))
        require(after_outside == before_outside, f"Files escaped work_dir: {after_outside - before_outside}")

        # ======================================================================
        # TC-DXF-COMB-06: Win32 JobObject Orphan Descendant Cleanup on DXF Pipeline (Exit 0 & Timeout)
        # ======================================================================
        for mode, extra_code, exp_rc, exp_v in [
            ("EXIT0", 'print(\'{"verdict":"ACCEPT","validity_bounds_checked":true}\')', 0, "ACCEPT"),
            ("TIMEOUT", "import time; time.sleep(10)", 12, "INCONCLUSIVE"),
        ]:
            pid_file = td / f"gc_pid_{mode}.txt"
            spawn_script = (
                "import subprocess, sys, pathlib; "
                "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
                f"pathlib.Path(r'{pid_file}').write_text(str(p.pid), encoding='utf-8'); "
                f"{extra_code}"
            )
            cmd = [
                str(RS_BIN), "gate",
                "--gate-id", f"TC-DXF-COMB-06-{mode}",
                "--source-skill", "quick-fea",
                "--source-commit", COMMIT_PIN,
                "--geom-receipt", str(r12_g1),
                "--input-file", str(r12_dxf),
                "--timeout", "1",
                "--human-override-token", "AUDIT-OVERRIDE",
                "--", PY, "-c", spawn_script,
            ]
            rs_rc, rs_d, _ = run_json(cmd)
            require(rs_rc == exp_rc and rs_d["verdict"] == exp_v, f"TC_DXF_COMB_06_{mode}: expected {exp_rc}/{exp_v}, got {rs_rc}/{rs_d['verdict']}")
            gc_pid = int(pid_file.read_text(encoding="utf-8").strip())
            time.sleep(0.15)
            alive = is_pid_alive_win(gc_pid)
            require(not alive, f"TC_DXF_COMB_06_{mode}: orphan grandchild PID={gc_pid} still alive!")
            print(f"[PASS][TC_DXF_COMB_06_{mode}] rs_rc={rs_rc} verdict={rs_d['verdict']} grandchild_pid={gc_pid} alive={alive} panic=0")
            total += 1

        # ======================================================================
        # WP-FINAL-03: TC-SIEVE-NEW-01..05 Compound-Path Regression on Symbol Guard & Repair
        # ======================================================================
        bad_tilde_dxf = td / "sieve_new_tilde.dxf"
        bad_tilde_dxf.write_bytes(
            b"0\r\nSECTION\r\n2\r\nHEADER\r\n9\r\n$ACADVER\r\n1\r\nAC1009\r\n0\r\nENDSEC\r\n"
            b"0\r\nSECTION\r\n2\r\nBLOCKS\r\n0\r\nBLOCK\r\n8\r\n0\r\n2\r\n-000-~1\r\n70\r\n0\r\n10\r\n0.0\r\n20\r\n0.0\r\n0\r\nENDBLK\r\n0\r\nENDSEC\r\n0\r\nEOF\r\n"
        )

        # TC-SIEVE-NEW-01: Security violation (Exit 13: traversal / mixed UNC) + illegal '~' BLOCK (Exit 10) -> Exit 13 & 0 outputs
        for tag, hostile_out in [
            ("TRAVERSAL", str(td / "sub" / ".." / "escaped.dxf")),
            ("MIXED_UNC", r"\/evilserver/share/out.dxf"),
            ("NT_NS", r"\??\C:\Windows\Temp\out.dxf"),
        ]:
            rc_s1, d_s1, _ = run_json([str(RS_BIN), "repair", str(bad_tilde_dxf), "--out", hostile_out])
            require(rc_s1 == 13 and d_s1.get("verdict") == "SECURITY_VIOLATION", f"TC-SIEVE-NEW-01-{tag}: exp 13, got {rc_s1} {d_s1}")
            require(not (td / "escaped.dxf").exists(), f"TC-SIEVE-NEW-01-{tag}: escaped file created!")
            print(f"[PASS][TC_SIEVE_NEW_01_{tag}] rs_rc={rc_s1} verdict={d_s1['verdict']} escaped=0 panic=0")
            total += 1

        # TC-SIEVE-NEW-02: OUT_OF_SCOPE (Exit 11) + YOKAI-AO-04 empty LTYPE (Exit 10) -> Exit 11 (11 > 10 precedence)
        oos_ltype_dxf = td / "oos_empty_ltype.dxf"
        oos_ltype_dxf.write_bytes(
            b"0\r\nSECTION\r\n2\r\nHEADER\r\n9\r\n$ACADVER\r\n1\r\nAC9999\r\n0\r\nENDSEC\r\n"
            b"0\r\nSECTION\r\n2\r\nBLOCKS\r\n0\r\nBLOCK\r\n8\r\n0\r\n2\r\nBLK1\r\n70\r\n0\r\n10\r\n0.0\r\n20\r\n0.0\r\n"
            b"0\r\nARC\r\n8\r\n0\r\n6\r\n\r\n10\r\n0.0\r\n20\r\n0.0\r\n40\r\n1.0\r\n50\r\n0.0\r\n51\r\n90.0\r\n0\r\nENDBLK\r\n0\r\nENDSEC\r\n0\r\nEOF\r\n"
        )
        rc_py_s2, d_py_s2, _ = run_json([PY, str(PY_GEOM), str(oos_ltype_dxf)])
        rc_rs_s2, d_rs_s2, _ = run_json([str(RS_BIN), "geom-precheck", str(oos_ltype_dxf)])
        require(rc_py_s2 == 11 and rc_rs_s2 == 11, f"TC-SIEVE-NEW-02: exp 11, got py={rc_py_s2} rs={rc_rs_s2}")
        print(f"[PASS][TC_SIEVE_NEW_02_OOS_OVER_EMPTY_LTYPE] py_rc={rc_py_s2} rs_rc={rc_rs_s2} panic=0")
        total += 1

        # TC-SIEVE-NEW-03: Non-repairable defect (1.#IND) + repairable '~' BLOCK -> REFUSE (Exit 10, 0 bytes)
        nan_tilde_dxf = td / "nan_plus_tilde.dxf"
        nan_tilde_out = td / "nan_plus_tilde_out.dxf"
        nan_tilde_dxf.write_bytes(
            b"0\r\nSECTION\r\n2\r\nHEADER\r\n9\r\n$ACADVER\r\n1\r\nAC1009\r\n0\r\nENDSEC\r\n"
            b"0\r\nSECTION\r\n2\r\nBLOCKS\r\n0\r\nBLOCK\r\n8\r\n0\r\n2\r\n-000-~1\r\n70\r\n0\r\n10\r\n1.#IND\r\n20\r\n0.0\r\n0\r\nENDBLK\r\n0\r\nENDSEC\r\n0\r\nEOF\r\n"
        )
        rc_s3, d_s3, _ = run_json([str(RS_BIN), "repair", str(nan_tilde_dxf), "--out", str(nan_tilde_out)])
        require(rc_s3 == 10 and not nan_tilde_out.exists(), f"TC-SIEVE-NEW-03: exp 10 no output, got {rc_s3}")
        print(f"[PASS][TC_SIEVE_NEW_03_NON_REPAIRABLE_REFUSE] rs_rc={rc_s3} status={d_s3['status']} output=False panic=0")
        total += 1

        # TC-SIEVE-NEW-03B: genuinely truncated file (no ENDSEC / EOF) + repairable '~' BLOCK
        cut_dxf = td / "cut_plus_tilde.dxf"
        cut_out = td / "cut_plus_tilde_out.dxf"
        cut_bytes = bad_tilde_dxf.read_bytes()
        cut_dxf.write_bytes(cut_bytes[: cut_bytes.index(b"0\r\nENDBLK")])
        rc_cut, d_cut, _ = run_json([str(RS_BIN), "repair", str(cut_dxf), "--out", str(cut_out)])
        require(rc_cut == 10 and not cut_out.exists(), f"TC-SIEVE-NEW-03B: exp 10 no output, got {rc_cut} {d_cut}")
        print(f"[PASS][TC_SIEVE_NEW_03B_TRUNCATED_EOF] rs_rc={rc_cut} status={d_cut['status']} output=False panic=0")
        total += 1

        # TC-SIEVE-NEW-04: In-place repair attempt (case alias) -> REFUSE (Exit 10)
        sha_before = hashlib.sha256(bad_tilde_dxf.read_bytes()).hexdigest()
        rc_s4, d_s4, _ = run_json([str(RS_BIN), "repair", str(bad_tilde_dxf), "--out", str(td / "." / "SIEVE_NEW_TILDE.DXF")])
        require(rc_s4 == 10 and d_s4.get("status") == "REFUSED", f"TC-SIEVE-NEW-04: exp 10 REFUSED, got {rc_s4} {d_s4}")
        require(hashlib.sha256(bad_tilde_dxf.read_bytes()).hexdigest() == sha_before, "TC-SIEVE-NEW-04: input modified")
        print(f"[PASS][TC_SIEVE_NEW_04_INPLACE_ALIAS_REFUSE] rs_rc={rc_s4} status={d_s4['status']} panic=0")
        total += 1

        # TC-SIEVE-NEW-05: yr.binding/1 non-authority invariants on ALL repair JSON receipts (success, refusal, security)
        ok_rep_out = td / "ok_rep_out.dxf"
        ok_rep_rcpt = td / "ok_rep_rcpt.json"
        rc_s5, d_s5, _ = run_json([str(RS_BIN), "repair", str(bad_tilde_dxf), "--out", str(ok_rep_out), "--receipt", str(ok_rep_rcpt)])
        require(rc_s5 == 0 and ok_rep_rcpt.is_file(), f"TC-SIEVE-NEW-05: repair failed rc={rc_s5}")
        rcpt_disk = json.loads(ok_rep_rcpt.read_text(encoding="utf-8"))
        for label, obj in [("stdout_ok", d_s5), ("disk_ok", rcpt_disk), ("refuse", d_s4), ("security", d_s1)]:
            require(obj.get("authority_effect") == "NONE", f"TC-SIEVE-NEW-05 {label}: authority_effect != NONE")
            require(obj.get("canonical_effect") == "NONE", f"TC-SIEVE-NEW-05 {label}: canonical_effect != NONE")
            require(obj.get("human_gate") == "NOT_EXECUTED", f"TC-SIEVE-NEW-05 {label}: human_gate != NOT_EXECUTED")
            require(obj.get("external_effect_allowed") is False, f"TC-SIEVE-NEW-05 {label}: external_effect_allowed != False")
        print(f"[PASS][TC_SIEVE_NEW_05_BINDING_INVARIANTS] verified 4/4 receipt classes panic=0")
        total += 1

        def bound(obj):
            return (obj.get("authority_effect") == "NONE" and obj.get("canonical_effect") == "NONE"
                    and obj.get("human_gate") == "NOT_EXECUTED" and obj.get("external_effect_allowed") is False)

        # TC-SIEVE-NEW-07: a receipt spelled as an alias of the output must never replace the DXF
        if os.name == "nt":
            for tag, out_name, rcpt_name, exp in [
                ("TRAILING_DOT", "al_a.dxf", "al_a.dxf.", 13),
                ("TRAILING_SPACE", "al_b.dxf", "al_b.dxf ", 13),
                ("ADS", "al_c.dxf", "al_c.dxf::$DATA", 13),
                ("NONASCII_CASE", "al_\u00e9.dxf", "al_\u00c9.dxf", 10),
            ]:
                out_p = td / out_name
                rc_a, d_a, _ = run_json([str(RS_BIN), "repair", str(bad_tilde_dxf), "--out", str(out_p),
                                         "--receipt", str(td) + os.sep + rcpt_name])
                require(rc_a == exp and bound(d_a), f"TC-SIEVE-NEW-07-{tag}: exp {exp}, got {rc_a} {d_a}")
                require(not out_p.exists() or out_p.read_bytes()[:1] != b"{", f"TC-SIEVE-NEW-07-{tag}: DXF overwritten")
                print(f"[PASS][TC_SIEVE_NEW_07_{tag}] rs_rc={rc_a} dxf_intact=True panic=0")
                total += 1

        # TC-SIEVE-NEW-05B: batch records (top level and files[]) carry the invariants; batch alias is safe
        bin_dir = td / "b_in"
        bin_dir.mkdir()
        (bin_dir / "a.dxf").write_bytes(bad_tilde_dxf.read_bytes())
        rc_b, d_b, _ = run_json([str(RS_BIN), "repair-batch", str(bin_dir), "--out-dir", str(td / "b_ok")])
        require(rc_b == 0 and bound(d_b) and d_b["files"] and all(map(bound, d_b["files"])), f"TC-SIEVE-NEW-05B ok: {rc_b} {d_b}")
        for tag, args, exp in [
            ("INPLACE", [str(bin_dir), "--out-dir", str(bin_dir)], 10),
            ("NO_INPUT", [str(td / "b_missing"), "--out-dir", str(td / "b_x")], 12),
            ("BAD_OUTDIR", [str(bin_dir), "--out-dir", str(bad_tilde_dxf)], 12),
            ("ALIAS", [str(bin_dir), "--out-dir", str(td / "b_al"), "--receipt", str(bin_dir / "a.dxf")], 10),
        ]:
            rc_e, d_e, _ = run_json([str(RS_BIN), "repair-batch", *args])
            require(rc_e == exp and bound(d_e), f"TC-SIEVE-NEW-05B-{tag}: exp {exp}, got {rc_e} {d_e}")
        if os.name == "nt":
            dot_out = td / "b_dot"
            rc_e, d_e, _ = run_json([str(RS_BIN), "repair-batch", str(bin_dir), "--out-dir", str(dot_out),
                                     "--receipt", str(dot_out) + os.sep + "a.dxf."])
            require(rc_e == 13 and bound(d_e) and not dot_out.exists(), f"TC-SIEVE-NEW-05B-DOT: {rc_e} {d_e}")
        # disk receipt, partial failure, hostile path, and receipt-write failure
        (bin_dir / "z_bad.dxf").write_bytes(nan_tilde_dxf.read_bytes())
        b_rcpt = td / "b_rcpt.json"
        rc_p, d_p, _ = run_json([str(RS_BIN), "repair-batch", str(bin_dir), "--out-dir", str(td / "b_part"),
                                 "--receipt", str(b_rcpt)])
        disk = json.loads(b_rcpt.read_text(encoding="utf-8"))
        for label, obj in [("stdout", d_p), ("disk", disk)]:
            require(rc_p == 10 and bound(obj) and len(obj["files"]) == 2 and all(map(bound, obj["files"])),
                    f"TC-SIEVE-NEW-05B partial {label}: {rc_p} {obj}")
        for tag, rcpt, exp in [("HOSTILE", str(td / "x" / ".." / "r.json"), 13), ("RCPT_IS_DIR", str(bin_dir), 12)]:
            rc_f, d_f, _ = run_json([str(RS_BIN), "repair-batch", str(bin_dir), "--out-dir", str(td / ("b_" + tag)),
                                     "--receipt", rcpt])
            require(rc_f == exp and bound(d_f) and all(map(bound, d_f["files"])), f"TC-SIEVE-NEW-05B-{tag}: {rc_f} {d_f}")
        print("[PASS][TC_SIEVE_NEW_05B_BATCH_INVARIANTS_AND_ALIAS] panic=0")
        total += 1

    # R4-2: exit precedence on early-return paths (Rust and Python)
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        src = d / "in.dxf"
        src.write_bytes(b"x")
        sha = hashlib.sha256(b"x").hexdigest()

        def receipt(name, status):
            p = d / name
            p.write_text(json.dumps({"schema": "yamrail.geom_precheck.v1", "geom_precheck_status": status,
                                     "input_sha256": sha}), encoding="utf-8")
            return str(p)

        ok, oos = receipt("ok.json", "PASS"), receipt("oos.json", "OUT_OF_SCOPE")
        leak = d / "leak.json"
        leak.write_text('{"k": "BLIND_REFERENCE_KEY"}', encoding="utf-8")

        def child(status):
            return [PY, "-c", "print('{\\\"verdict\\\": \\\"%s\\\", \\\"validity_bounds_checked\\\": true}')" % status]

        base = ["--gate-id", "g", "--source-skill", "s", "--source-commit", "c", "--input-file", str(src)]
        token = ["--human-override-token", "T"]
        ev = d / "ev.txt"
        ev.write_text("evidence", encoding="utf-8")
        cases = [
            ("COLLISION_DOWNGRADE", 12, ["--geom-receipt", ok, *token, "--evidence-artifact", str(ev), "--json-out", str(ev)], "ACCEPT"),
            ("GATE1_OOS", 11, ["--geom-receipt", oos, *token], "ACCEPT"),
            ("BAD_TIMEOUT_PARENT_LEAK", 13, ["--geom-receipt", ok, "--timeout", "0", "--parent-receipt", str(leak)], "ACCEPT"),
            ("HOLD_EVIDENCE_LEAK", 13, ["--geom-receipt", ok, "--evidence-artifact", str(leak)], "ACCEPT"),
            ("GATE1_FAIL_EVIDENCE_LEAK", 13, ["--geom-receipt", receipt("rej.json", "REJECT"), "--evidence-artifact", str(leak)], "ACCEPT"),
            ("OOS_MISSING_EVIDENCE", 11, ["--geom-receipt", ok, *token, "--evidence-artifact", str(d / "none")], "OUT_OF_SCOPE"),
            ("ACCEPT_MISSING_EVIDENCE", 12, ["--geom-receipt", ok, *token, "--evidence-artifact", str(d / "none")], "ACCEPT"),
        ]
        for tag, exp, extra, status in cases:
            rc_py, d_py, _ = run_json([PY, str(PY_SIEVE), *base, *extra, "--", *child(status)])
            rc_rs, d_rs, _ = run_json([str(RS_BIN), "gate", *base, *extra, "--", *child(status)])
            require(rc_py == exp and rc_rs == exp, f"TC-R4-2-{tag}: exp {exp}, py={rc_py} rs={rc_rs} {d_py} {d_rs}")
            for label, env in (("py", d_py), ("rs", d_rs)):
                chain = dict(env["gate_chain"])
                got = chain.pop("chain_sha256")
                chain.update(gate_3_verdict=env["verdict"], gate_3_exit_code=env["exit_code"],
                             gate_3_artifact_sha256s=[a["sha256"] for a in env["evidence_artifacts"]])
                want = hashlib.sha256(json.dumps(chain, sort_keys=True, separators=(",", ":"),
                                                 ensure_ascii=False).encode("utf-8")).hexdigest()
                require(got == want, f"TC-R4-2-{tag} {label}: chain_sha256 does not bind the emitted verdict")
            print(f"[PASS][TC_R4_2_{tag}] py_rc={rc_py} rs_rc={rc_rs}")
            total += 1

    print(f"\n=== ALL {total} END-TO-END DXF x SIEVE 3-STAGE COMPOUND PATH TESTS PASSED (PANIC=0) ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
