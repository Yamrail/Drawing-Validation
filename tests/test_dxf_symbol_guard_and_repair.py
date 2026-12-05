#!/usr/bin/env python3
"""WP-REP-01 & WP-REP-02: CP932-Aware DXF Symbol Guard Parity & Blazing Repair (CDR) Test Suite.

Verifies:
  - TC-SYM-01..06: 100% Rust/Python parity for `dxf_valid_symbol_names` (including CP932 trail-byte traps)
  - TC-REP-REFUSE-01..03: Fail-closed refusal of non-repairable DXFs & in-place paths (zero output written)
  - TC-REP-OK-01..05: Bijective collision-free renaming, CP932 char-boundary <=31B truncation,
    CP932 trail-byte preservation, and TEXT GC 1 / geometry immutability.
"""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import tempfile

PY = sys.executable
REPO = pathlib.Path(__file__).resolve().parent.parent
RS_BIN = REPO / "rust" / "dxf-gate" / "target" / "release" / ("dxf-gate.exe" if os.name == "nt" else "dxf-gate")
PY_GEOM = REPO / "python" / "geom_precheck.py"

PANIC_MARKERS = ("panicked at", "stack overflow", "RUST_BACKTRACE", "fatal runtime error")


def require(cond: bool, msg: str) -> None:
    if not cond:
        print(f"[SYM_REPAIR_FAIL] {msg}", file=sys.stderr)
        sys.exit(1)


def run_cmd(cmd: list[str]) -> tuple[int, dict]:
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20)
    combined = (p.stdout or "") + "\n" + (p.stderr or "")
    require(not any(m in combined for m in PANIC_MARKERS), f"PANIC: {p.stderr!r}")
    data = json.loads(p.stdout)
    return p.returncode, data


def assert_parity(case_id: str, path: pathlib.Path, exp_rc: int, exp_sym_passed: bool) -> None:
    py_rc, py_d = run_cmd([PY, str(PY_GEOM), str(path)])
    rs_rc, rs_d = run_cmd([str(RS_BIN), "geom-precheck", str(path)])
    require(py_rc == exp_rc and rs_rc == exp_rc, f"{case_id}: exp rc={exp_rc}, got py={py_rc} rs={rs_rc} reasons={rs_d.get('reasons')}")
    require(py_d.get("checks") == rs_d.get("checks"), f"{case_id}: checks mismatch py={py_d.get('checks')} rs={rs_d.get('checks')}")
    require(py_d.get("reasons") == rs_d.get("reasons"), f"{case_id}: reasons mismatch py={py_d.get('reasons')} rs={rs_d.get('reasons')}")
    sym_checks = [c for c in rs_d.get("checks", []) if c.get("name") == "dxf_valid_symbol_names"]
    require(len(sym_checks) == 1 and sym_checks[0].get("passed") is exp_sym_passed, f"{case_id}: sym check={sym_checks}")
    print(f"[PASS][{case_id}] py_rc={py_rc} rs_rc={rs_rc} sym_ok={exp_sym_passed} parity=100%")


def make_r12_dxf(blocks: bytes = b"", entities: bytes = b"", tables: bytes = b"", dwgcodepage: bytes | None = None) -> bytes:
    hdr = b"0\r\nSECTION\r\n2\r\nHEADER\r\n9\r\n$ACADVER\r\n1\r\nAC1009\r\n"
    if dwgcodepage is not None:
        hdr += b"9\r\n$DWGCODEPAGE\r\n3\r\n" + dwgcodepage + b"\r\n"
    hdr += b"0\r\nENDSEC\r\n"
    out = hdr
    if tables:
        out += b"0\r\nSECTION\r\n2\r\nTABLES\r\n" + tables + b"0\r\nENDSEC\r\n"
    if blocks:
        out += b"0\r\nSECTION\r\n2\r\nBLOCKS\r\n" + blocks + b"0\r\nENDSEC\r\n"
    if entities:
        out += b"0\r\nSECTION\r\n2\r\nENTITIES\r\n" + entities + b"0\r\nENDSEC\r\n"
    out += b"0\r\nEOF\r\n"
    return out


def main() -> int:
    require(RS_BIN.is_file(), f"Missing Rust binary: {RS_BIN}")

    # Verify actual CP932 encoded bytes for trail-byte traps (0x5C, 0x7C, 0x7E)
    assert "表".encode("cp932") == b"\x95\x5c"
    assert "ポ".encode("cp932") == b"\x83\x7c"
    assert "ミ".encode("cp932") == b"\x83\x7e"
    assert "ソ".encode("cp932") == b"\x83\x5c"
    assert "能".encode("cp932") == b"\x94\x5c"

    with tempfile.TemporaryDirectory(prefix="yr_sym_rep_") as tmp:
        td = pathlib.Path(tmp)

        # === WP-REP-01: Detection Parity Tests ===
        # TC-SYM-01: R12 BLOCK/INSERT with '~' (-003-~1) -> Exit 10
        p1 = td / "tc_sym_01.dxf"
        p1.write_bytes(make_r12_dxf(
            blocks=b"0\r\nBLOCK\r\n8\r\n0\r\n2\r\n-003-~1\r\n70\r\n0\r\n10\r\n0.0\r\n20\r\n0.0\r\n0\r\nENDBLK\r\n",
            entities=b"0\r\nINSERT\r\n8\r\n0\r\n2\r\n-003-~1\r\n10\r\n0.0\r\n20\r\n0.0\r\n",
        ))
        assert_parity("TC-SYM-01", p1, 10, False)

        # TC-SYM-02: R12 BLOCK/INSERT with '/' (foo/bar) -> Exit 10
        p2 = td / "tc_sym_02.dxf"
        p2.write_bytes(make_r12_dxf(
            blocks=b"0\r\nBLOCK\r\n8\r\n0\r\n2\r\nfoo/bar\r\n70\r\n0\r\n10\r\n0.0\r\n20\r\n0.0\r\n0\r\nENDBLK\r\n",
            entities=b"0\r\nINSERT\r\n8\r\n0\r\n2\r\nfoo/bar\r\n10\r\n0.0\r\n20\r\n0.0\r\n",
        ))
        assert_parity("TC-SYM-02", p2, 10, False)

        # TC-SYM-03: R12 BLOCK >31 CP932 bytes (29 chars = 33 CP932 bytes) -> Exit 10
        long_name = "-007-$$ATRU$$1$$背景色$$色$$0_0_0"
        long_bytes = long_name.encode("cp932")
        assert len(long_name) == 29 and len(long_bytes) == 33
        p3 = td / "tc_sym_03.dxf"
        p3.write_bytes(make_r12_dxf(
            blocks=b"0\r\nBLOCK\r\n8\r\n0\r\n2\r\n" + long_bytes + b"\r\n70\r\n0\r\n10\r\n0.0\r\n20\r\n0.0\r\n0\r\nENDBLK\r\n",
        ))
        assert_parity("TC-SYM-03", p3, 10, False)

        # TC-SYM-04: CP932 trail-byte traps (表=95 5C, ポ=83 7C, ミ=83 7E, ソ=83 5C, 能=94 5C) -> Exit 0
        traps_bytes = "表ポミソ能".encode("cp932")
        assert len(traps_bytes) == 10
        p4 = td / "tc_sym_04.dxf"
        p4.write_bytes(make_r12_dxf(
            tables=b"0\r\nTABLE\r\n2\r\nLAYER\r\n0\r\nLAYER\r\n2\r\n" + traps_bytes + b"\r\n70\r\n0\r\n0\r\nENDTAB\r\n",
            blocks=b"0\r\nBLOCK\r\n8\r\n" + traps_bytes + b"\r\n2\r\n" + traps_bytes + b"\r\n70\r\n0\r\n10\r\n0.0\r\n20\r\n0.0\r\n0\r\nENDBLK\r\n",
            entities=b"0\r\nINSERT\r\n8\r\n" + traps_bytes + b"\r\n2\r\n" + traps_bytes + b"\r\n10\r\n0.0\r\n20\r\n0.0\r\n",
        ))
        assert_parity("TC-SYM-04", p4, 0, True)

        # TC-SYM-05: Leading '*' anonymous blocks (*Model_Space, *D1) -> Exit 0
        p5 = td / "tc_sym_05.dxf"
        p5.write_bytes(make_r12_dxf(
            blocks=(
                b"0\r\nBLOCK\r\n8\r\n0\r\n2\r\n*Model_Space\r\n70\r\n0\r\n10\r\n0.0\r\n20\r\n0.0\r\n0\r\nENDBLK\r\n"
                b"0\r\nBLOCK\r\n8\r\n0\r\n2\r\n*D1\r\n70\r\n1\r\n10\r\n0.0\r\n20\r\n0.0\r\n0\r\nENDBLK\r\n"
            ),
            entities=b"0\r\nINSERT\r\n8\r\n0\r\n2\r\n*D1\r\n10\r\n0.0\r\n20\r\n0.0\r\n",
        ))
        assert_parity("TC-SYM-05", p5, 0, True)

        # TC-SYM-06: P2 (AC1032) UTF-8 with '~' allowed vs '/' forbidden -> parity
        p6_ok = td / "tc_sym_06_ok.dxf"
        p6_ok.write_bytes(
            "0\nSECTION\n2\nHEADER\n9\n$ACADVER\n1\nAC1032\n9\n$INSUNITS\n70\n4\n0\nENDSEC\n"
            "0\nSECTION\n2\nBLOCKS\n0\nBLOCK\n8\n0\n2\nBLK~OK\n70\n0\n10\n0.0\n20\n0.0\n0\nENDBLK\n0\nENDSEC\n0\nEOF\n".encode("utf-8")
        )
        assert_parity("TC-SYM-06-TILDE-OK", p6_ok, 0, True)

        p6_bad = td / "tc_sym_06_bad.dxf"
        p6_bad.write_bytes(
            "0\nSECTION\n2\nHEADER\n9\n$ACADVER\n1\nAC1032\n9\n$INSUNITS\n70\n4\n0\nENDSEC\n"
            "0\nSECTION\n2\nBLOCKS\n0\nBLOCK\n8\n0\n2\nBLK/BAD\n70\n0\n10\n0.0\n20\n0.0\n0\nENDBLK\n0\nENDSEC\n0\nEOF\n".encode("utf-8")
        )
        assert_parity("TC-SYM-06-SLASH-BAD", p6_bad, 10, False)

        # === WP-REP-02: Non-Repairable Refusal Tests ===
        # TC-REP-REFUSE-01: NaN / 1.#IND coordinate + bad block name -> REFUSE (Exit 10, no output)
        r_nan = td / "refuse_nan.dxf"
        r_nan_out = td / "refuse_nan_out.dxf"
        r_nan.write_bytes(make_r12_dxf(
            blocks=b"0\r\nBLOCK\r\n8\r\n0\r\n2\r\n-003-~1\r\n70\r\n0\r\n10\r\n1.#IND\r\n20\r\n0.0\r\n0\r\nENDBLK\r\n",
        ))
        rc, rec = run_cmd([str(RS_BIN), "repair", str(r_nan), "--out", str(r_nan_out)])
        require(rc == 10 and not r_nan_out.exists(), f"TC-REP-REFUSE-01 failed: rc={rc} exists={r_nan_out.exists()}")
        print(f"[PASS][TC-REP-REFUSE-01] rc={rc} status={rec.get('status')} output_written=False")

        # TC-REP-REFUSE-02: Truncated DXF missing EOF -> REFUSE (Exit 10, no output)
        r_trunc = td / "refuse_trunc.dxf"
        r_trunc_out = td / "refuse_trunc_out.dxf"
        r_trunc.write_bytes(b"0\r\nSECTION\r\n2\r\nHEADER\r\n9\r\n$ACADVER\r\n1\r\nAC1009\r\n0\r\nENDSEC\r\n")
        rc, rec = run_cmd([str(RS_BIN), "repair", str(r_trunc), "--out", str(r_trunc_out)])
        require(rc == 10 and not r_trunc_out.exists(), f"TC-REP-REFUSE-02 failed: rc={rc}")
        print(f"[PASS][TC-REP-REFUSE-02] rc={rc} status={rec.get('status')} output_written=False")

        # TC-REP-REFUSE-03: Input path == Output path -> REFUSE (Exit 10)
        rc, rec = run_cmd([str(RS_BIN), "repair", str(p1), "--out", str(p1)])
        require(rc == 10 and rec.get("status") == "REFUSED", f"TC-REP-REFUSE-03 failed: rc={rc} rec={rec}")
        print(f"[PASS][TC-REP-REFUSE-03] rc={rc} status={rec.get('status')} in_place_blocked=True")

        # === WP-REP-02: Repair Integrity Tests ===
        # TC-REP-OK-01: BLOCK + INSERT with '~' and '/' -> bijective rename, INSERT updated, post-check Exit 0
        ok1_in = td / "ok1_in.dxf"
        ok1_out = td / "ok1_out.dxf"
        ok1_rcpt = td / "ok1_rcpt.json"
        ok1_in.write_bytes(make_r12_dxf(
            blocks=(
                b"0\r\nBLOCK\r\n8\r\n0\r\n2\r\n-000-~1\r\n3\r\n-000-~1\r\n70\r\n0\r\n10\r\n0.0\r\n20\r\n0.0\r\n0\r\nENDBLK\r\n"
                b"0\r\nBLOCK\r\n8\r\n0\r\n2\r\nA/B\r\n70\r\n0\r\n10\r\n0.0\r\n20\r\n0.0\r\n0\r\nENDBLK\r\n"
            ),
            entities=(
                b"0\r\nINSERT\r\n8\r\n0\r\n2\r\n-000-~1\r\n10\r\n1.0\r\n20\r\n2.0\r\n"
                b"0\r\nINSERT\r\n8\r\n0\r\n2\r\nA/B\r\n10\r\n3.0\r\n20\r\n4.0\r\n"
            ),
        ))
        rc, rec = run_cmd([str(RS_BIN), "repair", str(ok1_in), "--out", str(ok1_out), "--receipt", str(ok1_rcpt)])
        require(rc == 0 and rec["post_check_exit_code"] == 0 and rec["repaired_symbol_count"] == 2 and rec["rewritten_occurrence_count"] == 5, f"TC-REP-OK-01 failed: {rec}")
        require(ok1_rcpt.is_file() and json.loads(ok1_rcpt.read_text(encoding="utf-8"))["schema_version"] == "yr.dxf_repair_receipt/1", "receipt schema mismatch")
        assert_parity("TC-REP-OK-01-POST", ok1_out, 0, True)

        # TC-REP-OK-02: 33-byte CP932 BLOCK name -> char-boundary safe <=31-byte CP932 rename with _hXXXXXX
        ok2_out = td / "ok2_out.dxf"
        rc, rec = run_cmd([str(RS_BIN), "repair", str(p3), "--out", str(ok2_out)])
        require(rc == 0 and rec["repaired_symbol_count"] == 1, f"TC-REP-OK-02 failed: {rec}")
        new_name = rec["rename_map"][0]["repaired_name"]
        new_bytes = new_name.encode("cp932")
        require("_h" in new_name and len(new_bytes) <= 31, f"TC-REP-OK-02 bad rename: {new_name!r} ({len(new_bytes)} bytes)")
        assert_parity("TC-REP-OK-02-POST", ok2_out, 0, True)
        print(f"[PASS][TC-REP-OK-02] {long_name!r} (33B) -> {new_name!r} ({len(new_bytes)}B)")

        # TC-REP-OK-03: Collision case ('A~B' and 'A_B' both exist) -> zero collision via hash suffix
        ok3_in = td / "ok3_in.dxf"
        ok3_out = td / "ok3_out.dxf"
        ok3_in.write_bytes(make_r12_dxf(
            blocks=(
                b"0\r\nBLOCK\r\n8\r\n0\r\n2\r\nA_B\r\n70\r\n0\r\n10\r\n0.0\r\n20\r\n0.0\r\n0\r\nENDBLK\r\n"
                b"0\r\nBLOCK\r\n8\r\n0\r\n2\r\nA~B\r\n70\r\n0\r\n10\r\n0.0\r\n20\r\n0.0\r\n0\r\nENDBLK\r\n"
            ),
        ))
        rc, rec = run_cmd([str(RS_BIN), "repair", str(ok3_in), "--out", str(ok3_out)])
        require(rc == 0 and rec["repaired_symbol_count"] == 1, f"TC-REP-OK-03 failed: {rec}")
        rep_nm = rec["rename_map"][0]["repaired_name"]
        require(rep_nm != "A_B" and rep_nm.startswith("A_B_h"), f"TC-REP-OK-03 collision not avoided: {rep_nm!r}")
        assert_parity("TC-REP-OK-03-POST", ok3_out, 0, True)
        print(f"[PASS][TC-REP-OK-03] collision avoided: 'A~B' -> {rep_nm!r} (existing 'A_B' preserved)")

        # TC-REP-OK-04: CP932 trail-byte preservation (LAYER 'ミポ表' untouched while BLOCK '-000-~1' repaired)
        ok4_in = td / "ok4_in.dxf"
        ok4_out = td / "ok4_out.dxf"
        mipo = "ミポ表".encode("cp932")
        ok4_in.write_bytes(make_r12_dxf(
            tables=b"0\r\nTABLE\r\n2\r\nLAYER\r\n0\r\nLAYER\r\n2\r\n" + mipo + b"\r\n70\r\n0\r\n0\r\nENDTAB\r\n",
            blocks=b"0\r\nBLOCK\r\n8\r\n" + mipo + b"\r\n2\r\n-000-~1\r\n70\r\n0\r\n10\r\n0.0\r\n20\r\n0.0\r\n0\r\nENDBLK\r\n",
        ))
        rc, rec = run_cmd([str(RS_BIN), "repair", str(ok4_in), "--out", str(ok4_out)])
        out_raw = ok4_out.read_bytes()
        require(rc == 0 and rec["repaired_symbol_count"] == 1 and out_raw.count(mipo) == 2, f"TC-REP-OK-04 failed: {rec}")
        assert_parity("TC-REP-OK-04-POST", ok4_out, 0, True)
        print(f"[PASS][TC-REP-OK-04] CP932 LAYER 'ミポ表' preserved byte-for-byte while '-000-~1' repaired")

        # TC-REP-OK-05: TEXT entity (group code 1) containing '~' or '/' is NEVER modified
        ok5_in = td / "ok5_in.dxf"
        ok5_out = td / "ok5_out.dxf"
        ok5_in.write_bytes(make_r12_dxf(
            blocks=b"0\r\nBLOCK\r\n8\r\n0\r\n2\r\n-000-~1\r\n70\r\n0\r\n10\r\n0.0\r\n20\r\n0.0\r\n0\r\nENDBLK\r\n",
            entities=b"0\r\nTEXT\r\n8\r\n0\r\n10\r\n0.0\r\n20\r\n0.0\r\n40\r\n2.5\r\n1\r\nS=1/100 ~ L=5.0m\r\n",
        ))
        rc, rec = run_cmd([str(RS_BIN), "repair", str(ok5_in), "--out", str(ok5_out)])
        out_raw = ok5_out.read_bytes()
        require(rc == 0 and b"1\r\nS=1/100 ~ L=5.0m\r\n" in out_raw, f"TC-REP-OK-05 failed: TEXT mutated!")
        assert_parity("TC-REP-OK-05-POST", ok5_out, 0, True)
        print(f"[PASS][TC-REP-OK-05] TEXT GC 1 'S=1/100 ~ L=5.0m' untouched byte-for-byte")

        # TC-REP-OK-06: Empty LTYPE GC 6 in BLOCKS/ARC (YOKAI-AO-04) -> Exit 10 before, BYLAYER after
        ok6_in = td / "ok6_in.dxf"
        ok6_out = td / "ok6_out.dxf"
        ok6_in.write_bytes(make_r12_dxf(
            blocks=b"0\r\nBLOCK\r\n8\r\n0\r\n2\r\nBLK1\r\n70\r\n0\r\n10\r\n0.0\r\n20\r\n0.0\r\n0\r\nARC\r\n8\r\n0\r\n6\r\n\r\n10\r\n0.0\r\n20\r\n0.0\r\n40\r\n1.0\r\n50\r\n0.0\r\n51\r\n90.0\r\n0\r\nENDBLK\r\n",
        ))
        assert_parity("TC-REP-OK-06-PRE", ok6_in, 10, False)
        rc, rec = run_cmd([str(RS_BIN), "repair", str(ok6_in), "--out", str(ok6_out)])
        require(rc == 0 and rec["repaired_symbol_count"] == 1 and rec["rename_map"][0]["repaired_name"] == "BYLAYER", f"TC-REP-OK-06 failed: {rec}")
        assert_parity("TC-REP-OK-06-POST", ok6_out, 0, True)
        print(f"[PASS][TC-REP-OK-06] Empty LTYPE GC 6 repaired -> 'BYLAYER' (100% parity)")

        # === Sonnet Audit F-01..F-06 Regression Tests ===
        # F-01: DIMENSION GC 2/3, HEADER $CLAYER, XDATA 1001/1003 propagation
        f01_in = td / "f01_in.dxf"
        f01_out = td / "f01_out.dxf"
        f01_in.write_bytes(
            b"0\r\nSECTION\r\n2\r\nHEADER\r\n9\r\n$ACADVER\r\n1\r\nAC1009\r\n9\r\n$CLAYER\r\n8\r\nLAY/1\r\n0\r\nENDSEC\r\n"
            b"0\r\nSECTION\r\n2\r\nTABLES\r\n0\r\nTABLE\r\n2\r\nLAYER\r\n0\r\nLAYER\r\n2\r\nLAY/1\r\n70\r\n0\r\n0\r\nENDTAB\r\n"
            b"0\r\nTABLE\r\n2\r\nDIMSTYLE\r\n0\r\nDIMSTYLE\r\n2\r\nDIM~1\r\n70\r\n0\r\n0\r\nENDTAB\r\n"
            b"0\r\nTABLE\r\n2\r\nAPPID\r\n0\r\nAPPID\r\n2\r\nAPP/1\r\n70\r\n0\r\n0\r\nENDTAB\r\n0\r\nENDSEC\r\n"
            b"0\r\nSECTION\r\n2\r\nBLOCKS\r\n0\r\nBLOCK\r\n8\r\nLAY/1\r\n2\r\nBLK~1\r\n70\r\n0\r\n10\r\n0.0\r\n20\r\n0.0\r\n0\r\nENDBLK\r\n0\r\nENDSEC\r\n"
            b"0\r\nSECTION\r\n2\r\nENTITIES\r\n0\r\nDIMENSION\r\n8\r\nLAY/1\r\n2\r\nBLK~1\r\n3\r\nDIM~1\r\n1001\r\nAPP/1\r\n1003\r\nLAY/1\r\n0\r\nENDSEC\r\n0\r\nEOF\r\n"
        )
        rc, rec = run_cmd([str(RS_BIN), "repair", str(f01_in), "--out", str(f01_out)])
        raw_f01 = f01_out.read_bytes()
        require(rc == 0 and b"LAY/1" not in raw_f01 and b"DIM~1" not in raw_f01 and b"APP/1" not in raw_f01 and b"BLK~1" not in raw_f01, f"TC-REP-F01 failed: {rec}")
        assert_parity("TC-REP-F01-POST", f01_out, 0, True)

        # F-02: Empty LAYER definition REFUSED, while empty STYLE record (SHX shape file) ACCEPTED
        f02_bad = td / "f02_empty_def.dxf"
        f02_bad_out = td / "f02_empty_def_out.dxf"
        f02_bad.write_bytes(make_r12_dxf(tables=b"0\r\nTABLE\r\n2\r\nLAYER\r\n0\r\nLAYER\r\n2\r\n\r\n70\r\n0\r\n0\r\nENDTAB\r\n"))
        rc, rec = run_cmd([str(RS_BIN), "repair", str(f02_bad), "--out", str(f02_bad_out)])
        require(rc == 10 and rec["status"] == "REFUSED_EMPTY_DEFINITION" and not f02_bad_out.exists(), f"TC-REP-F02a failed: {rec}")
        f02_shx = td / "f02_shx_style.dxf"
        f02_shx.write_bytes(make_r12_dxf(tables=b"0\r\nTABLE\r\n2\r\nSTYLE\r\n0\r\nSTYLE\r\n2\r\n\r\n70\r\n1\r\n3\r\nltypeshp.shx\r\n0\r\nENDTAB\r\n"))
        assert_parity("TC-REP-F02-SHX-STYLE", f02_shx, 0, True)

        # F-03: Case variants 'a b' and 'A B' map to the EXACT same repaired target
        f03_in = td / "f03_case.dxf"
        f03_out = td / "f03_case_out.dxf"
        f03_in.write_bytes(make_r12_dxf(
            blocks=b"0\r\nBLOCK\r\n8\r\n0\r\n2\r\na b\r\n70\r\n0\r\n10\r\n0.0\r\n20\r\n0.0\r\n0\r\nENDBLK\r\n",
            entities=b"0\r\nINSERT\r\n8\r\n0\r\n2\r\nA B\r\n10\r\n0.0\r\n20\r\n0.0\r\n",
        ))
        rc, rec = run_cmd([str(RS_BIN), "repair", str(f03_in), "--out", str(f03_out)])
        require(rc == 0 and rec["repaired_symbol_count"] == 1 and rec["rewritten_occurrence_count"] == 2, f"TC-REP-F03 failed: {rec}")
        assert_parity("TC-REP-F03-POST", f03_out, 0, True)

        # F-04: Unsupported $DWGCODEPAGE (ANSI_936) REFUSED with Exit 10
        f04_in = td / "f04_936.dxf"
        f04_out = td / "f04_936_out.dxf"
        f04_in.write_bytes(make_r12_dxf(
            dwgcodepage=b"ANSI_936",
            blocks=b"0\r\nBLOCK\r\n8\r\n0\r\n2\r\n-000-~1\r\n70\r\n0\r\n10\r\n0.0\r\n20\r\n0.0\r\n0\r\nENDBLK\r\n",
        ))
        rc, rec = run_cmd([str(RS_BIN), "repair", str(f04_in), "--out", str(f04_out)])
        require(rc == 10 and rec["status"] == "REFUSED_UNSUPPORTED_CODEPAGE" and not f04_out.exists(), f"TC-REP-F04 failed: {rec}")
        print(f"[PASS][TC-REP-F04] Unsupported ANSI_936 refused cleanly")

        # F-05: Receipt path aliasing input or output REFUSED without overwriting source
        f05_out = td / "f05_out.dxf"
        orig_bytes_p1 = p1.read_bytes()
        rc, rec = run_cmd([str(RS_BIN), "repair", str(p1), "--out", str(f05_out), "--receipt", str(p1)])
        require(rc == 10 and p1.read_bytes() == orig_bytes_p1 and not f05_out.exists(), f"TC-REP-F05a failed: {rec}")
        rc, rec = run_cmd([str(RS_BIN), "repair", str(p1), "--out", str(f05_out), "--receipt", str(f05_out)])
        require(rc == 10 and not f05_out.exists(), f"TC-REP-F05b failed: {rec}")
        print(f"[PASS][TC-REP-F05] Receipt aliasing input/output refused cleanly")

        # F-06: Hard link aliasing input REFUSED without mutating source
        f06_hl = td / "f06_hardlink.dxf"
        os.link(p1, f06_hl)
        rc, rec = run_cmd([str(RS_BIN), "repair", str(p1), "--out", str(f06_hl)])
        require(rc == 10 and p1.read_bytes() == orig_bytes_p1, f"TC-REP-F06 failed: {rec}")
        print(f"[PASS][TC-REP-F06] Hard-link aliasing input refused cleanly")

        # N-01: Batch early-exit (input_dir == out_dir) with receipt pointing to source DXF does NOT overwrite source
        n01_dir = td / "n01_dir"
        n01_dir.mkdir()
        n01_src = n01_dir / "src.dxf"
        n01_src.write_bytes(orig_bytes_p1)
        rc, rec = run_cmd([str(RS_BIN), "repair-batch", str(n01_dir), "--out-dir", str(n01_dir), "--receipt", str(n01_src)])
        require(rc == 10 and n01_src.read_bytes() == orig_bytes_p1, f"TC-REP-N01 failed: {rec}")
        print(f"[PASS][TC-REP-N01] Batch early-exit did not overwrite source DXF via receipt")

        # N-02: Non-existent output vs case/dot-variant receipt path on Windows REFUSED
        n02_out = td / "n02_new_out.dxf"
        n02_rcpt = td / "." / "N02_NEW_OUT.DXF"
        rc, rec = run_cmd([str(RS_BIN), "repair", str(p1), "--out", str(n02_out), "--receipt", str(n02_rcpt)])
        require(rc == 10 and not n02_out.exists(), f"TC-REP-N02 failed: {rec}")
        print(f"[PASS][TC-REP-N02] Non-existent case/dot-aliased output vs receipt refused cleanly")

        # N-03: LEADER GC 3, HEADER $DIMTXSTY/$UCSNAME, OBJECTS MLINESTYLE GC 6 propagation
        n03_in = td / "n03_refs.dxf"
        n03_out = td / "n03_refs_out.dxf"
        n03_in.write_bytes(
            b"0\r\nSECTION\r\n2\r\nHEADER\r\n9\r\n$ACADVER\r\n1\r\nAC1009\r\n9\r\n$DIMTXSTY\r\n7\r\nSTY/1\r\n9\r\n$UCSNAME\r\n2\r\nUCS~1\r\n0\r\nENDSEC\r\n"
            b"0\r\nSECTION\r\n2\r\nTABLES\r\n0\r\nTABLE\r\n2\r\nSTYLE\r\n0\r\nSTYLE\r\n2\r\nSTY/1\r\n70\r\n0\r\n0\r\nENDTAB\r\n"
            b"0\r\nTABLE\r\n2\r\nUCS\r\n0\r\nUCS\r\n2\r\nUCS~1\r\n70\r\n0\r\n0\r\nENDTAB\r\n"
            b"0\r\nTABLE\r\n2\r\nDIMSTYLE\r\n0\r\nDIMSTYLE\r\n2\r\nDIM~2\r\n70\r\n0\r\n0\r\nENDTAB\r\n"
            b"0\r\nTABLE\r\n2\r\nLTYPE\r\n0\r\nLTYPE\r\n2\r\nLT/1\r\n70\r\n0\r\n0\r\nENDTAB\r\n0\r\nENDSEC\r\n"
            b"0\r\nSECTION\r\n2\r\nENTITIES\r\n0\r\nLEADER\r\n8\r\n0\r\n3\r\nDIM~2\r\n0\r\nENDSEC\r\n"
            b"0\r\nSECTION\r\n2\r\nOBJECTS\r\n0\r\nMLINESTYLE\r\n6\r\nLT/1\r\n0\r\nENDSEC\r\n0\r\nEOF\r\n"
        )
        rc, rec = run_cmd([str(RS_BIN), "repair", str(n03_in), "--out", str(n03_out)])
        raw_n03 = n03_out.read_bytes()
        require(rc == 0 and b"STY/1" not in raw_n03 and b"UCS~1" not in raw_n03 and b"DIM~2" not in raw_n03 and b"LT/1" not in raw_n03, f"TC-REP-N03 failed: {rec}")
        assert_parity("TC-REP-N03-POST", n03_out, 0, True)

        # N-04: Repeated *Active VPORT records (tiled viewports) ALLOWED in post-check
        n04_in = td / "n04_vport.dxf"
        n04_out = td / "n04_vport_out.dxf"
        n04_in.write_bytes(make_r12_dxf(
            tables=b"0\r\nTABLE\r\n2\r\nVPORT\r\n0\r\nVPORT\r\n2\r\n*Active\r\n70\r\n0\r\n0\r\nVPORT\r\n2\r\n*Active\r\n70\r\n0\r\n0\r\nENDTAB\r\n",
            blocks=b"0\r\nBLOCK\r\n8\r\n0\r\n2\r\n-000-~1\r\n70\r\n0\r\n10\r\n0.0\r\n20\r\n0.0\r\n0\r\nENDBLK\r\n",
        ))
        rc, rec = run_cmd([str(RS_BIN), "repair", str(n04_in), "--out", str(n04_out)])
        require(rc == 0 and rec["status"] == "REPAIRED", f"TC-REP-N04 failed: {rec}")
        assert_parity("TC-REP-N04-POST", n04_out, 0, True)

        # R3-01: OBJECTS LAYER_FILTER/LAYER_INDEX GC 8 + HEADER $UCSBASE GC 2 propagation
        r3_in = td / "r3_layer_filter.dxf"
        r3_out = td / "r3_layer_filter_out.dxf"
        r3_in.write_bytes(
            b"0\r\nSECTION\r\n2\r\nHEADER\r\n9\r\n$ACADVER\r\n1\r\nAC1009\r\n9\r\n$UCSBASE\r\n2\r\nUCS/B\r\n0\r\nENDSEC\r\n"
            b"0\r\nSECTION\r\n2\r\nTABLES\r\n0\r\nTABLE\r\n2\r\nLAYER\r\n0\r\nLAYER\r\n2\r\nLAY~F\r\n70\r\n0\r\n0\r\nENDTAB\r\n"
            b"0\r\nTABLE\r\n2\r\nUCS\r\n0\r\nUCS\r\n2\r\nUCS/B\r\n70\r\n0\r\n0\r\nENDTAB\r\n0\r\nENDSEC\r\n"
            b"0\r\nSECTION\r\n2\r\nOBJECTS\r\n0\r\nLAYER_FILTER\r\n8\r\nLAY~F\r\n0\r\nLAYER_INDEX\r\n8\r\nLAY~F\r\n0\r\nENDSEC\r\n0\r\nEOF\r\n"
        )
        rc, rec = run_cmd([str(RS_BIN), "repair", str(r3_in), "--out", str(r3_out)])
        raw_r3 = r3_out.read_bytes()
        require(rc == 0 and b"LAY~F" not in raw_r3 and b"UCS/B" not in raw_r3, f"TC-REP-R301 failed: {rec}")
        assert_parity("TC-REP-R301-POST", r3_out, 0, True)

        # === WP-FINAL-02: CP932 Vendor-Specific Characters (機種依存文字) Regression ===
        # TC-SYM-CP932-VENDOR-01: ①, ㎜, ㎡, Ⅸ (0x87 0x5C), ㈱ in valid LAYER/BLOCK <=31B -> Exit 0
        # NOTE (measured fact): U+33A5 '㎥' is NOT encodable in CP932 (Python & WHATWG), so it cannot appear in a CP932 DXF.
        try:
            "㎥".encode("cp932")
            raise AssertionError("expected ㎥ to be unencodable in cp932")
        except UnicodeEncodeError:
            pass
        vendor1 = "①㎜㎡Ⅸ㈱".encode("cp932")
        assert "Ⅸ".encode("cp932") == b"\x87\x5c"
        assert len(vendor1) <= 31
        v1_in = td / "tc_vendor_01.dxf"
        v1_in.write_bytes(make_r12_dxf(
            tables=b"0\r\nTABLE\r\n2\r\nLAYER\r\n0\r\nLAYER\r\n2\r\n" + vendor1 + b"\r\n70\r\n0\r\n0\r\nENDTAB\r\n",
            blocks=b"0\r\nBLOCK\r\n8\r\n" + vendor1 + b"\r\n2\r\n" + vendor1 + b"\r\n70\r\n0\r\n10\r\n0.0\r\n20\r\n0.0\r\n0\r\nENDBLK\r\n",
            entities=b"0\r\nINSERT\r\n8\r\n" + vendor1 + b"\r\n2\r\n" + vendor1 + b"\r\n10\r\n0.0\r\n20\r\n0.0\r\n",
        ))
        assert_parity("TC-SYM-CP932-VENDOR-01", v1_in, 0, True)

        # TC-SYM-CP932-VENDOR-02: IBM-extension CP932 kanji (髙, 﨑, 德, 濵) in GC 1 + LAYER -> Exit 0 & untouched
        ibm_kanji = "髙﨑德濵".encode("cp932")
        # Also test explicit 0xFA..0xFC / 0xED..0xEE IBM/NEC-selected-IBM byte forms
        ibm_raw_fa = b"\xfa\xb1\xfa\xb2\xed\x40\xee\x40"
        v2_clean = td / "tc_vendor_02_clean.dxf"
        v2_clean.write_bytes(make_r12_dxf(
            tables=b"0\r\nTABLE\r\n2\r\nLAYER\r\n0\r\nLAYER\r\n2\r\n" + ibm_kanji + b"\r\n70\r\n0\r\n0\r\nENDTAB\r\n",
            entities=b"0\r\nTEXT\r\n8\r\n" + ibm_kanji + b"\r\n10\r\n0.0\r\n20\r\n0.0\r\n40\r\n2.5\r\n1\r\n" + ibm_kanji + b"_" + ibm_raw_fa + b"\r\n",
        ))
        assert_parity("TC-SYM-CP932-VENDOR-02-CLEAN", v2_clean, 0, True)

        v2_rep_in = td / "tc_vendor_02_rep_in.dxf"
        v2_rep_out = td / "tc_vendor_02_rep_out.dxf"
        v2_rep_in.write_bytes(make_r12_dxf(
            tables=b"0\r\nTABLE\r\n2\r\nLAYER\r\n0\r\nLAYER\r\n2\r\n" + ibm_kanji + b"\r\n70\r\n0\r\n0\r\nENDTAB\r\n",
            blocks=b"0\r\nBLOCK\r\n8\r\n" + ibm_kanji + b"\r\n2\r\n-000-~1\r\n70\r\n0\r\n10\r\n0.0\r\n20\r\n0.0\r\n0\r\nENDBLK\r\n",
            entities=b"0\r\nTEXT\r\n8\r\n" + ibm_kanji + b"\r\n10\r\n0.0\r\n20\r\n0.0\r\n40\r\n2.5\r\n1\r\n" + ibm_kanji + b"_" + ibm_raw_fa + b"\r\n",
        ))
        rc, rec = run_cmd([str(RS_BIN), "repair", str(v2_rep_in), "--out", str(v2_rep_out)])
        v2_raw_out = v2_rep_out.read_bytes()
        require(rc == 0 and v2_raw_out.count(ibm_kanji) == 4 and ibm_raw_fa in v2_raw_out, f"TC-SYM-CP932-VENDOR-02 repair mutated IBM kanji: {rec}")
        assert_parity("TC-SYM-CP932-VENDOR-02-POST", v2_rep_out, 0, True)

        # TC-SYM-CP932-VENDOR-03: Wave dash / fullwidth tilde (〜 / ～) in GC 1 untouched while -000-~1 repaired
        fw_tilde = "区間A～B".encode("cp932")  # CP932 0x81 0x60
        v3_in = td / "tc_vendor_03_in.dxf"
        v3_out = td / "tc_vendor_03_out.dxf"
        v3_in.write_bytes(make_r12_dxf(
            blocks=b"0\r\nBLOCK\r\n8\r\n0\r\n2\r\n-000-~1\r\n70\r\n0\r\n10\r\n0.0\r\n20\r\n0.0\r\n0\r\nENDBLK\r\n",
            entities=b"0\r\nTEXT\r\n8\r\n0\r\n10\r\n0.0\r\n20\r\n0.0\r\n40\r\n2.5\r\n1\r\n" + fw_tilde + b"\r\n",
        ))
        rc, rec = run_cmd([str(RS_BIN), "repair", str(v3_in), "--out", str(v3_out)])
        v3_raw_out = v3_out.read_bytes()
        require(rc == 0 and fw_tilde in v3_raw_out, f"TC-SYM-CP932-VENDOR-03 mutated fullwidth tilde: {rec}")
        assert_parity("TC-SYM-CP932-VENDOR-03-POST", v3_out, 0, True)

    # R4-4: undefined CP1252 bytes are refused by both implementations
    with tempfile.TemporaryDirectory() as tmp:
        for b in (0x81, 0x8D, 0x8F, 0x90, 0x9D):
            p = pathlib.Path(tmp) / f"cp1252_{b:02x}.dxf"
            p.write_bytes(
                b"0\r\nSECTION\r\n2\r\nHEADER\r\n9\r\n$ACADVER\r\n1\r\nAC1009\r\n9\r\n$DWGCODEPAGE\r\n3\r\nANSI_1252\r\n0\r\nENDSEC\r\n"
                b"0\r\nSECTION\r\n2\r\nTABLES\r\n0\r\nTABLE\r\n2\r\nLAYER\r\n0\r\nLAYER\r\n2\r\na" + bytes([b]) +
                b"\r\n70\r\n0\r\n0\r\nENDTAB\r\n0\r\nENDSEC\r\n0\r\nEOF\r\n")
            assert_parity(f"TC-R4-4-CP1252-{b:02X}", p, 10, False)
            out = p.with_suffix(".out.dxf")
            rc, rec = run_cmd([str(RS_BIN), "repair", str(p), "--out", str(out)])
            require(rc == 10 and not out.exists(), f"TC-R4-4-{b:02X} repair: {rc} {rec}")

    print("\n=== ALL WP-REP-01 & WP-REP-02 SYMBOL GUARD + REPAIR TESTS PASSED (100% PARITY, PANIC=0) ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
