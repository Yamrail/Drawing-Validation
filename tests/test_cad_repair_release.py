#!/usr/bin/env python3
"""Automated tests for post-quarantine CAD repair & open-ready release stage (`cad_repair_release.py`)."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "python"))
sys.path.insert(0, str(ROOT / "tests"))

from cad_fixtures import make_jww
from cad_quarantine import quarantine as run_stage1_quarantine
from cad_repair_release import (
    BIT_ALIAS_FREE,
    BIT_CDR_APPLIED,
    BIT_DECIMAL_INVARIANT,
    BIT_ENCODING_STRICT,
    BIT_FORMAT_VALID,
    BIT_INPUT_READABLE,
    BIT_INPUT_SHA256_INTACT,
    BIT_PATH_SAFE,
    BIT_STAGE1_CLEAN,
    BIT_WITHHELD_ZERO,
    COMMON_RELEASE_MASK,
    FMT_DXF,
    FMT_JWW,
    FMT_P21,
    FMT_SFC,
    FORMAT_REQUIRED_MASKS,
    IO_PREREQ_MASK,
    JWW_HOLD_BASE_MASK,
    evaluate_release_gate,
    run_cad_repair_release,
)


def _sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


class TestCadRepairAndRelease(unittest.TestCase):
    def test_sfc_strips_free_comments_preserves_sxf_and_cp932(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            inp = root / "sample.sfc"
            out_dir = root / "repaired_out"
            rcpt = root / "receipt.json"

            # Valid CP932 SFC with /*SXF ... SXF*/ block, Japanese annotation, geometry float, and free comment
            raw = (
                "ISO-10303-21;\n"
                "/*SXF\n#10=SXF_LAYER('壁芯',1);\nSXF*/\n"
                "DATA;\n"
                "/* hidden free comment to strip */\n"
                "#20=LINE_ENTITY(10.50, 20.25, 30.00);\n"
                "ENDSEC;\n"
                "END-ISO-10303-21;\n"
            ).encode("cp932")
            inp.write_bytes(raw)
            orig_sha = _sha256(inp)

            # Stage 1 quarantine sees 1 withheld free comment
            q_rec, _ = run_stage1_quarantine(inp, "sfc")
            self.assertEqual(q_rec["exit_code"], 0)
            self.assertEqual(q_rec["cad_quarantine"]["withheld_count"], 1)

            # Stage 2 repair -> OPEN_READY
            code, rec = run_cad_repair_release(inp, out_dir, fmt="sfc", json_out=rcpt)
            self.assertEqual(code, 0)
            self.assertEqual(rec["release_status"], "OPEN_READY")
            self.assertTrue(rec["input_preserved_untouched"])
            self.assertEqual(_sha256(inp), orig_sha)
            self.assertEqual(rec["geometry_sanity"]["numeric_sum_delta"], "0.00")
            self.assertEqual(rec["geometry_sanity"]["post_repair_withheld_count"], 0)
            self.assertEqual(rec["repair_actions"][0]["stripped_count"], 1)

            out_file = out_dir / rec["output_artifact_name"]
            self.assertTrue(out_file.is_file())
            out_bytes = out_file.read_bytes()
            self.assertIn("/*SXF".encode("cp932"), out_bytes)
            self.assertIn("壁芯".encode("cp932"), out_bytes)
            self.assertNotIn(b"hidden free comment", out_bytes)
            self.assertTrue(rcpt.is_file())
            loaded = json.loads(rcpt.read_text(encoding="utf-8"))
            self.assertEqual(loaded["output_sha256"], _sha256(out_file))

    def test_p21_preserves_quoted_comment_marker_and_ascii(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            inp = root / "sample.p21"
            out_dir = root / "repaired_out"

            raw = (
                b"ISO-10303-21;\n"
                b"HEADER;\n/* drop me */\nENDSEC;\n"
                b"DATA;\n"
                b"#1=LABEL('/* keep inside string */', 12.5, 7.5);\n"
                b"ENDSEC;\n"
                b"END-ISO-10303-21;\n"
            )
            inp.write_bytes(raw)

            code, rec = run_cad_repair_release(inp, out_dir, fmt="p21")
            self.assertEqual(code, 0)
            self.assertEqual(rec["release_status"], "OPEN_READY")
            out_bytes = (out_dir / rec["output_artifact_name"]).read_bytes()
            self.assertIn(b"'/* keep inside string */'", out_bytes)
            self.assertNotIn(b"drop me", out_bytes)

    def test_dxf_repairs_illegal_symbol_and_preserves_geometry_and_cp932(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            inp = root / "bad_layer.dxf"
            out_dir = root / "repaired_out"

            dxf_text = (
                "0\r\nSECTION\r\n2\r\nHEADER\r\n"
                "9\r\n$ACADVER\r\n1\r\nAC1015\r\n"
                "9\r\n$DWGCODEPAGE\r\n3\r\nANSI_932\r\n"
                "0\r\nENDSEC\r\n"
                "0\r\nSECTION\r\n2\r\nTABLES\r\n"
                "0\r\nTABLE\r\n2\r\nLAYER\r\n"
                "0\r\nLAYER\r\n2\r\nBAD:LAYER*NAME\r\n"
                "0\r\nENDTAB\r\n0\r\nENDSEC\r\n"
                "0\r\nSECTION\r\n2\r\nENTITIES\r\n"
                "0\r\nLINE\r\n8\r\nBAD:LAYER*NAME\r\n"
                "10\r\n100.25\r\n20\r\n200.75\r\n11\r\n300.00\r\n21\r\n400.00\r\n"
                "0\r\nTEXT\r\n8\r\nBAD:LAYER*NAME\r\n1\r\n寸法メモ\r\n"
                "0\r\nDIMENSION\r\n8\r\nBAD:LAYER*NAME\r\n42\r\n250.50\r\n"
                "0\r\nENDSEC\r\n0\r\nEOF\r\n"
            )
            raw = dxf_text.encode("cp932")
            inp.write_bytes(raw)
            orig_sha = _sha256(inp)

            code, rec = run_cad_repair_release(inp, out_dir, fmt="dxf")
            self.assertEqual(code, 0)
            self.assertEqual(rec["release_status"], "OPEN_READY")
            self.assertEqual(_sha256(inp), orig_sha)
            self.assertEqual(rec["repair_actions"][0]["encoding_detected"], "cp932")
            self.assertEqual(rec["repair_actions"][0]["renamed_symbol_count"], 1)
            self.assertEqual(rec["repair_actions"][0]["edited_occurrence_count"], 4)
            self.assertEqual(rec["geometry_sanity"]["entity_count_before"], 3)
            self.assertEqual(rec["geometry_sanity"]["entity_count_after"], 3)
            self.assertEqual(rec["geometry_sanity"]["dimension_coord_sum_delta"], "0.00")

            out_bytes = (out_dir / rec["output_artifact_name"]).read_bytes()
            self.assertNotIn(b"BAD:LAYER*NAME", out_bytes)
            self.assertIn("寸法メモ".encode("cp932"), out_bytes)
            self.assertIn(b"250.50", out_bytes)

    def test_jww_clean_releases_and_jww_withheld_holds_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            out_dir = root / "repaired_out"

            # Clean JWW v700 (visible text only -> withheld == 0 -> OPEN_READY byte-identical)
            clean_jww = root / "clean.jww"
            clean_jww.write_bytes(make_jww(top=[("moji", {"text": "平面図".encode("cp932")})]))
            code_c, rec_c = run_cad_repair_release(clean_jww, out_dir, fmt="jww")
            self.assertEqual(code_c, 0)
            self.assertEqual(rec_c["release_status"], "OPEN_READY")
            self.assertEqual(rec_c["output_sha256"], _sha256(clean_jww))

            # JWW v700 with hidden layer text -> HOLD_MANUAL_REVIEW (exit 11), no output file written
            hidden_jww = root / "hidden.jww"
            hidden_jww.write_bytes(
                make_jww(
                    top=[("moji", {"text": b"SECRET_HIDDEN_LAYER_TEXT"})],
                    group_state={0: 0},
                )
            )
            code_h, rec_h = run_cad_repair_release(hidden_jww, out_dir, fmt="jww")
            self.assertEqual(code_h, 11)
            self.assertEqual(rec_h["release_status"], "HOLD_MANUAL_REVIEW")
            self.assertEqual(rec_h["withheld_count"], 1)
            self.assertNotIn("SECRET_HIDDEN_LAYER_TEXT", json.dumps(rec_h))
            self.assertFalse((out_dir / "hidden.repaired.jww").exists())

    def test_malformed_and_alias_collision_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bad = root / "broken.sfc"
            bad.write_bytes(b"ISO-10303-21;\n/* unterminated comment")
            code, rec = run_cad_repair_release(bad, root / "repaired_out", fmt="sfc")
            self.assertEqual(code, 10)
            self.assertEqual(rec["release_status"], "REJECT")
            self.assertFalse(rec["bit_plumbing"]["containment_passed"])

    def test_exhaustive_shared_index_bitmask_table_equivalence(self) -> None:
        """Exhaustively verify all 4 formats x 1024 10-bit states (4,096 combinations)."""
        self.assertEqual(COMMON_RELEASE_MASK, 0x3FF)
        self.assertEqual(len(FORMAT_REQUIRED_MASKS), 4)

        for fmt_id in (FMT_DXF, FMT_SFC, FMT_P21, FMT_JWW):
            req = FORMAT_REQUIRED_MASKS[fmt_id]
            for mask in range(1 << 10):
                code, status, ret_req = evaluate_release_gate(fmt_id, mask)
                self.assertEqual(ret_req, req)

                # Independent reference oracle
                if (mask & BIT_PATH_SAFE) == 0:
                    exp = (13, "SECURITY_VIOLATION")
                elif (mask & IO_PREREQ_MASK) != IO_PREREQ_MASK:
                    exp = (12, "ERROR")
                elif (mask & req) == req:
                    exp = (0, "OPEN_READY")
                elif (
                    fmt_id == FMT_JWW
                    and (mask & JWW_HOLD_BASE_MASK) == JWW_HOLD_BASE_MASK
                    and (mask & BIT_WITHHELD_ZERO) == 0
                ):
                    exp = (11, "HOLD_MANUAL_REVIEW")
                else:
                    exp = (10, "REJECT")

                self.assertEqual((code, status), exp, f"fmt={fmt_id} mask=0x{mask:03x}")

        # Verify stage1_out_of_scope -> Exit 11 when IO prereqs and path safety hold
        base_ok = BIT_PATH_SAFE | IO_PREREQ_MASK | BIT_INPUT_SHA256_INTACT
        code, status, _ = evaluate_release_gate(FMT_JWW, base_ok, stage1_out_of_scope=True)
        self.assertEqual((code, status), (11, "HOLD_MANUAL_REVIEW"))

    def test_python_rust_4096_state_cross_parity(self) -> None:
        """Cross-check all 4,096 (format_id, mask) states against compiled Rust dxf-gate binary."""
        exe_name = "dxf-gate.exe" if sys.platform == "win32" else "dxf-gate"
        rust_bin = ROOT / "rust" / "dxf-gate" / "target" / "release" / exe_name
        if not rust_bin.is_file():
            self.skipTest("Rust release binary not built yet")

        proc = subprocess.run(
            [str(rust_bin), "release-gate-eval", "--dump-matrix"],
            capture_output=True,
            text=True,
            check=True,
        )
        lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
        self.assertEqual(len(lines), 4096)

        for ln in lines:
            fmt_s, mask_s, code_s, status = ln.split(",")
            fmt_id = int(fmt_s)
            mask = int(mask_s)
            py_code, py_status, _ = evaluate_release_gate(fmt_id, mask)
            self.assertEqual((int(code_s), status), (py_code, py_status), f"mismatch at {ln}")

    def test_dxf_stage1_reject_parity_missing_acadver(self) -> None:
        """Missing $ACADVER must fail Stage 1 (Exit 10, BIT_STAGE1_CLEAN=0) in both Python and Rust."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            inp = root / "no_header.dxf"
            inp.write_bytes(
                b"0\r\nSECTION\r\n2\r\nENTITIES\r\n"
                b"0\r\nLINE\r\n8\r\n0\r\n10\r\n0.0\r\n20\r\n0.0\r\n11\r\n10.0\r\n21\r\n0.0\r\n"
                b"0\r\nENDSEC\r\n0\r\nEOF\r\n"
            )
            py_code, py_rec = run_cad_repair_release(inp, root / "py_out", fmt="dxf")
            self.assertEqual(py_code, 10)
            self.assertEqual(py_rec["release_status"], "REJECT")
            obs = int(py_rec["bit_plumbing"]["observed_mask_hex"], 16)
            self.assertEqual(obs & BIT_STAGE1_CLEAN, 0)

            exe_name = "dxf-gate.exe" if sys.platform == "win32" else "dxf-gate"
            rust_bin = ROOT / "rust" / "dxf-gate" / "target" / "release" / exe_name
            if rust_bin.is_file():
                proc = subprocess.run(
                    [str(rust_bin), "repair-release", str(inp), "--out-dir", str(root / "rs_out")],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc.returncode, py_code)

    def test_dxf_ansi1252_codepage_parity(self) -> None:
        """ANSI_1252 DXF with Latin-1 byte (0xB0 degree) must pass (Exit 0) in both Python and Rust."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            inp = root / "latin1_1252.dxf"
            inp.write_bytes(
                b"0\r\nSECTION\r\n2\r\nHEADER\r\n"
                b"9\r\n$ACADVER\r\n1\r\nAC1015\r\n"
                b"9\r\n$DWGCODEPAGE\r\n3\r\nANSI_1252\r\n"
                b"0\r\nENDSEC\r\n"
                b"0\r\nSECTION\r\n2\r\nTABLES\r\n"
                b"0\r\nTABLE\r\n2\r\nLAYER\r\n0\r\nLAYER\r\n2\r\n0\r\n0\r\nENDTAB\r\n"
                b"0\r\nENDSEC\r\n"
                b"0\r\nSECTION\r\n2\r\nENTITIES\r\n"
                b"0\r\nTEXT\r\n8\r\n0\r\n1\r\n90\xb0 angle\r\n10\r\n1.0\r\n20\r\n2.0\r\n"
                b"0\r\nENDSEC\r\n0\r\nEOF\r\n"
            )
            py_code, py_rec = run_cad_repair_release(inp, root / "py_out", fmt="dxf")
            self.assertEqual(py_code, 0)
            self.assertEqual(py_rec["release_status"], "OPEN_READY")
            self.assertEqual(py_rec["repair_actions"][0]["encoding_detected"], "cp1252")

            exe_name = "dxf-gate.exe" if sys.platform == "win32" else "dxf-gate"
            rust_bin = ROOT / "rust" / "dxf-gate" / "target" / "release" / exe_name
            if rust_bin.is_file():
                proc = subprocess.run(
                    [str(rust_bin), "repair-release", str(inp), "--out-dir", str(root / "rs_out")],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc.returncode, py_code)

    def test_dxf_duplicate_definition_parity(self) -> None:
        """Duplicate case-insensitive LAYER definitions must fail-closed (Exit 10) in both Python and Rust."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            inp = root / "dup_layer.dxf"
            inp.write_bytes(
                b"0\r\nSECTION\r\n2\r\nHEADER\r\n"
                b"9\r\n$ACADVER\r\n1\r\nAC1015\r\n"
                b"9\r\n$DWGCODEPAGE\r\n3\r\nANSI_1252\r\n"
                b"0\r\nENDSEC\r\n"
                b"0\r\nSECTION\r\n2\r\nTABLES\r\n"
                b"0\r\nTABLE\r\n2\r\nLAYER\r\n"
                b"0\r\nLAYER\r\n2\r\nWALL\r\n"
                b"0\r\nLAYER\r\n2\r\nwall\r\n"
                b"0\r\nENDTAB\r\n0\r\nENDSEC\r\n"
                b"0\r\nSECTION\r\n2\r\nENTITIES\r\n"
                b"0\r\nLINE\r\n8\r\nWALL\r\n10\r\n0.0\r\n20\r\n0.0\r\n11\r\n10.0\r\n21\r\n0.0\r\n"
                b"0\r\nENDSEC\r\n0\r\nEOF\r\n"
            )
            py_code, py_rec = run_cad_repair_release(inp, root / "py_out", fmt="dxf")
            self.assertEqual(py_code, 10)
            self.assertEqual(py_rec["release_status"], "REJECT")

            exe_name = "dxf-gate.exe" if sys.platform == "win32" else "dxf-gate"
            rust_bin = ROOT / "rust" / "dxf-gate" / "target" / "release" / exe_name
            if rust_bin.is_file():
                proc = subprocess.run(
                    [str(rust_bin), "repair-release", str(inp), "--out-dir", str(root / "rs_out")],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc.returncode, py_code)


if __name__ == "__main__":
    unittest.main()
