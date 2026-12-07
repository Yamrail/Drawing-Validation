#!/usr/bin/env python3
"""YamRail/Drawing-Validation: Deterministic DXF Version-Profile Matrix Parity & N=20 High-Res Latency Suite.

Verifies 100% parity (exit_code, dxf_profile, checks, and reasons) between Python reference
(`python/geom_precheck.py`) and Rust single binary
(`rust/dxf-gate/target/release/dxf-gate.exe`) across:
  - An optional local real-drawing corpus (SET_A / SET_B1 / SET_B2), used only if the owner stages it locally; none is distributed
  - Synthetic full-era matrix (MC0.0 -> AC1032), VPORT gc65 exemption, LTYPE gc72=65,
    Binary DXF valid vs sentinel-only vs garbage, mixed CP932+UTF-8, ambiguous 3-byte CP932,
    strict ASCII group-code / i32 / trim / empty $DWGCODEPAGE parity, OUT_OF_SCOPE sole-failure
    precedence, and unclosed TABLE framing.
  - N=20 high-resolution latency (time.perf_counter_ns()) on representative cases.
"""

from __future__ import annotations

import json
import os
import pathlib
import statistics
import subprocess
import sys
import tempfile
import time

PY = sys.executable
REPO = pathlib.Path(__file__).resolve().parent.parent
RS_BIN = REPO / "rust" / "dxf-gate" / "target" / "release" / ("dxf-gate.exe" if os.name == "nt" else "dxf-gate")
PY_GEOM = REPO / "python" / "geom_precheck.py"
S2_RAW = REPO / "raw_corpus"

PANIC_MARKERS = ("panicked at", "stack overflow", "RUST_BACKTRACE", "fatal runtime error")


def require(cond: bool, msg: str) -> None:
    if not cond:
        print(f"[DXF_MATRIX_FAIL] {msg}", file=sys.stderr)
        sys.exit(1)


def run_one(cmd: list[str]) -> tuple[int, dict, float]:
    t0 = time.perf_counter_ns()
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20)
    ms = (time.perf_counter_ns() - t0) / 1_000_000.0
    combined = (p.stdout or "") + "\n" + (p.stderr or "")
    require(not any(m in combined for m in PANIC_MARKERS), f"PANIC detected: {p.stderr!r}")
    data = json.loads(p.stdout)
    require(p.returncode == data["exit_code"], f"RC {p.returncode} != json exit_code {data['exit_code']}")
    require(data.get("authority_effect") == "NONE", "authority_effect != NONE")
    return p.returncode, data, ms


def assert_dxf_parity(
    case_id: str,
    path: pathlib.Path,
    exp_rc: int,
    exp_profile: str,
    exp_enc: str | None = None,
    bench_n: int = 0,
    show_reasons: bool = False,
) -> None:
    py_rc, py_d, _ = run_one([PY, str(PY_GEOM), str(path)])
    rs_rc, rs_d, _ = run_one([str(RS_BIN), "geom-precheck", str(path)])

    py_prof = py_d.get("dxf_profile", {})
    rs_prof = rs_d.get("dxf_profile", {})

    require(py_rc == exp_rc and rs_rc == exp_rc, f"{case_id}: expected rc={exp_rc}, got py={py_rc} rs={rs_rc} | rs_reasons={rs_d.get('reasons')}")
    require(py_prof == rs_prof, f"{case_id}: dxf_profile mismatch py={py_prof} rs={rs_prof}")
    require(py_d.get("checks") == rs_d.get("checks"), f"{case_id}: checks mismatch py={py_d.get('checks')} rs={rs_d.get('checks')}")
    require(py_d.get("reasons") == rs_d.get("reasons"), f"{case_id}: reasons mismatch py={py_d.get('reasons')} rs={rs_d.get('reasons')}")
    require(rs_prof.get("profile_id") == exp_profile, f"{case_id}: profile mismatch rs={rs_prof}")
    if exp_enc is not None:
        require(rs_prof.get("effective_encoding") == exp_enc, f"{case_id}: encoding mismatch rs={rs_prof}")
    if exp_rc != 0:
        require(len(rs_d.get("reasons", [])) > 0, f"{case_id}: non-zero exit must emit at least one reason")

    timing_str = ""
    if bench_n > 0:
        for _ in range(2):
            run_one([str(RS_BIN), "geom-precheck", str(path)])
        rs_ms = sorted(run_one([str(RS_BIN), "geom-precheck", str(path)])[2] for _ in range(bench_n))
        p95 = rs_ms[min(len(rs_ms) - 1, int(round(0.95 * (len(rs_ms) - 1))))]
        timing_str = f" | rust_N={bench_n} med={statistics.median(rs_ms):.3f}ms p95={p95:.3f}ms"

    reason_str = f" | reasons={rs_d.get('reasons')}" if (show_reasons and rs_d.get("reasons")) else ""
    print(
        f"[PARITY][{case_id}] py_rc={py_rc} rs_rc={rs_rc} checks_eq=True reasons_eq=True "
        f"profile={rs_prof.get('profile_id')} ver={rs_prof.get('acadver')} "
        f"enc={rs_prof.get('effective_encoding')} insunits={rs_prof.get('insunits_present')}"
        f"{timing_str}{reason_str}"
    )


def main() -> int:
    require(RS_BIN.is_file(), f"Missing Rust binary: {RS_BIN}")
    total_cases = 0

    # 1. Optional real-drawing sets (only if staged locally in raw_corpus; never distributed)
    if (S2_RAW / "SET_A_RAW_DXF").is_dir():
        print("=== SECTION 1: OPTIONAL LOCAL REAL-DRAWING SETS (SET_A / SET_B1 / SET_B2) ===")
        for p in sorted((S2_RAW / "SET_A_RAW_DXF").glob("*.dxf")):
            assert_dxf_parity(f"LOCAL_SET_A_{p.stem}", p, 0, "DXF-P1-CODEPAGE", "cp932", bench_n=20)
            total_cases += 1
        for p in sorted((S2_RAW / "SET_B1_UTF8_ONLY_DXF").glob("*.dxf")):
            assert_dxf_parity(f"LOCAL_SET_B1_{p.stem}", p, 10, "DXF-P1-CODEPAGE", "cp932", bench_n=20, show_reasons=True)
            total_cases += 1
        for p in sorted((S2_RAW / "SET_B2_FULLY_NORMALIZED_DXF").glob("*.dxf")):
            assert_dxf_parity(f"LOCAL_SET_B2_{p.stem}", p, 10, "DXF-P1-CODEPAGE", "cp932", bench_n=20, show_reasons=True)
            total_cases += 1

    # 2. Synthetic full-era & adversarial DXF matrix
    print("\n=== SECTION 2: SYNTHETIC FULL-ERA (MC0.0 -> AC1032) & ADVERSARIAL DXF MATRIX ===")
    with tempfile.TemporaryDirectory(prefix="yr_dxf_prof_") as tmp:
        td = pathlib.Path(tmp)

        # MC0.0 (AutoCAD 1.0, 1982)
        mc00 = td / "mc00.dxf"
        mc00.write_bytes(b"0\r\nSECTION\r\n2\r\nHEADER\r\n9\r\n$ACADVER\r\n1\r\nMC0.0\r\n0\r\nENDSEC\r\n0\r\nEOF\r\n")
        assert_dxf_parity("SYNTH_MC00_LEGACY_ASCII", mc00, 0, "DXF-P0-LEGACY-ASCII", "ansi_1252")
        total_cases += 1

        # AC1021 valid UTF-8 with Japanese annotation
        ac1021_ok = td / "ac1021_ok.dxf"
        ac1021_ok.write_bytes(
            "0\nSECTION\n2\nHEADER\n9\n$ACADVER\n1\nAC1021\n9\n$DWGCODEPAGE\n3\nANSI_932\n9\n$INSUNITS\n70\n4\n0\nENDSEC\n"
            "0\nSECTION\n2\nENTITIES\n0\nTEXT\n1\n鉄筋コンクリート標準図\n0\nENDSEC\n0\nEOF\n".encode("utf-8")
        )
        assert_dxf_parity("SYNTH_AC1021_VALID_UTF8", ac1021_ok, 0, "DXF-P2-UTF8", "utf-8", bench_n=20)
        total_cases += 1

        # AC1032 valid UTF-8 (AutoCAD 2018-2026)
        ac1032_ok = td / "ac1032_ok.dxf"
        ac1032_ok.write_bytes(
            "0\nSECTION\n2\nHEADER\n9\n$ACADVER\n1\nAC1032\n9\n$INSUNITS\n70\n4\n0\nENDSEC\n"
            "0\nSECTION\n2\nENTITIES\n0\nTEXT\n1\n構造計算確認\n0\nENDSEC\n0\nEOF\n".encode("utf-8")
        )
        assert_dxf_parity("SYNTH_AC1032_VALID_UTF8", ac1032_ok, 0, "DXF-P2-UTF8", "utf-8")
        total_cases += 1

        # F-01: R2000+ VPORT table containing legitimate group code 65 (UCSVP) -> Exit 0 ACCEPT
        vport_gc65 = td / "ac1021_vport_gc65.dxf"
        vport_gc65.write_bytes(
            b"0\nSECTION\n2\nHEADER\n9\n$ACADVER\n1\nAC1021\n9\n$INSUNITS\n70\n4\n0\nENDSEC\n"
            b"0\nSECTION\n2\nTABLES\n0\nTABLE\n2\nVPORT\n0\nVPORT\n2\n*Active\n65\n1\n0\nENDTAB\n0\nENDSEC\n0\nEOF\n"
        )
        assert_dxf_parity("SYNTH_AC1021_VPORT_GC65_VALID", vport_gc65, 0, "DXF-P2-UTF8", "utf-8")
        total_cases += 1

        # F-01: LTYPE table containing legitimate group code 72 with VALUE 65 ('A') -> Exit 0 ACCEPT
        gc72_val65 = td / "ltype_gc72_val65.dxf"
        gc72_val65.write_bytes(
            b"0\r\nSECTION\r\n2\r\nHEADER\r\n9\r\n$ACADVER\r\n1\r\nAC1009\r\n9\r\n$DWGCODEPAGE\r\n3\r\nANSI_932\r\n0\r\nENDSEC\r\n"
            b"0\r\nSECTION\r\n2\r\nTABLES\r\n0\r\nTABLE\r\n2\r\nLTYPE\r\n0\r\nLTYPE\r\n2\r\nCONTINUOUS\r\n72\r\n65\r\n0\r\nENDTAB\r\n0\r\nENDSEC\r\n0\r\nEOF\r\n"
        )
        assert_dxf_parity("SYNTH_TABLES_GC72_VAL65_VALID", gc72_val65, 0, "DXF-P1-CODEPAGE", "cp932")
        total_cases += 1

        # AC1021 with CP932 leak -> Exit 10 REJECT
        ac1021_cp932 = td / "ac1021_cp932.dxf"
        ac1021_cp932.write_bytes(
            b"0\nSECTION\n2\nHEADER\n9\n$ACADVER\n1\nAC1021\n0\nENDSEC\n0\nSECTION\n2\nENTITIES\n0\nTEXT\n1\n"
            + "日本語CP932混入".encode("cp932")
            + b"\n0\nENDSEC\n0\nEOF\n"
        )
        assert_dxf_parity("SYNTH_AC1021_CP932_LEAK", ac1021_cp932, 10, "DXF-P2-UTF8", "utf-8", show_reasons=True)
        total_cases += 1

        # TABLES illegal group code 65 inside LTYPE -> Exit 10 REJECT
        tables_gc65 = td / "tables_gc65.dxf"
        tables_gc65.write_bytes(
            b"0\r\nSECTION\r\n2\r\nHEADER\r\n9\r\n$ACADVER\r\n1\r\nAC1009\r\n9\r\n$DWGCODEPAGE\r\n3\r\nANSI_932\r\n0\r\nENDSEC\r\n"
            b"0\r\nSECTION\r\n2\r\nTABLES\r\n0\r\nTABLE\r\n2\r\nLTYPE\r\n65\r\n0\r\n0\r\nENDTAB\r\n0\r\nENDSEC\r\n0\r\nEOF\r\n"
        )
        assert_dxf_parity("SYNTH_TABLES_ILLEGAL_GC65", tables_gc65, 10, "DXF-P1-CODEPAGE", "cp932", show_reasons=True)
        total_cases += 1

        # $INSUNITS outside HEADER (inside TABLES) -> Exit 10 REJECT
        ins_bad = td / "insunits_outside_header.dxf"
        ins_bad.write_bytes(
            b"0\r\nSECTION\r\n2\r\nHEADER\r\n9\r\n$ACADVER\r\n1\r\nAC1009\r\n0\r\nENDSEC\r\n"
            b"0\r\nSECTION\r\n2\r\nTABLES\r\n9\r\n$INSUNITS\r\n70\r\n4\r\n0\r\nENDSEC\r\n0\r\nEOF\r\n"
        )
        assert_dxf_parity("SYNTH_INSUNITS_OUTSIDE_HEADER", ins_bad, 10, "DXF-P1-CODEPAGE", show_reasons=True)
        total_cases += 1

        # P1 with UTF-8 BOM -> Exit 10 REJECT
        p1_bom = td / "p1_utf8_bom.dxf"
        p1_bom.write_bytes(b"\xef\xbb\xbf0\r\nSECTION\r\n2\r\nHEADER\r\n9\r\n$ACADVER\r\n1\r\nAC1009\r\n9\r\n$DWGCODEPAGE\r\n3\r\nANSI_932\r\n0\r\nENDSEC\r\n0\r\nEOF\r\n")
        assert_dxf_parity("SYNTH_P1_UTF8_BOM", p1_bom, 10, "DXF-P1-CODEPAGE", "cp932")
        total_cases += 1

        # F-03: Mixed CP932 + UTF-8 Japanese in P1 (one valid CP932 line must NOT mask UTF-8 Japanese line) -> Exit 10 REJECT
        p1_mixed = td / "p1_mixed_cp932_utf8.dxf"
        p1_mixed.write_bytes(
            b"0\r\nSECTION\r\n2\r\nHEADER\r\n9\r\n$ACADVER\r\n1\r\nAC1009\r\n9\r\n$DWGCODEPAGE\r\n3\r\nANSI_932\r\n0\r\nENDSEC\r\n"
            b"0\r\nSECTION\r\n2\r\nENTITIES\r\n0\r\nTEXT\r\n1\r\n" + "正当なCP932文字列".encode("cp932")
            + b"\r\n0\r\nTEXT\r\n1\r\n" + "実線混入".encode("utf-8")
            + b"\r\n0\r\nENDSEC\r\n0\r\nEOF\r\n"
        )
        assert_dxf_parity("SYNTH_P1_MIXED_CP932_AND_UTF8", p1_mixed, 10, "DXF-P1-CODEPAGE", "cp932", show_reasons=True)
        total_cases += 1

        # F-03/F-04: Short ambiguous 3-byte CP932 sequence (E3 81 A1 = CP932 kanji+halfwidth kana, also valid 1-char UTF-8) -> Exit 0 ACCEPT
        p1_ambig = td / "p1_ambiguous_3byte_cp932.dxf"
        p1_ambig.write_bytes(
            b"0\r\nSECTION\r\n2\r\nHEADER\r\n9\r\n$ACADVER\r\n1\r\nAC1009\r\n9\r\n$DWGCODEPAGE\r\n3\r\nANSI_932\r\n0\r\nENDSEC\r\n"
            b"0\r\nSECTION\r\n2\r\nENTITIES\r\n0\r\nTEXT\r\n1\r\n\xe3\x81\xa1\r\n0\r\nENDSEC\r\n0\r\nEOF\r\n"
        )
        assert_dxf_parity("SYNTH_P1_AMBIGUOUS_3BYTE_KANA", p1_ambig, 0, "DXF-P1-CODEPAGE", "cp932")
        total_cases += 1

        # F-02: Binary DXF valid sentinel + SECTION + EOF -> Exit 0 ACCEPT
        bin_dxf = td / "binary_sample.dxf"
        bin_dxf.write_bytes(b"AutoCAD Binary DXF\r\n\x1a\x00\x00\x00SECTION\x00\x02\x00HEADER\x00\x00\x00ENDSEC\x00\x00\x00EOF\x00")
        assert_dxf_parity("SYNTH_BINARY_DXF", bin_dxf, 0, "DXF-PBIN-BINARY", "binary_dxf")
        total_cases += 1

        # F-02: Binary DXF sentinel-only -> Exit 10 REJECT (no fail-open)
        bin_only = td / "binary_sentinel_only.dxf"
        bin_only.write_bytes(b"AutoCAD Binary DXF\r\n\x1a\x00")
        assert_dxf_parity("SYNTH_BINARY_DXF_SENTINEL_ONLY", bin_only, 10, "DXF-PBIN-BINARY", "binary_dxf", show_reasons=True)
        total_cases += 1

        # F-02: Binary DXF sentinel + garbage -> Exit 10 REJECT
        bin_garb = td / "binary_garbage.dxf"
        bin_garb.write_bytes(b"AutoCAD Binary DXF\r\n\x1a\x00DEADBEEF_NO_EOF")
        assert_dxf_parity("SYNTH_BINARY_DXF_GARBAGE", bin_garb, 10, "DXF-PBIN-BINARY", "binary_dxf", show_reasons=True)
        total_cases += 1

        # Unknown $ACADVER (AC9999) as sole failure -> Exit 11 OUT_OF_SCOPE
        unk_ver = td / "unknown_ver.dxf"
        unk_ver.write_bytes(b"0\nSECTION\n2\nHEADER\n9\n$ACADVER\n1\nAC9999\n0\nENDSEC\n0\nEOF\n")
        assert_dxf_parity("SYNTH_UNKNOWN_ACADVER", unk_ver, 11, "DXF-PUNK-FAIL-CLOSED", show_reasons=True)
        total_cases += 1

        # F-06: Unknown $ACADVER (AC9999) combined with NUL byte -> Exit 10 REJECT (NOT Exit 11)
        unk_nul = td / "unknown_ver_with_nul.dxf"
        unk_nul.write_bytes(b"0\nSECTION\n2\nHEADER\n9\n$ACADVER\n1\nAC9999\n0\nENDSEC\n0\nEOF\n\x00")
        assert_dxf_parity("SYNTH_UNKNOWN_ACADVER_WITH_NUL", unk_nul, 10, "DXF-PUNK-FAIL-CLOSED", show_reasons=True)
        total_cases += 1

        # Missing $ACADVER -> Exit 10 REJECT
        no_ver = td / "missing_ver.dxf"
        no_ver.write_bytes(b"0\nSECTION\n2\nHEADER\n0\nENDSEC\n0\nEOF\n")
        assert_dxf_parity("SYNTH_MISSING_ACADVER", no_ver, 10, "DXF-PUNK-FAIL-CLOSED")
        total_cases += 1

        # Truncated / corrupted group code -> Exit 10 REJECT (panic=0)
        corrupt = td / "corrupt_gc.dxf"
        corrupt.write_bytes(b"NOT_AN_INT\nSECTION\n2\nHEADER\n")
        assert_dxf_parity("SYNTH_CORRUPT_GROUP_CODE", corrupt, 10, "DXF-PUNK-FAIL-CLOSED")
        total_cases += 1

        # F-05(a): Group code with underscore ("6_5") -> both Python and Rust reject as corrupt group code
        gc_under = td / "gc_underscore.dxf"
        gc_under.write_bytes(b"0\nSECTION\n2\nHEADER\n9\n$ACADVER\n1\nAC1009\n6_5\n0\n0\nENDSEC\n0\nEOF\n")
        assert_dxf_parity("SYNTH_GROUP_CODE_UNDERSCORE", gc_under, 10, "DXF-P1-CODEPAGE")
        total_cases += 1

        # F-05(a): Group code i32 overflow -> both Python and Rust reject as corrupt group code
        gc_ovf = td / "gc_i32_overflow.dxf"
        gc_ovf.write_bytes(b"0\nSECTION\n2\nHEADER\n9\n$ACADVER\n1\nAC1009\n9999999999999999\n0\n0\nENDSEC\n0\nEOF\n")
        assert_dxf_parity("SYNTH_GROUP_CODE_I32_OVERFLOW", gc_ovf, 10, "DXF-P1-CODEPAGE")
        total_cases += 1

        # N-01: Group code > 4300 digits -> must NOT raise Python ValueError; both return Exit 10 REJECT
        gc_5000 = td / "gc_5000_digits.dxf"
        gc_5000.write_bytes(b"0\nSECTION\n2\nHEADER\n9\n$ACADVER\n1\nAC1009\n" + (b"9" * 5000) + b"\n0\n0\nENDSEC\n0\nEOF\n")
        assert_dxf_parity("SYNTH_GROUP_CODE_5000_DIGITS", gc_5000, 10, "DXF-P1-CODEPAGE")
        total_cases += 1

        # N-01: Zero-padded valid group code > 4300 chars -> both parse as 1 and return Exit 0 ACCEPT
        gc_zpad = td / "gc_zero_padded_5000.dxf"
        gc_zpad.write_bytes(b"0\nSECTION\n2\nHEADER\n9\n$ACADVER\n" + (b"0" * 5000) + b"1\nAC1009\n0\nENDSEC\n0\nEOF\n")
        assert_dxf_parity("SYNTH_GROUP_CODE_ZERO_PADDED_5000", gc_zpad, 0, "DXF-P1-CODEPAGE", "ansi_1252")
        total_cases += 1

        # F-05(b): EOF followed by form-feed (0x0C) -> neither Python nor Rust strips 0x0C -> Exit 10 REJECT
        eof_ff = td / "eof_formfeed.dxf"
        eof_ff.write_bytes(b"0\nSECTION\n2\nHEADER\n9\n$ACADVER\n1\nAC1009\n0\nENDSEC\n0\nEOF\x0c\n")
        assert_dxf_parity("SYNTH_EOF_FORMFEED", eof_ff, 10, "DXF-P1-CODEPAGE")
        total_cases += 1

        # F-05(d): Empty $DWGCODEPAGE value -> both fall back to ansi_1252 -> Exit 0 ACCEPT
        empty_cp = td / "empty_dwgcodepage.dxf"
        empty_cp.write_bytes(b"0\nSECTION\n2\nHEADER\n9\n$ACADVER\n1\nAC1009\n9\n$DWGCODEPAGE\n3\n\n0\nENDSEC\n0\nEOF\n")
        assert_dxf_parity("SYNTH_EMPTY_DWGCODEPAGE", empty_cp, 0, "DXF-P1-CODEPAGE", "ansi_1252")
        total_cases += 1

        # F-07: TABLE without ENDTAB before ENDSEC -> Exit 10 REJECT with explicit reason
        unclosed_tbl = td / "unclosed_table.dxf"
        unclosed_tbl.write_bytes(
            b"0\nSECTION\n2\nHEADER\n9\n$ACADVER\n1\nAC1009\n0\nENDSEC\n"
            b"0\nSECTION\n2\nTABLES\n0\nTABLE\n2\nLAYER\n0\nENDSEC\n0\nEOF\n"
        )
        assert_dxf_parity("SYNTH_UNCLOSED_TABLE_AT_ENDSEC", unclosed_tbl, 10, "DXF-P1-CODEPAGE", show_reasons=True)
        total_cases += 1

    print(f"\n=== ALL {total_cases} DXF VERSION-PROFILE MATRIX PARITY TESTS PASSED (PANIC=0) ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
