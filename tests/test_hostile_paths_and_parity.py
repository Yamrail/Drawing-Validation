#!/usr/bin/env python3
r"""YamRail/Drawing-Validation: hostile-path, exit-precedence and Rust/Python parity regression suite.

Each case is a regression test for one dangerous path found by the exhaustive review
(IDs FS-*, CLI-*, PAR-*, CS-*, RES-*). Rust and Python are compared field by field wherever
both implement the path. Synthetic data only.

Run:  python tests/test_hostile_paths_and_parity.py
"""

from __future__ import annotations

import hashlib
import itertools
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

PY = sys.executable
REPO = Path(__file__).resolve().parent.parent
RS_BIN = REPO / "rust" / "dxf-gate" / "target" / "release" / ("dxf-gate.exe" if os.name == "nt" else "dxf-gate")
PY_GEOM = REPO / "python" / "geom_precheck.py"
PY_SIEVE = REPO / "python" / "sieve_gate.py"
PANIC_MARKERS = ("panicked at", "stack overflow", "RUST_BACKTRACE", "fatal runtime error", "Traceback (most recent call last)")
LEAK = "BLIND_REFERENCE_KEY"
IS_WIN = os.name == "nt"
TOTAL = 0


def require(cond: bool, msg: str) -> None:
    if not cond:
        print(f"[HARDENING_FAIL] {msg}", file=sys.stderr)
        sys.exit(1)


def passed(tag: str, extra: str = "") -> None:
    global TOTAL
    TOTAL += 1
    print(f"[PASS][{tag}] {extra}".rstrip())


def run(cmd, timeout=60):
    p = subprocess.run(cmd, capture_output=True, timeout=timeout)
    out = p.stdout.decode("utf-8", errors="replace")
    err = p.stderr.decode("utf-8", errors="replace")
    require(not any(m in out + err for m in PANIC_MARKERS), f"PANIC/TRACEBACK: {(out + err)[:400]!r}")
    try:
        data = json.loads(out) if out.strip() else None
    except ValueError:
        data = None
    return p.returncode, data, out, err


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def bound(d: dict) -> bool:
    return (d.get("authority_effect") == "NONE" and d.get("canonical_effect") == "NONE"
            and d.get("human_gate") == "NOT_EXECUTED" and d.get("external_effect_allowed") is False)


def geom_cmd(impl, *args):
    return ([str(RS_BIN), "geom-precheck"] if impl == "rs" else [PY, str(PY_GEOM)]) + [str(a) for a in args]


GOOD_DXF = b"0\nSECTION\n2\nHEADER\n9\n$ACADVER\n1\nAC1021\n9\n$INSUNITS\n70\n4\n0\nENDSEC\n0\nEOF\n"
BAD_SYM_DXF = (b"0\nSECTION\n2\nHEADER\n9\n$ACADVER\n1\nAC1009\n9\n$DWGCODEPAGE\n3\nANSI_932\n0\nENDSEC\n"
               b"0\nSECTION\n2\nBLOCKS\n0\nBLOCK\n2\nA~B\n0\nENDBLK\n0\nENDSEC\n0\nEOF\n")


def make_link_dir(link: Path, target: Path) -> bool:
    try:
        if IS_WIN:
            return subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True).returncode == 0
        os.symlink(target, link, target_is_directory=True)
        return True
    except OSError:
        return False


def g1_receipt(d: Path, name: str, status: str, input_sha: str) -> str:
    p = d / name
    p.write_text(json.dumps({"schema": "yamrail.geom_precheck.v1", "geom_precheck_status": status,
                             "input_sha256": input_sha}), encoding="utf-8")
    return str(p)


def child_cmd(verdict, sleep=0.0, big=0):
    code = "import sys,time;"
    if sleep:
        code += f"time.sleep({sleep});"
    if big:
        code += f"sys.stdout.write('x'*{big});sys.stdout.flush();"
    if verdict is not None:
        code += "print('{\"verdict\": \"%s\", \"validity_bounds_checked\": true}')" % verdict
    return [PY, "-c", code]


def gate(impl, d: Path, extra, child, g1="PASS", token=True, timeout=20):
    inp = d / "in.dxf"
    if not inp.exists():
        inp.write_bytes(GOOD_DXF)
    g1p = g1_receipt(d, f"g1_{g1}.json", g1, sha(inp.read_bytes()))
    base = ["--gate-id", "g", "--source-skill", "s", "--source-commit", "c", "--input-file", str(inp),
            "--geom-receipt", g1p, "--timeout", str(timeout)]
    if token:
        base += ["--human-override-token", "T"]
    tail = ["--", *child] if child is not None else []
    cmd = ([str(RS_BIN), "gate"] if impl == "rs" else [PY, str(PY_SIEVE)]) + base + list(extra) + tail
    return run(cmd)


GATE_KEYS = ("verdict", "exit_code", "violated_rule", "gate_stage", "retryable", "child_exit_code", "validity_bounds_checked")


def gate_view(d: dict) -> dict:
    v = {k: d.get(k) for k in GATE_KEYS}
    v["check_names"] = [c["name"] for c in d.get("checks", [])] if "checks" in d else None
    v["chain_sha256"] = (d.get("gate_chain") or {}).get("chain_sha256")
    return v


def assert_gate_parity(tag, res, exp_rc=None):
    (rc_r, d_r, _, e_r), (rc_p, d_p, _, e_p) = res["rs"], res["py"]
    require(d_r is not None and d_p is not None, f"{tag}: missing JSON rs_err={e_r[:200]} py_err={e_p[:200]}")
    require(bound(d_r) and bound(d_p), f"{tag}: non-authority invariants")
    require(rc_r == d_r["exit_code"] and rc_p == d_p["exit_code"], f"{tag}: rc != receipt exit_code")
    vr, vp = gate_view(d_r), gate_view(d_p)
    require(vr == vp, f"{tag}: Rust/Python receipt mismatch\n rs={vr}\n py={vp}")
    if exp_rc is not None:
        require(rc_r == exp_rc, f"{tag}: expected rc {exp_rc}, got {rc_r} ({vr})")


def gate_both(extra_fn, child, **kw):
    res = {}
    for impl in ("rs", "py"):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            res[impl] = gate(impl, d, extra_fn(d), child, **kw)
    return res


# ----------------------------------------------------------------------------- FS
def fs_cases():
    for impl in ("rs", "py"):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            ev = d / "ev.txt"
            ev.write_text("EVIDENCE", encoding="utf-8")
            os.link(ev, d / "out.json")
            rc, rec, _, _ = gate(impl, d, ["--evidence-artifact", str(ev), "--json-out", str(d / "out.json")], child_cmd("ACCEPT"))
            require(rc == 12 and rec["violated_rule"] == "JSON_OUT_COLLISION", f"FS-01 {impl}: {rc}")
            require(ev.read_text(encoding="utf-8") == "EVIDENCE", f"FS-01 {impl}: evidence modified")
        passed(f"FS-01_HARDLINK_JSON_OUT_{impl.upper()}", "rc=12 evidence intact")
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            ev = d / "ev.txt"
            ev.write_text("EVIDENCE", encoding="utf-8")
            os.link(ev, d / "out.json.tmp")
            rc, rec, _, _ = gate(impl, d, ["--evidence-artifact", str(ev), "--json-out", str(d / "out.json")], child_cmd("ACCEPT"))
            require(rc == 0, f"FS-02 {impl}: rc {rc}")
            require(ev.read_text(encoding="utf-8") == "EVIDENCE", f"FS-02 {impl}: written through temp-name link")
            require(not [p for p in d.iterdir() if p.name.startswith(".yr_tmp_")], f"FS-02 {impl}: temp leftovers")
        passed(f"FS-02_PREPLANTED_TMP_LINK_{impl.upper()}", "evidence intact")

    names = [("DOTDOT", "{d}/sub/../x.json")]
    if IS_WIN:
        names += [("TRAILING_DOT", "{d}\\x.json."), ("TRAILING_SPACE", "{d}\\x.json "), ("ADS", "{d}\\x.json:s"),
                  ("NUL", "NUL"), ("CON", "CON"), ("NUL_EXT", "{d}\\NUL.json"), ("COM1", "{d}\\com1"),
                  ("LPT9", "{d}\\lpt9.txt"), ("VERBATIM", "\\\\?\\{d}\\x.json"), ("DEVICE_NS", "\\\\.\\NUL"),
                  ("UNC", "\\\\localhost\\c$\\x.json"), ("WILDCARD", "{d}\\a*.json"), ("DRIVEREL", "C:x.json")]
    for tag, tmpl in names:
        res = {}
        for impl in ("rs", "py"):
            with tempfile.TemporaryDirectory() as t:
                d = Path(t)
                (d / "ev.txt").write_text("E", encoding="utf-8")
                res[impl] = gate(impl, d, ["--evidence-artifact", str(d / "ev.txt"), "--json-out", tmpl.format(d=str(d))], child_cmd("ACCEPT"))
                extra = [p.name for p in d.iterdir() if p.name not in ("ev.txt", "in.dxf", "g1_PASS.json")]
                require(not extra, f"FS-03 {tag} {impl}: wrote {extra}")
        assert_gate_parity(f"FS-03 {tag}", res, 13)
        require(res["rs"][1]["violated_rule"] == "JSON_OUT_HOSTILE_PATH", f"FS-03 {tag}: rule")
        passed(f"FS-03_HOSTILE_JSON_OUT_{tag}", "rc=13 nothing written")

    for impl in ("rs", "py"):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            (d / "real").mkdir()
            (d / "ev.txt").write_text("E", encoding="utf-8")
            if not make_link_dir(d / "lnk", d / "real"):
                print(f"[SKIP][FS-04 {impl}] no directory link")
                continue
            rc, rec, _, _ = gate(impl, d, ["--evidence-artifact", str(d / "ev.txt"), "--json-out", str(d / "lnk" / "o.json")], child_cmd("ACCEPT"))
            require(rc == 13 and not (d / "real" / "o.json").exists(), f"FS-04 {impl}: {rc}")
        passed(f"FS-04_LINKED_DIRECTORY_{impl.upper()}", "rc=13")

    if IS_WIN:
        for tag, fn in [("CASE", lambda d: str(d / "EV.TXT")), ("MIXED_SEP", lambda d: str(d).replace("\\", "/") + "\\ev.txt")]:
            res = {}
            for impl in ("rs", "py"):
                with tempfile.TemporaryDirectory() as t:
                    d = Path(t)
                    (d / "ev.txt").write_text("E", encoding="utf-8")
                    res[impl] = gate(impl, d, ["--evidence-artifact", str(d / "ev.txt"), "--json-out", fn(d)], child_cmd("ACCEPT"))
                    require((d / "ev.txt").read_text(encoding="utf-8") == "E", f"FS-05 {tag} {impl}: evidence modified")
            assert_gate_parity(f"FS-05 {tag}", res, 12)
            passed(f"FS-05_ALIAS_{tag}", "rc=12")

    for impl in ("rs", "py"):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            src = d / "in.dxf"
            src.write_bytes(GOOD_DXF)
            os.link(src, d / "rcpt.json")
            rc, rec, _, err = run(geom_cmd(impl, src, "--json-out", d / "rcpt.json"))
            require(src.read_bytes() == GOOD_DXF, f"FS-06 {impl}: input overwritten")
            require(rc == 12 and rec["violated_rule"] == "JSON_OUT_COLLISION" and err.strip(), f"FS-06 {impl}: {rc}")
        passed(f"FS-06_GEOM_HARDLINK_{impl.upper()}", "input intact rc=12")
        for tag, body, exp in [("REJECT", b"0\nSECTION\n", 10),
                               ("OOS", b"0\nSECTION\n2\nHEADER\n9\n$ACADVER\n1\nAC9999\n0\nENDSEC\n0\nEOF\n", 11)]:
            with tempfile.TemporaryDirectory() as t:
                src = Path(t) / "in.dxf"
                src.write_bytes(body)
                rc, rec, _, _ = run(geom_cmd(impl, src, "--json-out", src))
                require(rc == exp and rec["exit_code"] == exp, f"FS-07 {tag} {impl}: {rc}")
                require(src.read_bytes() == body, f"FS-07 {tag} {impl}: input modified")
            passed(f"FS-07_GEOM_COLLISION_KEEPS_{tag}_{impl.upper()}", f"rc={exp}")
        if IS_WIN:
            with tempfile.TemporaryDirectory() as t:
                src = Path(t) / "in.dxf"
                src.write_bytes(GOOD_DXF)
                rc, rec, _, _ = run(geom_cmd(impl, src, "--json-out", str(Path(t) / "o.json:s")))
                require(rc == 13 and rec["violated_rule"] == "GEOM_OUT_HOSTILE_PATH", f"FS-08 {impl}: {rc}")
            passed(f"FS-08_GEOM_HOSTILE_OUT_{impl.upper()}", "rc=13")

    for tag, verdict, exp, rule in [("ACCEPT", "ACCEPT", 12, "JSON_OUT_WRITE_FAILED"), ("REJECT", "REJECT", 10, "REJECT")]:
        res = {}
        for impl in ("rs", "py"):
            with tempfile.TemporaryDirectory() as t:
                d = Path(t)
                (d / "blocker").write_text("file", encoding="utf-8")
                res[impl] = gate(impl, d, ["--json-out", str(d / "blocker" / "sub" / "o.json")], child_cmd(verdict))
                require(res[impl][3].strip() != "", f"FS-09 {tag} {impl}: silent")
        assert_gate_parity(f"FS-09 {tag}", res, exp)
        require(res["rs"][1]["violated_rule"] == rule, f"FS-09 {tag}: rule")
        passed(f"FS-09_RECEIPT_WRITE_FAILURE_{tag}", f"rc={exp}")

    with tempfile.TemporaryDirectory() as t:
        d = Path(t)
        src = d / "in.dxf"
        src.write_bytes(BAD_SYM_DXF)
        real = d / "real"
        real.mkdir()
        outs = []
        if IS_WIN:
            outs += [("CON", "CON", "out"), ("NUL_EXT", str(d / "nul.dxf"), "out"), ("COM3", str(d / "com3"), "out"),
                     ("ADS", str(d / "o.dxf:s"), "out"), ("RCPT_NUL", "NUL", "rcpt"), ("RCPT_LPT1", str(d / "lpt1.json"), "rcpt")]
        if make_link_dir(d / "lnk", real):
            outs += [("LINKED_OUT", str(d / "lnk" / "o.dxf"), "out"), ("LINKED_RCPT", str(d / "lnk" / "r.json"), "rcpt")]
        for tag, target, kind in outs:
            args = [str(RS_BIN), "repair", str(src), "--out", target] if kind == "out" else \
                   [str(RS_BIN), "repair", str(src), "--out", str(d / "good.dxf"), "--receipt", target]
            rc, rec, _, _ = run(args)
            require(rc == 13 and rec["status"] == "SECURITY_VIOLATION", f"FS-10 {tag}: {rc}")
            require(not (d / "good.dxf").exists() and not list(real.iterdir()), f"FS-10 {tag}: wrote output")
            passed(f"FS-10_REPAIR_HOSTILE_{tag}", "rc=13")

    with tempfile.TemporaryDirectory() as t:
        d = Path(t)
        indir, outside = d / "in", d / "outside"
        indir.mkdir()
        outside.mkdir()
        (indir / "ok.dxf").write_bytes(BAD_SYM_DXF)
        (outside / "secret.dxf").write_bytes(BAD_SYM_DXF)
        if make_link_dir(indir / "evil.dxf", outside):
            rc, rec, _, _ = run([str(RS_BIN), "repair-batch", str(indir), "--out-dir", str(d / "out")])
            require(rc == 13 and rec["status"] == "SECURITY_VIOLATION", f"FS-11: {rc}")
            require(not (d / "out").exists(), "FS-11: out_dir created")
            passed("FS-11_BATCH_LINK_ENTRY", "rc=13 nothing written")
        else:
            print("[SKIP][FS-11] no directory link")

    with tempfile.TemporaryDirectory() as t:
        d = Path(t)
        src = d / "in.dxf"
        src.write_bytes(BAD_SYM_DXF)
        rd = d / "rcpt_is_dir"
        rd.mkdir()
        rc, rec, _, err = run([str(RS_BIN), "repair", str(src), "--out", str(d / "o.dxf"), "--receipt", str(rd)])
        require(rc == 12 and rec["status"] == "ERROR" and "receipt" in rec["reason"].lower() and err.strip(), f"FS-12 success: {rc} {rec}")
        nan = d / "nan.dxf"
        nan.write_bytes(BAD_SYM_DXF.replace(b"0\nEOF", b"10\nNAN\n0\nEOF"))
        rc, rec, _, err = run([str(RS_BIN), "repair", str(nan), "--out", str(d / "o2.dxf"), "--receipt", str(rd)])
        require(rc == 10 and rec["receipt_write_error"] and err.strip(), f"FS-12 refusal: {rc}")
        (d / "bin").mkdir()
        (d / "bin" / "a.dxf").write_bytes(BAD_SYM_DXF)
        rc, _, _, err = run([str(RS_BIN), "repair-batch", str(d / "bin"), "--out-dir", str(d / "bout"), "--receipt", str(rd)])
        require(rc == 12 and err.strip(), f"FS-12 batch: {rc}")
        passed("FS-12_REPAIR_RECEIPT_WRITE_FAILURE", "never silent")

        oos = d / "oos.dxf"
        oos.write_bytes(b"0\nSECTION\n2\nHEADER\n9\n$ACADVER\n1\nAC9999\n0\nENDSEC\n0\nEOF\n")
        rc, rec, _, _ = run([str(RS_BIN), "repair", str(oos), "--out", str(d / "o3.dxf")])
        require(rc == 11 and rec["status"].startswith("REFUSED_"), f"FS-13: {rc} {rec['status']}")
        passed("FS-13_REPAIR_OUT_OF_SCOPE_IS_11")

        out, rcpt = d / "c.dxf", d / "c.json"
        results = []

        def worker():
            results.append(run([str(RS_BIN), "repair", str(src), "--out", str(out), "--receipt", str(rcpt)])[0])

        ths = [threading.Thread(target=worker) for _ in range(8)]
        [x.start() for x in ths]
        [x.join() for x in ths]
        require(all(r in (0, 12) for r in results) and 0 in results, f"FS-14: {results}")
        require(run(geom_cmd("rs", out))[0] == 0, "FS-14: output not valid DXF")
        json.loads(rcpt.read_text(encoding="utf-8"))
        require(not [p for p in d.iterdir() if p.name.startswith(".yr_tmp_")], "FS-14: temp leftovers")
        passed("FS-14_CONCURRENT_OUTPUT", f"results={sorted(results)}")


# ----------------------------------------------------------------------------- CLI
def cli_cases():
    usage = [("GEOM_NO_ARGS", "geom", []), ("GEOM_BAD_KIND", "geom", ["x.dxf", "--kind", "bogus"]),
             ("GATE_NO_ARGS", "gate", []),
             ("GATE_BAD_ADAPTER", "gate", ["--gate-id", "g", "--source-skill", "s", "--source-commit", "c", "--adapter", "nope", "--", "x"]),
             ("GATE_BAD_TIMEOUT_TYPE", "gate", ["--gate-id", "g", "--source-skill", "s", "--source-commit", "c", "--timeout", "abc", "--", "x"]),
             ("GATE_UNKNOWN_FLAG", "gate", ["--gate-id", "g", "--source-skill", "s", "--source-commit", "c", "--bogus", "--", "x"])]
    for tag, which, args in usage:
        for impl in ("rs", "py"):
            if impl == "rs":
                cmd = [str(RS_BIN), "geom-precheck" if which == "geom" else "gate", *args]
            else:
                cmd = [PY, str(PY_GEOM if which == "geom" else PY_SIEVE), *args]
            rc, rec, _, err = run(cmd)
            require(rc == 12 and rec and rec["violated_rule"] == "USAGE_ERROR" and rec["exit_code"] == 12 and bound(rec) and err.strip(),
                    f"CLI-01 {tag} {impl}: rc={rc}")
        passed(f"CLI-01_USAGE_ERROR_{tag}", "rc=12 + record (never 2)")
    for cmd, tag in [([str(RS_BIN)], "NO_SUBCOMMAND"), ([str(RS_BIN), "no-such"], "UNKNOWN_SUBCOMMAND"),
                     ([str(RS_BIN), "repair"], "REPAIR_NO_ARGS"), ([str(RS_BIN), "calc"], "CALC_NO_SOLVER")]:
        rc, rec, _, _ = run(cmd)
        require(rc == 12 and rec and rec["violated_rule"] == "USAGE_ERROR", f"CLI-01 {tag}: {rc}")
        passed(f"CLI-01_USAGE_ERROR_{tag}", "rc=12")
    for flag in ("--help", "--version"):
        rc, _, out, _ = run([str(RS_BIN), flag])
        require(rc == 0 and out.strip(), f"CLI-01 {flag}: {rc}")
        passed(f"CLI-01_{flag.strip('-').upper()}_STILL_0")

    for impl in ("rs", "py"):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            (d / "leak.json").write_text('{"k": "%s"}' % LEAK, encoding="utf-8")
            (d / "clean.txt").write_text("clean", encoding="utf-8")
            rc, rec, _, _ = gate(impl, d, ["--evidence-artifact", str(d / "leak.json"), "--json-out", str(d / "o.json")], None)
            require(rc == 13 and LEAK not in json.dumps(rec), f"CLI-02 leak {impl}: {rc}")
            require(json.loads((d / "o.json").read_text(encoding="utf-8"))["exit_code"] == 13, f"CLI-02 {impl}: no receipt")
            rc, rec, _, _ = gate(impl, d, ["--evidence-artifact", str(d / "clean.txt")], None)
            require(rc == 12 and rec["violated_rule"] == "MISSING_CHILD_CMD", f"CLI-02 clean {impl}: {rc}")
        passed(f"CLI-02_NO_CHILD_COMMAND_{impl.upper()}", "leak->13 with receipt, clean->12")

    for tag, extra, child, rule in [("TIMEOUT_0", ["--timeout", "0"], child_cmd("ACCEPT"), "INVALID_TIMEOUT"),
                                    ("TIMEOUT_301", ["--timeout", "301"], child_cmd("ACCEPT"), "INVALID_TIMEOUT"),
                                    ("EMPTY_ARG", [], [PY, ""], "INVALID_CHILD_CMD")]:
        res = {}
        for impl in ("rs", "py"):
            with tempfile.TemporaryDirectory() as t:
                d = Path(t)
                (d / "in.dxf").write_bytes(GOOD_DXF)
                g1p = g1_receipt(d, "g1.json", "PASS", sha(GOOD_DXF))
                base = ["--gate-id", "g", "--source-skill", "s", "--source-commit", "c", "--input-file", str(d / "in.dxf"),
                        "--geom-receipt", g1p, "--human-override-token", "T"]
                cmd = ([str(RS_BIN), "gate"] if impl == "rs" else [PY, str(PY_SIEVE)]) + base + extra + ["--", *child]
                res[impl] = run(cmd)
        assert_gate_parity(f"CLI-03 {tag}", res, 12)
        require(res["rs"][1]["violated_rule"] == rule, f"CLI-03 {tag}: {res['rs'][1]['violated_rule']}")
        passed(f"CLI-03_ENTRY_GUARD_{tag}", rule)
    res = {}
    for impl in ("rs", "py"):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            (d / "in.dxf").write_bytes(GOOD_DXF)
            g1p = g1_receipt(d, "g1.json", "PASS", sha(GOOD_DXF))
            base = ["--gate-id", "  ", "--source-skill", "s", "--source-commit", "c", "--input-file", str(d / "in.dxf"),
                    "--geom-receipt", g1p, "--human-override-token", "T"]
            res[impl] = run(([str(RS_BIN), "gate"] if impl == "rs" else [PY, str(PY_SIEVE)]) + base + ["--", *child_cmd("ACCEPT")])
    assert_gate_parity("CLI-03 BLANK_GATE_ID", res, 12)
    passed("CLI-03_ENTRY_GUARD_BLANK_GATE_ID", "INVALID_ARGUMENT")

    declared = {"ACCEPT": 0, "OUT_OF_SCOPE": 11, "REJECT": 10, "INCONCLUSIVE": 12}
    rank = {13: 4, 11: 3, 10: 2, 12: 1, 0: 0}
    n = 0
    for g1 in ("PASS", "REJECT", "OUT_OF_SCOPE", "ERROR"):
        for decl, leak, missing, collide in itertools.product(declared, (False, True), (False, True), (False, True)):
            if g1 != "PASS" and decl != "ACCEPT":
                continue
            res = {}
            for impl in ("rs", "py"):
                with tempfile.TemporaryDirectory() as t:
                    d = Path(t)
                    ev = d / "ev.json"
                    ev.write_text('{"k": "%s"}' % LEAK if leak else '{"k": 1}', encoding="utf-8")
                    extra = ["--evidence-artifact", str(ev)]
                    if missing:
                        extra += ["--evidence-artifact", str(d / "absent.json")]
                    extra += ["--json-out", str(ev if collide else d / "o.json")]
                    res[impl] = gate(impl, d, extra, child_cmd(decl), g1=g1)
            base_rc = declared[decl] if g1 == "PASS" else {"REJECT": 10, "OUT_OF_SCOPE": 11, "ERROR": 12}[g1]
            f12 = 12 if ((missing and g1 == "PASS") or (collide and base_rc == 0)) else 0
            exp = 13 if leak else max((base_rc, f12), key=lambda c: rank[c])
            assert_gate_parity(f"CLI-04 g1={g1} decl={decl} leak={leak} missing={missing} collide={collide}", res, exp)
            n += 1
    passed("CLI-04_EXIT_PRECEDENCE_MATRIX", f"{n} combinations Rust==Python==oracle")

    for tag, child, extra, exp, rule in [
        ("TIMEOUT_OOS", child_cmd("OUT_OF_SCOPE", sleep=4), ["--timeout", "1"], 12, "SUBPROCESS_TIMEOUT"),
        ("TIMEOUT_ACCEPT", child_cmd("ACCEPT", sleep=4), ["--timeout", "1"], 12, "SUBPROCESS_TIMEOUT"),
        ("OVERSIZE_STDOUT", child_cmd(None, big=20 * 1024 * 1024), [], 12, "CHILD_OUTPUT_TOO_LARGE")]:
        res = gate_both(lambda d: [], child, timeout=1 if extra else 20)
        assert_gate_parity(f"CLI-05 {tag}", res, exp)
        require(res["rs"][1]["violated_rule"] == rule, f"CLI-05 {tag}: {res['rs'][1]['violated_rule']}")
        passed(f"CLI-05_{tag}", rule)

    for tag, token, pre, rule in [("NO_TOKEN", False, False, "PRAVDA_V04_UNPROMOTED_HOLD"),
                                  ("SELF_DECLARED_V05", True, True, "PRAVDA_V05_NOT_PROMOTED_HOLD")]:
        def ex(d, pre=pre):
            if pre:
                (d / "g2.json").write_text('{"status": "PASS"}', encoding="utf-8")
                return ["--pre-gate-receipt", str(d / "g2.json")]
            return []
        res = gate_both(ex, child_cmd("ACCEPT"), token=token)
        assert_gate_parity(f"CLI-06 {tag}", res, 12)
        require(res["rs"][1]["violated_rule"] == rule, f"CLI-06 {tag}")
        passed(f"CLI-06_GATE2_{tag}", rule)
    res = {}
    for impl in ("rs", "py"):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            (d / "in.dxf").write_bytes(GOOD_DXF)
            g1p = g1_receipt(d, "g1.json", "PASS", sha(GOOD_DXF))
            (d / "in.dxf").write_bytes(GOOD_DXF + b"0\n")
            res[impl] = run(([str(RS_BIN), "gate"] if impl == "rs" else [PY, str(PY_SIEVE)]) + [
                "--gate-id", "g", "--source-skill", "s", "--source-commit", "c", "--input-file", str(d / "in.dxf"),
                "--geom-receipt", g1p, "--human-override-token", "T", "--", *child_cmd("ACCEPT")])
    assert_gate_parity("CLI-06 TOCTOU", res, 13)
    passed("CLI-06_TOCTOU_13")

    # CLI-07 duplicate single-value flags are a usage error in BOTH implementations (exit 12, record);
    # only --evidence-artifact / --forbidden-key / --parent-receipt may repeat. Abbreviations are refused.
    with tempfile.TemporaryDirectory() as t:
        d = Path(t)
        (d / "in.dxf").write_bytes(GOOD_DXF)
        g1p = g1_receipt(d, "g1.json", "PASS", sha(GOOD_DXF))
        (d / "o.json").write_text("{}", encoding="utf-8")
        (d / "p.json").write_text('{"verdict": "ACCEPT", "exit_code": 0}', encoding="utf-8")
        gbase = {"--gate-id": "g", "--source-skill": "s", "--source-commit": "c", "--adapter": "generic_json",
                 "--timeout": "20", "--geom-receipt": g1p, "--input-file": str(d / "in.dxf"),
                 "--pre-gate-receipt": str(d / "p.json"), "--human-override-token": "T", "--json-out": str(d / "o.json")}
        for flag, val in gbase.items():
            for impl in ("rs", "py"):
                args = []
                for k, v in gbase.items():
                    args += [k, v]
                args += [flag, val, "--", *child_cmd("ACCEPT")]
                cmd = ([str(RS_BIN), "gate"] if impl == "rs" else [PY, str(PY_SIEVE)]) + args
                rc, rec, _, err = run(cmd)
                require(rc == 12 and rec and rec["violated_rule"] == "USAGE_ERROR" and err.strip(), f"CLI-07 gate dup {flag} {impl}: rc={rc}")
            passed(f"CLI-07_DUPLICATE_FLAG_GATE{flag.upper().replace('-', '_')}", "rc=12 Rust==Python")
        for flag in ("--evidence-artifact", "--forbidden-key", "--parent-receipt"):
            val = {"--evidence-artifact": str(d / "p.json"), "--forbidden-key": "k", "--parent-receipt": str(d / "p.json")}[flag]
            res = {}
            for impl in ("rs", "py"):
                args = []
                for k, v in gbase.items():
                    if k not in ("--json-out", "--pre-gate-receipt"):
                        args += [k, v]
                args += [flag, val, flag, val, "--", *child_cmd("ACCEPT")]
                cmd = ([str(RS_BIN), "gate"] if impl == "rs" else [PY, str(PY_SIEVE)]) + args
                res[impl] = run(cmd)
            require(res["rs"][0] == res["py"][0] and res["rs"][1]["violated_rule"] != "USAGE_ERROR", f"CLI-07 repeatable {flag}: {res['rs'][0]} {res['py'][0]}")
            passed(f"CLI-07_REPEATABLE_FLAG_OK{flag.upper().replace('-', '_')}", f"rc={res['rs'][0]} Rust==Python")
        for abbr in ("--gate", "--json", "--time"):
            for impl in ("rs", "py"):
                args = []
                for k, v in gbase.items():
                    args += [k, v]
                args += [abbr, "x", "--", *child_cmd("ACCEPT")]
                cmd = ([str(RS_BIN), "gate"] if impl == "rs" else [PY, str(PY_SIEVE)]) + args
                rc, rec, _, _ = run(cmd)
                require(rc == 12 and rec["violated_rule"] == "USAGE_ERROR", f"CLI-07 abbreviation {abbr} {impl}: rc={rc}")
            passed(f"CLI-07_ABBREVIATION_REFUSED{abbr.upper().replace('-', '_')}", "rc=12 Rust==Python")
        for flag, val in (("--kind", "text"), ("--json-out", str(d / "g.json"))):
            for impl in ("rs", "py"):
                rc, rec, _, _ = run(geom_cmd(impl, d / "in.dxf", flag, val, flag, val))
                require(rc == 12 and rec["violated_rule"] == "USAGE_ERROR", f"CLI-07 geom dup {flag} {impl}: rc={rc}")
            passed(f"CLI-07_DUPLICATE_FLAG_GEOM{flag.upper().replace('-', '_')}", "rc=12 Rust==Python")
        for sub, flags in (("repair", ("--out", "--receipt")), ("repair-batch", ("--out-dir", "--receipt"))):
            for flag in flags:
                a = {"--out": str(d / "x.dxf"), "--out-dir": str(d / "xo"), "--receipt": str(d / "x.json")}
                cmd = [str(RS_BIN), sub, str(d / "in.dxf"), flag, a[flag], flag, a[flag]]
                if flag == "--receipt":
                    cmd += ["--out" if sub == "repair" else "--out-dir", a["--out" if sub == "repair" else "--out-dir"]]
                rc, rec, _, _ = run(cmd)
                require(rc == 12 and rec["violated_rule"] == "USAGE_ERROR", f"CLI-07 {sub} dup {flag}: rc={rc}")
                passed(f"CLI-07_DUPLICATE_FLAG_{sub.upper().replace('-', '_')}{flag.upper().replace('-', '_')}", "rc=12")


# ----------------------------------------------------------------------------- PAR
def geom_view(d: dict, reasons=True) -> dict:
    keys = ("geom_precheck_status", "verdict", "exit_code", "violated_rule", "retryable", "gate_stage", "input_kind", "input_sha256")
    v = {k: d.get(k) for k in keys}
    v["checks"] = d["checks"]
    v["dxf_profile"] = d.get("dxf_profile")
    if reasons:
        v["reasons"] = d["reasons"]
    return v


def geom_parity(tag, body, name, exp_rc, reasons=True):
    with tempfile.TemporaryDirectory() as t:
        p = Path(t) / name
        p.write_bytes(body)
        rr, rp = run(geom_cmd("rs", p)), run(geom_cmd("py", p))
    require(rr[1] is not None and rp[1] is not None, f"{tag}: missing JSON {rr[3][:150]} {rp[3][:150]}")
    require(rr[0] == exp_rc and rp[0] == exp_rc,
            f"{tag}: expected {exp_rc}, rs={rr[0]} py={rp[0]} rs_reasons={rr[1]['reasons']} py_reasons={rp[1]['reasons']}")
    require(geom_view(rr[1], reasons) == geom_view(rp[1], reasons), f"{tag}: Rust/Python mismatch\n rs={geom_view(rr[1], reasons)}\n py={geom_view(rp[1], reasons)}")
    return rr[1]


def parity_cases():
    nest = lambda n: ("[" * n + "]" * n).encode() + b"\n"
    for tag, body, exp in [
        ("JSON_DEPTH_64_OK", nest(64), 0), ("JSON_DEPTH_65_OK", nest(65), 0), ("JSON_DEPTH_66_REJECT", nest(66), 10),
        ("JSON_LONE_SURROGATE", b'{"a": "\\ud800"}\n', 10), ("JSON_VALID_PAIR", b'{"a": "\\ud83d\\ude00"}\n', 0),
        ("JSON_DUP_KEY", b'{"a": 1, "a": 2}\n', 10), ("JSON_NAN", b'{"a": NaN}\n', 10), ("JSON_1E999", b'{"a": 1e999}\n', 10),
        ("JSON_BIGINT_OK", b'{"a": 123456789012345678901234567890}\n', 0), ("JSON_BOM", b'\xef\xbb\xbf{"a": 1}\n', 10),
        ("JSON_TRAILING", b'{"a": 1} x\n', 10), ("JSON_LEADING_ZERO", b'{"a": 01}\n', 10), ("JSON_CTRL", b'{"a": "\x01"}\n', 10)]:
        geom_parity(f"PAR-01 {tag}", body, "x.json", exp, reasons=False)
        passed(f"PAR-01_{tag}", f"rc={exp}")
    geom_parity("PAR-02 STEP_OK", b"ISO-10303-21;\nSI_UNIT MANIFOLD_SOLID_BREP\nEND-ISO-10303-21;\n", "x.step", 0)
    geom_parity("PAR-02 STEP_LONG_S", b"ISO-10303-21;\n\xc5\xbfI_UNIT MANIFOLD_SOLID_BREP\nEND-ISO-10303-21;\n", "x.step", 10)
    passed("PAR-02_STEP_ASCII_CASE_FOLDING")
    for tag, body, name, exp in [
        ("STL_ASCII", b"solid x\nfacet normal 0 0 0\nendsolid x\n", "x.stl", 0),
        ("STL_LEADING_FF", b"\x0csolid x\nfacet normal 0 0 0\nendsolid x\n", "x.stl", 10),
        ("TEXT_NUL", b"a\x00b\n", "x.txt", 10), ("TEXT_OVERLONG_C0_80", b"a\xc0\x80b\n", "x.txt", 10),
        ("TEXT_OVERLONG_E0_80_80", b"a\xe0\x80\x80b\n", "x.txt", 10), ("TEXT_SURROGATE", b"a\xed\xa0\x80b\n", "x.txt", 10),
        ("TEXT_ABOVE_10FFFF", b"a\xf4\x90\x80\x80b\n", "x.txt", 10), ("TEXT_OK_JA", "鉄筋\n".encode(), "x.txt", 0),
        ("JWW_SIG", b"JwwData.rest", "x.jww", 0), ("JWW_BAD", b"JwwXata.rest", "x.jww", 10), ("EMPTY", b"", "x.txt", 10)]:
        geom_parity(f"PAR-03 {tag}", body, name, exp, reasons=False)
        passed(f"PAR-03_{tag}", f"rc={exp}")
    for impl in ("rs", "py"):
        with tempfile.TemporaryDirectory() as t:
            p = Path(t) / "x.txt"
            p.write_text("hello\n", encoding="utf-8")
            rc, rec, _, _ = run(geom_cmd(impl, p, "--kind", "bogus"))
            require(rc == 12 and rec["violated_rule"] == "USAGE_ERROR", f"PAR-03 BOGUS_KIND {impl}: {rc}")
    passed("PAR-03_UNKNOWN_KIND_IS_USAGE_ERROR")

    vb = '"validity_bounds_checked": true'
    for tag, adapter, payload, exp in [
        ("CAD_N_SOLIDS_U64", "cadsmith-text-to-cad", '{%s, "is_valid": true, "n_solids": 9223372036854775808, "hard_fail": false, "passed": true, "verdict": "ACCEPT"}' % vb, 0),
        ("CAD_N_SOLIDS_FLOAT", "cadsmith-text-to-cad", '{%s, "is_valid": true, "n_solids": 1.0, "hard_fail": false, "passed": true, "verdict": "ACCEPT"}' % vb, 10),
        ("CALC_MS_NEG", "engineering-calc-report", '{%s, "ms": -0.5, "status": "PASS"}' % vb, 10),
        ("STATUS_LONG_S", "generic_json", '{%s, "verdict": "pa\\u017f\\u017f"}' % vb, 10),
        ("STATUS_PADDED", "generic_json", '{%s, "verdict": " accept\\t"}' % vb, 0),
        ("DEPTH_65_VALUE", "generic_json", '{%s, "verdict": "ACCEPT", "x": %s}' % (vb, "[" * 65 + "]" * 65), 12),
        ("DEPTH_60_VALUE", "generic_json", '{%s, "verdict": "ACCEPT", "x": %s}' % (vb, "[" * 60 + "]" * 60), 0),
        ("DEGRADED_TRUE", "generic_json", '{%s, "verdict": "ACCEPT", "degraded_mode": true}' % vb, 12)]:
        res = gate_both(lambda d: ["--adapter", adapter], [PY, "-c", "import sys;sys.stdout.write(sys.argv[1])", payload])
        assert_gate_parity(f"PAR-04 {tag}", res, exp)
        passed(f"PAR-04_GATE_PAYLOAD_{tag}", f"rc={exp}")

    for tag, parent, exp in [("OK", '{"verdict": "ACCEPT", "exit_code": 0}', 0), ("VERDICT_INT", '{"verdict": 5}', 12),
                             ("EXIT_STR", '{"exit_code": "0"}', 12), ("EXIT_FLOAT", '{"exit_code": 0.0}', 12),
                             ("EXIT_FALSE", '{"exit_code": false}', 12), ("VERDICT_LONG_S", '{"verdict": "pa\\u017f\\u017f"}', 12),
                             ("TAINT_TRUE", '{"synthetic": true}', 12), ("NOT_OBJECT", "[1]", 12), ("INVALID_UTF8", None, 12)]:
        def ex(d, parent=parent):
            (d / "parent.json").write_bytes(b'{"verdict": "\xff"}' if parent is None else parent.encode())
            return ["--parent-receipt", str(d / "parent.json")]
        res = gate_both(ex, child_cmd("ACCEPT"))
        assert_gate_parity(f"PAR-05 {tag}", res, exp)
        passed(f"PAR-05_PARENT_TAINT_{tag}", f"rc={exp}")

    pre = ('{"schema": "yamrail.geom_precheck.v1", "geom_precheck_status": "PASS", "input_sha256": "%s"' % sha(GOOD_DXF)).encode()
    for tag, body in [("INVALID_UTF8", pre + b', "note": "\xff"}'), ("WRONG_SCHEMA", b'{"schema": "x"}'),
                      ("DUP_KEY", b'{"schema": "yamrail.geom_precheck.v1", "schema": "yamrail.geom_precheck.v1"}'),
                      ("DEPTH_66", pre + b', "x": ' + b"[" * 66 + b"]" * 66 + b"}")]:
        res = {}
        for impl in ("rs", "py"):
            with tempfile.TemporaryDirectory() as t:
                d = Path(t)
                (d / "in.dxf").write_bytes(GOOD_DXF)
                (d / "g1.json").write_bytes(body)
                res[impl] = run(([str(RS_BIN), "gate"] if impl == "rs" else [PY, str(PY_SIEVE)]) + [
                    "--gate-id", "g", "--source-skill", "s", "--source-commit", "c", "--input-file", str(d / "in.dxf"),
                    "--geom-receipt", str(d / "g1.json"), "--human-override-token", "T", "--", *child_cmd("ACCEPT")])
        assert_gate_parity(f"PAR-06 {tag}", res, 12)
        require(res["rs"][1]["violated_rule"] == "INVALID_GATE_1_SCHEMA", f"PAR-06 {tag}: rule")
        passed(f"PAR-06_GATE1_RECEIPT_{tag}", "INVALID_GATE_1_SCHEMA")


# ----------------------------------------------------------------------------- CS
def dxf(ver, header_extra=b"", body=b"", cp=None):
    h = b"0\nSECTION\n2\nHEADER\n9\n$ACADVER\n1\n" + ver.encode() + b"\n"
    if cp is not None:
        h += b"9\n$DWGCODEPAGE\n3\n" + cp + b"\n"
    h += header_extra + b"0\nENDSEC\n"
    b = b"0\nSECTION\n2\nENTITIES\n" + body + b"0\nENDSEC\n" if body else b""
    return h + b + b"0\nEOF\n"


def with_block(d: bytes, name: bytes) -> bytes:
    return d.replace(b"0\nEOF\n", b"0\nSECTION\n2\nBLOCKS\n0\nBLOCK\n2\n" + name + b"\n0\nENDBLK\n0\nENDSEC\n0\nEOF\n")


def charset_cases():
    jp = "表ポミソ能".encode("cp932")
    text = lambda p: b"0\nTEXT\n1\n" + p + b"\n"
    c932 = b"ANSI_932"
    cases = [
        ("CP932_VALID_JP", dxf("AC1009", cp=c932, body=text(jp)), 0),
        ("CP932_SINGLE_A0", dxf("AC1009", cp=c932, body=text(b"a\xa0b")), 10),
        ("CP932_SINGLE_FD", dxf("AC1009", cp=c932, body=text(b"a\xfdb")), 10),
        ("CP932_SINGLE_FF", dxf("AC1009", cp=c932, body=text(b"a\xffb")), 10),
        ("CP932_SINGLE_80", dxf("AC1009", cp=c932, body=text(b"a\x80b")), 10),
        ("CP932_ORPHAN_LEAD_AT_EOL", dxf("AC1009", cp=c932, body=text(b"a\x81")), 10),
        ("CP932_LEAD_BAD_TRAIL", dxf("AC1009", cp=c932, body=text(b"a\x81\x20")), 10),
        ("CP932_LEAD_TRAIL_7F", dxf("AC1009", cp=c932, body=text(b"a\x81\x7f")), 10),
        ("CP932_NUL", dxf("AC1009", cp=c932, body=text(b"a\x00b")), 10),
        ("ABSENT_CP_TEXT_NOT_CHECKED", dxf("AC1009", body=text(b"a\x81\x20")), 0),
        ("ABSENT_CP_SYMBOL_A0", with_block(dxf("AC1009"), b"B\xa0X"), 10),
        ("ABSENT_CP_SYMBOL_JP", with_block(dxf("AC1009"), jp), 0),
        ("EMPTY_CP_IS_ABSENT", dxf("AC1009", cp=b"", body=text(b"a\x81\x20")), 0),
        ("CP_LOWERCASE", dxf("AC1009", cp=b"ansi_932", body=text(b"a\x81\x20")), 10),
        ("CP_PADDED", dxf("AC1009", cp=b"  ANSI_932 ", body=text(b"a\x81\x20")), 10),
        ("CP_SJIS", dxf("AC1009", cp=b"SJIS", body=text(jp)), 0),
        ("CP_SHIFT_JIS", dxf("AC1009", cp=b"SHIFT_JIS", body=text(jp)), 0),
        ("CP_DOS932", dxf("AC1009", cp=b"DOS932", body=text(jp)), 0),
        ("CP_ANSI_9320_UNRECOGNIZED", dxf("AC1009", cp=b"ANSI_9320", body=text(b"x")), 10),
        ("CP_BARE_932_UNRECOGNIZED", dxf("AC1009", cp=b"932", body=text(b"x")), 10),
        ("CP_XSHIFTX_UNRECOGNIZED", dxf("AC1009", cp=b"XSHIFTX", body=text(b"x")), 10),
        ("CP_FULLWIDTH_NON_ASCII", dxf("AC1009", cp="ＡＮＳＩ＿９３２".encode(), body=text(b"x")), 10),
        ("CP_ANSI_1252", dxf("AC1009", cp=b"ANSI_1252", body=text(b"caf\xe9")), 0),
        ("CP_DUPLICATE_CONFLICT", dxf("AC1009", header_extra=b"9\n$DWGCODEPAGE\n3\nANSI_1252\n", cp=c932, body=text(b"x")), 10),
        ("CP_DUPLICATE_SAME", dxf("AC1009", header_extra=b"9\n$DWGCODEPAGE\n3\nANSI_932\n", cp=c932, body=text(b"x")), 10),
        ("P2_CP_DECOY_IGNORED", dxf("AC1021", cp=c932, body=text("鉄筋".encode())), 0),
        ("P2_CP932_BYTES", dxf("AC1021", cp=c932, body=text(jp)), 10),
        ("P2_OVERLONG_C0_80", dxf("AC1021", body=text(b"a\xc0\x80b")), 10),
        ("P2_OVERLONG_E0_80_80", dxf("AC1021", body=text(b"a\xe0\x80\x80b")), 10),
        ("P2_OVERLONG_F0_80_80_80", dxf("AC1021", body=text(b"a\xf0\x80\x80\x80b")), 10),
        ("P2_SURROGATE", dxf("AC1021", body=text(b"a\xed\xa0\x80b")), 10),
        ("P2_ABOVE_10FFFF", dxf("AC1021", body=text(b"a\xf4\x90\x80\x80b")), 10),
        ("P2_TRUNCATED_SEQ", dxf("AC1021", body=text(b"a\xe3\x81")), 10),
        ("P2_NUL", dxf("AC1021", body=text(b"a\x00b")), 10),
        ("P2_BOM_OK", b"\xef\xbb\xbf" + dxf("AC1021", body=text(b"a")), 0),
        ("P1_UTF8_JP_MISENCODED", dxf("AC1009", cp=c932, body=text("日本語".encode())), 10),
        ("P0_HIGH_BYTE", dxf("AC1006", body=text(b"a\x80")), 10),
        ("UTF16_BOM", b"\xff\xfe" + dxf("AC1021"), 10),
        ("GROUPCODE_I32_OVERFLOW", dxf("AC1021", body=b"99999999999\nx\n"), 10),
        ("GROUPCODE_FULLWIDTH", dxf("AC1021", body="０\nTEXT\n".encode()), 10),
        ("GROUPCODE_EMPTY", dxf("AC1021", body=b"\nTEXT\n"), 10),
        ("COORD_1E999", dxf("AC1021", body=b"0\nLINE\n10\n1E999\n"), 10),
        ("COORD_MSVC_IND", dxf("AC1021", body=b"0\nLINE\n10\n1.#IND\n"), 10),
        ("COORD_HUGE_DIGITS", dxf("AC1021", body=b"0\nLINE\n10\n" + b"9" * 400 + b"\n"), 10),
        ("ODD_LINES", dxf("AC1021")[:-4] + b"0", 10),
        ("EOF_MISSING", dxf("AC1021")[:-6], 10),
    ]
    for tag, body, exp in cases:
        geom_parity(f"CS {tag}", body, "x.dxf", exp)
        passed(f"CS_{tag}", f"rc={exp} Rust==Python")

    rr = geom_parity("CS ADVISORY_ABSENT", dxf("AC1009", body=text(b"x")), "x.dxf", 0)
    require(any("$DWGCODEPAGE absent" in a for a in rr["dxf_profile"]["advisories"]), "CS: absent advisory missing")
    rr = geom_parity("CS ADVISORY_DECLARED", dxf("AC1009", cp=c932, body=text(b"x")), "x.dxf", 0)
    require(not any("$DWGCODEPAGE absent" in a for a in rr["dxf_profile"]["advisories"]), "CS: advisory on declared page")
    passed("CS_DWGCODEPAGE_ABSENT_ADVISORY")

    for label, cp in (("CP932", c932), ("CP1252", b"ANSI_1252")):
        mism = 0
        for b in range(0x80, 0x100):
            body = with_block(dxf("AC1018", cp=cp), b"B" + bytes([b]))
            with tempfile.TemporaryDirectory() as t:
                p = Path(t) / "x.dxf"
                p.write_bytes(body)
                rr, rp = run(geom_cmd("rs", p)), run(geom_cmd("py", p))
            if rr[0] != rp[0] or geom_view(rr[1]) != geom_view(rp[1]):
                mism += 1
        require(mism == 0, f"CS-SYM {label}: {mism} single-byte symbol decisions differ")
        passed(f"CS_SYMBOL_SINGLE_BYTE_PARITY_{label}", "128 bytes identical")


# ----------------------------------------------------------------------------- RES
def resource_cases():
    with tempfile.TemporaryDirectory() as t:
        d = Path(t)
        targets = [("DIRECTORY", str(d))]
        if IS_WIN:
            targets += [("CON", "CON"), ("NUL", "NUL"), ("AUX", "AUX")]
        for tag, target in targets:
            for impl in ("rs", "py"):
                t0 = time.monotonic()
                rc, rec, _, _ = run(geom_cmd(impl, target), timeout=20)
                require(rc == 12 and rec["violated_rule"] == "INPUT_UNREADABLE" and time.monotonic() - t0 < 15, f"RES-01 {tag} {impl}: {rc}")
            passed(f"RES-01_NON_REGULAR_INPUT_{tag}", "rc=12 immediately")

    with tempfile.TemporaryDirectory() as t:
        big = Path(t) / "big.dxf"
        with open(big, "wb") as f:
            f.truncate((1 << 30) + 1)
        for impl in ("rs", "py"):
            rc, rec, _, _ = run(geom_cmd(impl, big), timeout=30)
            require(rc == 12 and "limit" in rec["reasons"][0], f"RES-02 {impl}: {rc} {rec and rec['reasons']}")
        rc, _, _, _ = run([str(RS_BIN), "repair", str(big), "--out", str(Path(t) / "o.dxf")], timeout=30)
        require(rc == 12, f"RES-02 repair: {rc}")
        passed("RES-02_OVERSIZE_INPUT_REFUSED", "rc=12")

    n = 300_000
    cases = {
        "MANY_SECTIONS": dxf("AC1021")[:-6] + b"0\nSECTION\n2\nTABLES\n" * n + b"0\nEOF\n",
        "MANY_TABLES": b"0\nSECTION\n2\nHEADER\n9\n$ACADVER\n1\nAC1021\n0\nENDSEC\n0\nSECTION\n2\nTABLES\n" + b"0\nTABLE\n2\nLAYER\n" * n + b"0\nENDSEC\n0\nEOF\n",
        "HUGE_LINE": dxf("AC1021", body=b"0\nTEXT\n1\n" + b"a" * (64 << 20) + b"\n"),
        "MANY_PAIRS": dxf("AC1021", body=b"0\nLINE\n10\n1.0\n20\n2.0\n" * n),
        "INSERT_CYCLE": dxf("AC1021").replace(b"0\nEOF\n", b"0\nSECTION\n2\nBLOCKS\n0\nBLOCK\n2\nA\n0\nINSERT\n2\nB\n0\nENDBLK\n0\nBLOCK\n2\nB\n0\nINSERT\n2\nA\n0\nENDBLK\n0\nENDSEC\n0\nEOF\n"),
    }
    for tag, body in cases.items():
        with tempfile.TemporaryDirectory() as t:
            p = Path(t) / "x.dxf"
            p.write_bytes(body)
            outs = {}
            for impl in ("rs", "py"):
                t0 = time.monotonic()
                outs[impl] = run(geom_cmd(impl, p), timeout=120)
                require(outs[impl][0] in (0, 10) and outs[impl][1] is not None, f"RES-03 {tag} {impl}: rc={outs[impl][0]}")
                require(time.monotonic() - t0 < 100, f"RES-03 {tag} {impl}: too slow")
            require(geom_view(outs["rs"][1]) == geom_view(outs["py"][1]), f"RES-03 {tag}: parity")
        passed(f"RES-03_HOSTILE_STRUCTURE_{tag}", f"bounded, Rust==Python, rc={outs['rs'][0]}")

    count = 60_000
    blocks = b"".join(b"0\nBLOCK\n2\nA<%d\n0\nENDBLK\n" % i for i in range(count))
    inserts = b"".join(b"0\nINSERT\n2\nA<%d\n" % i for i in range(0, count, 7))
    body = (b"0\nSECTION\n2\nHEADER\n9\n$ACADVER\n1\nAC1015\n9\n$DWGCODEPAGE\n3\nANSI_932\n0\nENDSEC\n0\nSECTION\n2\nBLOCKS\n" + blocks +
            b"0\nENDSEC\n0\nSECTION\n2\nENTITIES\n" + inserts + b"0\nENDSEC\n0\nEOF\n")
    with tempfile.TemporaryDirectory() as t:
        d = Path(t)
        (d / "in.dxf").write_bytes(body)
        t0 = time.monotonic()
        rc, rec, _, _ = run([str(RS_BIN), "repair", str(d / "in.dxf"), "--out", str(d / "o.dxf")], timeout=180)
        require(rc == 0 and rec["repaired_symbol_count"] == count, f"RES-04: rc={rc} {rec and rec.get('status')}")
        require(time.monotonic() - t0 < 120, "RES-04: too slow")
        require(run(geom_cmd("rs", d / "o.dxf"), timeout=120)[0] == 0, "RES-04: repaired output rejected")
        passed("RES-04_REPAIR_MANY_BLOCKS", f"{count} blocks in {time.monotonic() - t0:.1f}s")


# ----------------------------------------------------------------------------- AUD (independent audit findings)
def audit_cases():
    # AUD-01 --timeout forms and the mandatory '--' separator behave identically in both implementations
    with tempfile.TemporaryDirectory() as t:
        d = Path(t)
        (d / "in.dxf").write_bytes(GOOD_DXF)
        g1p = g1_receipt(d, "g1.json", "PASS", sha(GOOD_DXF))
        base = ["--gate-id", "g", "--source-skill", "s", "--source-commit", "c", "--input-file", str(d / "in.dxf"),
                "--geom-receipt", g1p, "--human-override-token", "T"]
        forms = [(" 5", "USAGE_ERROR"), ("1_0", "USAGE_ERROR"), ("٥", "USAGE_ERROR"), ("5.0", "USAGE_ERROR"), ("", "USAGE_ERROR"),
                 ("99999999999999999999", "USAGE_ERROR"), ("-1", "INVALID_TIMEOUT"), ("0", "INVALID_TIMEOUT"),
                 ("+5", None), ("05", None)]
        for val, rule in forms:
            res = {}
            for impl in ("rs", "py"):
                cmd = ([str(RS_BIN), "gate"] if impl == "rs" else [PY, str(PY_SIEVE)]) + base + ["--timeout", val, "--", *child_cmd("ACCEPT")]
                res[impl] = run(cmd)
            (rc_r, d_r, _, _), (rc_p, d_p, _, _) = res["rs"], res["py"]
            require(d_r and d_p and rc_r == rc_p and d_r["violated_rule"] == d_p["violated_rule"],
                    f"AUD-01 timeout {val!r}: rs={rc_r}/{d_r and d_r['violated_rule']} py={rc_p}/{d_p and d_p['violated_rule']}")
            if rule is not None:
                require(d_r["violated_rule"] == rule, f"AUD-01 timeout {val!r}: {d_r['violated_rule']} != {rule}")
            else:
                require(rc_r == 0, f"AUD-01 timeout {val!r}: rc={rc_r}")
            passed("AUD-01_TIMEOUT_FORM", f"{val!r} -> rc={rc_r} {d_r['violated_rule']}")
        res = {}
        for impl in ("rs", "py"):
            cmd = ([str(RS_BIN), "gate"] if impl == "rs" else [PY, str(PY_SIEVE)]) + base + child_cmd("ACCEPT")
            res[impl] = run(cmd)
        require(res["rs"][0] == res["py"][0] == 12 and res["rs"][1]["violated_rule"] == res["py"][1]["violated_rule"] == "USAGE_ERROR",
                f"AUD-01 missing '--': rs={res['rs'][0]} py={res['py'][0]}")
        passed("AUD-01_CHILD_WITHOUT_SEPARATOR_IS_USAGE_ERROR")

    # AUD-02 geom-precheck: an unreadable input does not bypass the --json-out guards or hide a hostile path
    for impl in ("rs", "py"):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            rc, rec, _, _ = run(geom_cmd(impl, d / "nonexist.dxf", "--json-out", str(d / "x" / ".." / "r.json")))
            require(rc == 13 and rec["violated_rule"] == "GEOM_OUT_HOSTILE_PATH", f"AUD-02 hostile {impl}: rc={rc}")
            rc, rec, _, _ = run(geom_cmd(impl, d / "nonexist.dxf", "--json-out", str(d / "r.json")))
            require(rc == 12 and rec["violated_rule"] == "INPUT_UNREADABLE", f"AUD-02 receipt {impl}: rc={rc}")
            written = json.loads((d / "r.json").read_text(encoding="utf-8"))
            require(written["violated_rule"] == "INPUT_UNREADABLE" and written["exit_code"] == 12, f"AUD-02 {impl}: receipt content")
        passed(f"AUD-02_GEOM_UNREADABLE_INPUT_JSON_OUT_{impl.upper()}", "13 for hostile path, receipt written otherwise")

    # AUD-03 worker-run: path checks (13) outrank a missing worker command (12)
    with tempfile.TemporaryDirectory() as t:
        d = Path(t)
        (d / "in.txt").write_text("x", encoding="utf-8")
        rc, rec, _, _ = run([str(RS_BIN), "worker-run", "--skill", "s", "--input", str(d / "in.txt"),
                             "--output-json", str(d / "a" / ".." / "o.json")])
        require(rc == 13 and rec["status"] == "SECURITY_VIOLATION", f"AUD-03 hostile + no command: rc={rc}")
        rc, rec, _, _ = run([str(RS_BIN), "worker-run", "--skill", "s", "--input", str(d / "in.txt"),
                             "--output-json", str(d / "o.json")])
        require(rc == 12, f"AUD-03 no command: rc={rc}")
        passed("AUD-03_WORKER_PRECEDENCE")

    # AUD-04 STEP / STL / JSON-cap reason texts and verdicts are identical
    stl_bad = b"\x00" * 90
    step_nosolid = b"ISO-10303-21;\nSI_UNIT\nEND-ISO-10303-21;\n"
    geom_parity("AUD-04 STEP_NO_SOLID", step_nosolid, "x.step", 10)
    geom_parity("AUD-04 STL_BAD_SIZE", stl_bad, "x.stl", 10)
    geom_parity("AUD-04 STL_SHORT", b"\x00" * 10, "x.stl", 10)
    passed("AUD-04_STEP_STL_REASON_PARITY")
    big_json = b"[" + b"0," * (8 << 20) + b"0]\n"  # about 16 MiB + 3 bytes
    require(len(big_json) > 16 << 20, "AUD-05 setup")
    rr = geom_parity("AUD-05 JSON_OVER_CAP", big_json, "x.json", 10)
    require(any("byte limit" in r for r in rr["reasons"]), "AUD-05: cap reason missing")
    with tempfile.TemporaryDirectory() as t:
        p = Path(t) / "big.json"
        p.write_bytes(big_json)
        rc, rec, _, _ = run([str(RS_BIN), "calc", "margin-check", str(p)])
        require(rc in (10, 12) and rec is not None and "limit" in json.dumps(rec), f"AUD-05 calc: rc={rc}")
    passed("AUD-05_JSON_CAP_GEOM_AND_CALC", "16 MiB cap refused in geom-precheck (parity) and calc")

    # AUD-06 (second audit) Python and Rust parse argument VALUES identically
    with tempfile.TemporaryDirectory() as t:
        d = Path(t)
        (d / "in.dxf").write_bytes(GOOD_DXF)
        g1p = g1_receipt(d, "g1.json", "PASS", sha(GOOD_DXF))
        (d / "p.json").write_text('{"verdict": "ACCEPT", "exit_code": 0}', encoding="utf-8")

        def gate_args(**over):
            a = {"--gate-id": "g", "--source-skill": "s", "--source-commit": "c", "--input-file": str(d / "in.dxf"),
                 "--geom-receipt": g1p, "--human-override-token": "T"}
            a.update(over)
            out = []
            for k, v in a.items():
                if v is not None:
                    out += [k, v]
            return out

        dash_values = ["-5", "-1.5", "-.5", "-0", "- ", "-x y", "-my id"]
        for flag in ("--gate-id", "--source-skill", "--source-commit", "--human-override-token", "--json-out",
                     "--pre-gate-receipt", "--geom-receipt", "--input-file"):
            for val in dash_values:
                res = {}
                for impl in ("rs", "py"):
                    cmd = ([str(RS_BIN), "gate"] if impl == "rs" else [PY, str(PY_SIEVE)]) + gate_args(**{flag: val}) + ["--", *child_cmd("ACCEPT")]
                    res[impl] = run(cmd)
                require(res["rs"][0] == res["py"][0] == 12 and res["rs"][1]["violated_rule"] == res["py"][1]["violated_rule"] == "USAGE_ERROR",
                        f"AUD-06 dash value {flag} {val!r}: rs={res['rs'][0]} py={res['py'][0]}")
            passed(f"AUD-06_DASH_LED_VALUE{flag.upper().replace('-', '_')}", "usage error in both")
        for impl in ("rs", "py"):
            rc, rec, _, _ = run(geom_cmd(impl, "-5"))
            require(rc == 12 and rec["violated_rule"] == "USAGE_ERROR", f"AUD-06 geom '-5' {impl}: rc={rc}")
        passed("AUD-06_DASH_LED_POSITIONAL")
        for flag in ("--json-out", "--pre-gate-receipt", "--geom-receipt", "--input-file", "--evidence-artifact", "--parent-receipt"):
            res = {}
            for impl in ("rs", "py"):
                cmd = ([str(RS_BIN), "gate"] if impl == "rs" else [PY, str(PY_SIEVE)]) + gate_args() + [flag, "", "--", *child_cmd("ACCEPT")]
                if flag in ("--geom-receipt", "--input-file"):
                    cmd = ([str(RS_BIN), "gate"] if impl == "rs" else [PY, str(PY_SIEVE)]) + gate_args(**{flag: ""}) + ["--", *child_cmd("ACCEPT")]
                res[impl] = run(cmd)
            require(res["rs"][0] == res["py"][0] == 12 and res["rs"][1]["violated_rule"] == res["py"][1]["violated_rule"] == "USAGE_ERROR",
                    f"AUD-06 empty {flag}: rs={res['rs'][0]}/{res['rs'][1] and res['rs'][1]['violated_rule']} py={res['py'][0]}/{res['py'][1] and res['py'][1]['violated_rule']}")
            passed(f"AUD-06_EMPTY_PATH_VALUE{flag.upper().replace('-', '_')}", "usage error in both")
        for impl in ("rs", "py"):
            for extra in (["--json-out", ""], [""]):
                cmd = geom_cmd(impl, d / "in.dxf") + extra if extra[0] == "--json-out" else geom_cmd(impl, "")
                rc, rec, _, _ = run(cmd)
                require(rc == 12 and rec["violated_rule"] == "USAGE_ERROR", f"AUD-06 geom empty {extra} {impl}: rc={rc}")
        passed("AUD-06_EMPTY_PATH_VALUE_GEOM", "usage error in both")

    # AUD-07 the leak decoder accepts only four ASCII hex digits after \u (Rust used to accept '\u+05f')
    for body in (b'{"k": "BLIND\\u+05fREFERENCE_KEY"}', b'{"k": "BLIND\\u005fREFERENCE_KEY"}'):
        def _ev(d, body=body):
            (d / "e.json").write_bytes(body)
            return ["--evidence-artifact", str(d / "e.json")]

        res = gate_both(_ev, child_cmd("ACCEPT"))
        assert_gate_parity(f"AUD-07 {body!r}", res)
    passed("AUD-07_UESCAPE_HEX_DIGITS_PARITY", "evidence scan identical for '\\u+05f' and '\\u005f'")

    # AUD-08 an unwritable destination fails fast (bounded retries, no hang); lone surrogates never raise
    sys.path.insert(0, str(REPO / "python"))
    import importlib

    pg = importlib.import_module("pathguard")
    yc = importlib.import_module("yr_common")
    real_open = os.open

    def deny(*a, **k):
        raise PermissionError(13, "denied")

    with tempfile.TemporaryDirectory() as t:
        os.open = deny
        try:
            t0 = time.monotonic()
            try:
                pg.write_atomic(Path(t) / "x.json", b"{}")
                require(False, "AUD-08: write_atomic did not raise")
            except OSError:
                pass
            require(time.monotonic() - t0 < 5, "AUD-08: write_atomic did not fail fast")
        finally:
            os.open = real_open
    require(yc.utf8_lossy("a\ud800b") == "a�b".encode("utf-8"), "AUD-08: utf8_lossy")
    for argv in (["--gate-id", "x\ud800"], ["--gate-id=x\udc80"]):
        p = yc.UsageErrorParser()
        p.add_argument("--gate-id")
        try:
            with open(os.devnull, "w") as dn:
                saved = sys.stdout
                sys.stdout = dn
                try:
                    p.parse_args(argv)
                finally:
                    sys.stdout = saved
            require(False, f"AUD-08: surrogate value {argv} accepted")
        except SystemExit as exc:
            require(exc.code == 12, f"AUD-08: surrogate value {argv} exit {exc.code}")
    passed("AUD-08_PYTHON_ATOMIC_WRITE_FAILS_FAST_AND_SURROGATES_FAIL_CLOSED")

    # AUD-09 an empty repair-batch is not a success and writes nothing
    with tempfile.TemporaryDirectory() as t:
        d = Path(t)
        (d / "in").mkdir()
        (d / "in" / "note.txt").write_text("x", encoding="utf-8")
        rc, rec, _, _ = run([str(RS_BIN), "repair-batch", str(d / "in"), "--out-dir", str(d / "out")])
        require(rc == 12 and not (d / "out").exists(), f"AUD-09: rc={rc}")
        passed("AUD-09_EMPTY_BATCH_IS_12")


def main() -> int:
    for _s in (sys.stdout, sys.stderr):
        if hasattr(_s, "reconfigure"):
            _s.reconfigure(errors="backslashreplace")  # console code pages (e.g. cp932) must not break reporting
    require(RS_BIN.exists(), f"missing release binary {RS_BIN}: run cargo build --release --locked in rust/dxf-gate")
    fs_cases()
    cli_cases()
    parity_cases()
    charset_cases()
    audit_cases()
    resource_cases()
    print(f"\n=== ALL {TOTAL} HARDENING REGRESSION TESTS PASSED (PANIC=0) ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
