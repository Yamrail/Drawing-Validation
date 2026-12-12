"""Synthetic CAD fixtures for tests/test_cad_quarantine.py (no real drawing is used or stored).

`make_jww` writes a minimal but structurally complete Jw_cad version-700 file: the header layout, the
tagged-class entity stream (first use of a class defines it, later uses are 0x8000|index references),
block definitions (count WORD, CDataList, member entities) and the closing zero tags.
The layout is written here from the public format description; it is an independent writer, not a copy
of the parser, but both follow the same specification (docs/CAD_QUARANTINE.md).
"""

from __future__ import annotations

import struct

U32 = lambda v: struct.pack("<I", v)
U16 = lambda v: struct.pack("<H", v)
F64 = lambda v: struct.pack("<d", v)


def cs(b: bytes) -> bytes:
    if len(b) < 0xFF:
        return bytes([len(b)]) + b
    return b"\xff" + U16(len(b)) + b


def header(version: int = 700, group_state=None, layer_state=None, group_prot=None, layer_prot=None) -> bytes:
    group_state = group_state or {}
    layer_state = layer_state or {}
    group_prot = group_prot or set()
    layer_prot = layer_prot or set()
    out = b"JwwData." + U32(version) + cs(b"synthetic") + U32(0) + U32(0)
    for g in range(16):
        out += U32(group_state.get(g, 2)) + U32(0) + F64(1.0) + U32(1 if g in group_prot else 0)
        for l in range(16):
            out += U32(layer_state.get((g, l), 2)) + U32(1 if (g, l) in layer_prot else 0)
    out += b"\0" * (14 * 4 + 5 * 4 + 4 + 4)
    out += b"\0" * (8 * 3) + b"\0" * 8 + b"\0" * (8 * 5)
    out += b"\0" * (256 + 16)  # 16*16 layer names + 16 group names, all empty CStrings
    out += b"\0" * (8 * 2 + 4 + 8 * 3 + 4 + 8 * 6)
    out += b"\0" * (8 * (3 * 8 + 4))
    out += b"\0" * (3 * 8 + 4 + 2 * 8 + 8 + 4)
    out += b"\0" * (10 * 8 + 8) + b"\0" * (10 * 8) + b"\0" * (10 * 16) + b"\0" * (8 * 16)
    out += b"\0" * (5 * 20) + b"\0" * (4 * 16) + b"\0" * (12 * 4) + b"\0" * (4 * 4 + 9 * 8) + b"\0" * (2 * 4)
    out += b"\0" * (257 * 8)
    out += (b"\0" + b"\0" * 16) * 257
    out += b"\0" * (33 * 16)
    out += (b"\0" + b"\0" * 84) * 33
    out += b"\0" * (10 * 28)
    out += b"\0" * (8 * 3 + 4 * 2 + 8 * 2 + 4 + 8 * 6)
    return out


def base(lgrp=0, lay=0, pstyle=1) -> bytes:
    return U32(0) + bytes([pstyle]) + U16(0) + U16(0) + U16(lay) + U16(lgrp) + U16(0)


def moji_body(text: bytes) -> bytes:
    return F64(0) * 4 + U32(0) + F64(0) * 3 + F64(0) + cs(b"MS Gothic") + cs(text)


class Writer:
    def __init__(self):
        self.buf = b""
        self.classes: dict[bytes, int] = {}
        self.idx = 1

    def tag(self, name: bytes) -> None:
        if name in self.classes:
            self.buf += U16(0x8000 | self.classes[name])
        else:
            self.buf += U16(0xFFFF) + U16(1) + U16(len(name)) + name
            self.classes[name] = self.idx
            self.idx += 1
        self.idx += 1  # the object itself takes an index

    def entity(self, kind: str, **k) -> None:
        names = {"sen": b"CDataSen", "enko": b"CDataEnko", "ten": b"CDataTen", "moji": b"CDataMoji",
                 "block": b"CDataBlock", "sunpou": b"CDataSunpou", "list": b"CDataList"}
        self.tag(names[kind])
        lg, ly = k.get("lgrp", 0), k.get("lay", 0)
        b = base(lg, ly, k.get("pstyle", 1))
        if kind == "sen":
            self.buf += b + F64(0) * 4
        elif kind == "enko":
            self.buf += b + F64(0) * 7 + U32(0)
        elif kind == "ten":
            self.buf += b + F64(0) * 2 + U32(0)
            if k.get("pstyle", 1) == 100:
                self.buf += U32(0) + F64(0) + F64(0)
        elif kind == "moji":
            self.buf += b + moji_body(k["text"])
        elif kind == "block":
            self.buf += b + F64(0) * 5 + U32(k.get("def", 1))
        elif kind == "sunpou":
            self.buf += b + base(lg, ly) + F64(0) * 4 + base(lg, ly) + moji_body(k["text"]) + U16(0)
            self.buf += (base() + F64(0) * 4) * 2 + (base() + F64(0) * 2 + U32(0)) * 4
        elif kind == "list":
            self.buf += b + U32(1) + U32(0) + U32(0) + cs(k.get("name", b"def") if isinstance(k.get("name", b"def"), bytes) else k["name"].encode("cp932")) + U16(k["members"])


def make_jww(top=None, defs=None, **hdr) -> bytes:
    """top: list of (kind, kwargs). defs: list of (name, [members]) block definitions."""
    w = Writer()
    for kind, kw in (top or []):
        w.entity(kind, **kw)
    if defs:
        w.buf += U16(len(defs))
        for d in defs:
            name, members = d[0], d[1]
            declared = d[2] if len(d) > 2 else len(members)
            w.entity("list", name=name, members=declared)
            for kind, kw in members:
                w.entity(kind, **kw)
    n_top = len(top or [])
    return header(**hdr) + U16(n_top) + w.buf + b"\0\0\0\0"


def make_sxf(kind: str, body: str = "", eol: str = "\r\n", enc: str = "cp932") -> bytes:
    head = eol.join(["ISO-10303-21;", "HEADER;", "FILE_DESCRIPTION(('synthetic'),", "        '2;1');", "ENDSEC;", "DATA;", ""])
    sxf = eol.join(["/*SXF", "#10 = pre_defined_colour_feature('red')", "SXF*/", ""])
    return (head + sxf + body + eol + "ENDSEC;" + eol + "END-ISO-10303-21;" + eol).encode(enc)
