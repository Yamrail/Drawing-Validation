"""Path-safety and file-identity primitives (Python mirror of rust/dxf-gate/src/pathguard.rs).

Rules (deterministic, no heuristics):
  - hostile_reason(): syntactic / link-based refusal of an output path (exit 13).
  - paths_alias(): two paths name the same location (lexical, case-folded on Windows, or the
    same file identity: hard link, symlink or junction target).
  - write_atomic(): exclusive-create temp file in the destination directory + atomic replace;
    never writes through an existing name.
  - read_capped(): regular files only, bounded size.
Standard library only.
"""

from __future__ import annotations

import os
import stat
import time
from pathlib import Path, PurePath
from typing import Optional

MAX_INPUT_BYTES = 1 << 30
MAX_RECEIPT_BYTES = 16 << 20  # receipts are parsed into an in-memory tree: same cap as JSON inputs
MAX_ARTIFACT_BYTES = 256 << 20
MAX_CHILD_OUTPUT_BYTES = 16 << 20
MAX_JSON_BYTES = 16 << 20  # JSON is parsed into an in-memory tree: lower cap

_IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003
_IO_REPARSE_TAG_SYMLINK = 0xA000000C


class ReadError(Exception):
    """Raised by read_capped(); `.args[0]` is a short description."""


def reserved_device_name(name: str) -> bool:
    stem = name.split(".")[0].rstrip(" ")
    up = stem.upper()
    if up in ("CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$"):
        return True
    for prefix in ("COM", "LPT"):
        if up.startswith(prefix) and len(up) == len(prefix) + 1 and up[-1] in "0123456789\u00b9\u00b2\u00b3":
            return True
    return False


def _is_link(p: str) -> bool:
    try:
        st = os.lstat(p)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    tag = getattr(st, "st_reparse_tag", 0)
    return tag in (_IO_REPARSE_TAG_MOUNT_POINT, _IO_REPARSE_TAG_SYMLINK)


def _split_components(s: str) -> list[str]:
    seps = ("/", "\\") if os.name == "nt" else ("/",)
    out: list[str] = []
    cur = []
    for ch in s:
        if ch in seps:
            out.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    out.append("".join(cur))
    return out


def hostile_reason(path: str | os.PathLike) -> Optional[str]:
    s = os.fspath(path)
    if s.startswith("\\\\?\\") or s.startswith("\\\\.\\") or s.startswith("\\??\\"):
        return "NT/device namespace path prohibited"
    if s.startswith("\\\\") or s.startswith("//") or s.startswith("\\/") or s.startswith("/\\"):
        return "UNC or mixed-separator network path prohibited"
    if len(s) >= 2 and s[0].isascii() and s[0].isalpha() and s[1] == ":" and (len(s) == 2 or s[2] not in "\\/"):
        return "Windows drive-relative path prohibited"
    comps = _split_components(s)
    start = 0
    if os.name == "nt" and len(s) >= 2 and s[0].isascii() and s[0].isalpha() and s[1] == ":":
        start = 1  # drive prefix is not a file name
    for comp in comps[start:]:
        if comp == "..":
            return "Parent directory traversal ('..') prohibited"
        if os.name == "nt" and comp not in ("", "."):
            if comp.endswith(".") or comp.endswith(" ") or ":" in comp:
                return "Ambiguous Windows file name (trailing dot/space or ':') prohibited"
            if any(ord(c) < 0x20 or c in '<>"|?*' for c in comp):
                return "Windows-invalid character in file name prohibited"
            if reserved_device_name(comp):
                return "Windows reserved device name prohibited"
    cur = ""
    seps = ("/", "\\") if os.name == "nt" else ("/",)
    acc = []
    for i, comp in enumerate(comps):
        acc.append(comp)
        if comp in ("", ".", "..") or (i == 0 and os.name == "nt" and len(comp) == 2 and comp[1] == ":"):
            continue
        cur = ("\\" if os.name == "nt" else "/").join(acc)
        if _is_link(cur):
            return "Symbolic link or junction in path prohibited"
    return None


def same_file_identity(a: str | os.PathLike, b: str | os.PathLike) -> bool:
    try:
        return os.path.samefile(a, b)
    except OSError:
        return False


def _normalize(p: str | os.PathLike) -> str:
    ap = os.path.abspath(os.fspath(p))
    # canonicalize the nearest existing ancestor
    cur = ap
    tail: list[str] = []
    while True:
        if os.path.exists(cur):
            base = os.path.realpath(cur)
            for seg in reversed(tail):
                base = os.path.join(base, seg)
            return base
        parent, name = os.path.split(cur)
        if not name or parent == cur:
            return ap
        tail.append(name)
        cur = parent


def paths_alias(a: str | os.PathLike, b: str | os.PathLike) -> bool:
    if os.fspath(a) == os.fspath(b) or same_file_identity(a, b):
        return True
    na, nb = _normalize(a), _normalize(b)
    for pre in ("\\\\?\\",):
        if na.startswith(pre):
            na = na[len(pre):]
        if nb.startswith(pre):
            nb = nb[len(pre):]
    if os.name == "nt":
        return na.lower() == nb.lower()
    return na == nb


def write_atomic(dst: str | os.PathLike, data: bytes) -> None:
    """Exclusive temp file in the destination directory, then atomic replace (raises OSError)."""
    dst_p = Path(dst)
    parent = dst_p.parent if str(dst_p.parent) else Path(".")
    parent.mkdir(parents=True, exist_ok=True)
    # Exclusive creation with a bounded retry (tempfile.mkstemp can retry ~10000 times on a denied directory).
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd, tmp = -1, ""
    for attempt in range(16):
        tmp = str(parent / f".yr_tmp_{os.getpid()}_{time.monotonic_ns()}_{attempt}")
        try:
            fd = os.open(tmp, flags, 0o600)
            break
        except FileExistsError:
            continue
    if fd < 0:
        raise OSError("could not create an exclusive temporary file")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, dst_p)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def read_capped(path: str | os.PathLike, cap: int) -> bytes:
    """Regular files of at most `cap` bytes only (devices, pipes, directories are refused)."""
    p = os.fspath(path)
    if os.name == "nt" and reserved_device_name(os.path.basename(p)):
        raise ReadError("reserved device name")
    try:
        st = os.stat(p)
    except OSError as exc:
        raise ReadError(str(exc)) from exc
    if not stat.S_ISREG(st.st_mode):
        raise ReadError("not a regular file")
    if st.st_size > cap:
        raise ReadError(f"file exceeds the {cap} byte limit")
    try:
        with open(p, "rb") as f:
            data = f.read(cap + 1)
    except OSError as exc:
        raise ReadError(str(exc)) from exc
    if len(data) > cap:
        raise ReadError(f"file exceeds the {cap} byte limit")
    return data


def worst_exit(a: int, b: int) -> int:
    """Exit precedence 13 > 11 > 10 > 12 > 0."""
    rank = {13: 4, 11: 3, 10: 2, 0: 0}
    ra = rank.get(a, 1)
    rb = rank.get(b, 1)
    return b if rb > ra else a
