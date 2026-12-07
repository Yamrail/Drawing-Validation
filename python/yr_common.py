"""Shared helpers for the Python reference implementation (standard library only).

- strict_json_loads(): strict JSON parse with the same acceptance set as the Rust parser
  (duplicate keys, NaN/Infinity, lone surrogates, nesting depth, integers beyond 64 bits).
- UsageErrorParser: argparse parser whose errors are an INCONCLUSIVE (12) outcome with a
  machine-readable record on stdout, never exit code 2.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from typing import Any, NoReturn

MAX_JSON_DEPTH = 64
_I64_MIN = -(1 << 63)
_U64_MAX = (1 << 64) - 1


def _walk_check(obj: Any) -> None:
    """Iterative post-parse check: nesting depth and lone surrogates (no recursion)."""
    stack: list[tuple[Any, int]] = [(obj, 0)]
    while stack:
        node, enclosing = stack.pop()
        if enclosing > MAX_JSON_DEPTH:
            raise ValueError("JSON nesting depth exceeded 64")
        if isinstance(node, str):
            if any(0xD800 <= ord(c) <= 0xDFFF for c in node):
                raise ValueError("Lone surrogate in JSON string rejected")
        elif isinstance(node, dict):
            for k, v in node.items():
                if any(0xD800 <= ord(c) <= 0xDFFF for c in k):
                    raise ValueError("Lone surrogate in JSON string rejected")
                stack.append((v, enclosing + 1))
        elif isinstance(node, list):
            for v in node:
                stack.append((v, enclosing + 1))


def strict_json_loads(raw: str) -> Any:
    def _reject_non_finite(token: str):
        raise ValueError(f"Non-finite JSON constant rejected: {token}")

    def _checked_float(token: str) -> float:
        val = float(token)
        if not math.isfinite(val):
            raise ValueError(f"Non-finite JSON float rejected: {token}")
        return val

    def _checked_int(token: str) -> Any:
        # The Rust parser keeps only 64-bit integers exact; wider integers become floats.
        val = int(token)
        if val < _I64_MIN or val > _U64_MAX:
            f = float(val)
            if not math.isfinite(f):
                raise ValueError("Non-finite JSON integer rejected")
            return f
        return val

    def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for k, v in pairs:
            if k in obj:
                # Never echo the raw key name (it may be a secret).
                raise ValueError("Duplicate JSON key rejected")
            obj[k] = v
        return obj

    try:
        value = json.loads(
            raw,
            parse_constant=_reject_non_finite,
            parse_float=_checked_float,
            parse_int=_checked_int,
            object_pairs_hook=_no_duplicate_keys,
        )
    except (RecursionError, OverflowError) as exc:
        raise ValueError(f"JSON rejected ({type(exc).__name__})") from exc
    _walk_check(value)
    return value


def utf8_lossy(text: str) -> bytes:
    """UTF-8 bytes of `text` with each lone surrogate (from an undecodable file name) replaced by
    U+FFFD, matching Rust's `to_string_lossy`; never raises."""
    import re

    return re.sub("[\ud800-\udfff]", "�", text).encode("utf-8")


def nonempty_path(text: str) -> str:
    """Path-typed flag/positional: an empty string is a usage error (as in the Rust CLI)."""
    if text == "":
        raise argparse.ArgumentTypeError("a value is required (empty path)")
    return text


class _StoreOnce(argparse.Action):
    """Store action that rejects a repeated flag (matches the Rust CLI: only the
    explicitly repeatable evidence/forbidden-key/parent-receipt flags may repeat)."""

    def __call__(self, parser, namespace, values, option_string=None):  # type: ignore[override]
        seen = getattr(parser, "_yr_seen_once", None)
        if seen is None:
            seen = set()
            parser._yr_seen_once = seen  # type: ignore[attr-defined]
        if self.dest in seen:
            parser.error(f"the argument '{option_string}' cannot be used multiple times")
        seen.add(self.dest)
        setattr(namespace, self.dest, values)


class UsageErrorParser(argparse.ArgumentParser):
    """argparse parser that reports usage errors as exit 12 + JSON instead of exit 2.

    Differences from stock argparse, to match the Rust (clap) CLI exactly:
    repeated single-value flags are a usage error, and flag-name abbreviations are not accepted.
    """

    # Flags whose value is a Rust `String` (not a path): a lone surrogate in them is a usage error in Rust.
    STRING_FLAGS = frozenset({"--gate-id", "--source-skill", "--source-commit", "--adapter",
                              "--human-override-token", "--forbidden-key", "--kind"})

    def __init__(self, *args, **kwargs):
        kwargs.setdefault("allow_abbrev", False)
        super().__init__(*args, **kwargs)

    def parse_args(self, args=None, namespace=None):  # type: ignore[override]
        """Reject what clap rejects: a value that starts with '-' (other than a lone '-', a known flag, or a
        negative integer after --timeout) and lone surrogates in String-typed flag values."""
        import re

        argv = list(sys.argv[1:] if args is None else args)
        known = set(self._option_string_actions)
        prev = None
        for tok in argv:
            if tok == "--":
                break
            if len(tok) > 1 and tok.startswith("-"):
                name = tok.split("=", 1)[0] if tok.startswith("--") else tok
                ok = name in known or (prev == "--timeout" and re.fullmatch(r"-[0-9]+", tok) is not None)
                if not ok:
                    self.error(f"unexpected argument '{tok}' found (values must not start with '-')")
            if prev in self.STRING_FLAGS and re.search("[\ud800-\udfff]", tok):
                self.error(f"invalid unicode in the value of '{prev}'")
            if tok.startswith("--") and "=" in tok:
                flag, _, val = tok.partition("=")
                if flag in self.STRING_FLAGS and re.search("[\ud800-\udfff]", val):
                    self.error(f"invalid unicode in the value of '{flag}'")
            prev = tok
        return super().parse_args(args, namespace)

    def add_argument(self, *args, **kwargs):  # type: ignore[override]
        if args and args[0].startswith("-") and kwargs.get("action") is None:
            kwargs["action"] = _StoreOnce
        return super().add_argument(*args, **kwargs)

    def error(self, message: str) -> NoReturn:  # type: ignore[override]
        sys.stderr.write(f"{self.prog}: error: {message}\n")
        rec = {
            "schema": "yamrail.cli_usage_error.v1",
            "gate_stage": "CLI_USAGE",
            "verdict": "INCONCLUSIVE",
            "exit_code": 12,
            "violated_rule": "USAGE_ERROR",
            "retryable": False,
            "reasons": [message],
            "authority_effect": "NONE",
            "canonical_effect": "NONE",
            "human_gate": "NOT_EXECUTED",
            "external_effect_allowed": False,
        }
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except Exception:
            pass
        print(json.dumps(rec, ensure_ascii=False, indent=2))
        sys.stdout.flush()
        raise SystemExit(12)
