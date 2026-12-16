# Copyright 2026 Bunyawat Dechanon (ElmatadorZ)
# SPDX-License-Identifier: Apache-2.0
"""Canonical JSON (what signatures cover) and a strict JSON parser
(no duplicate keys, no NaN/Infinity, bounded nesting, UTF-8 only)."""
from __future__ import annotations

import json
from typing import Any

from .errors import Deny

MAX_DEPTH = 8


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def _depth_ok(text: str, limit: int) -> bool:
    depth, in_str, esc = 0, False, False
    for ch in text:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch in "[{":
            depth += 1
            if depth > limit:
                return False
        elif ch in "]}":
            depth -= 1
    return True


def _no_dupes(pairs: list[tuple[str, Any]]) -> dict:
    out: dict = {}
    for k, v in pairs:
        if k in out:
            raise Deny("schema", f"duplicate key {k!r}")
        out[k] = v
    return out


def _no_constants(name: str) -> Any:
    raise Deny("schema", f"non-finite number {name}")


def strict_loads(raw: bytes, max_depth: int = MAX_DEPTH) -> Any:
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise Deny("schema", "not utf-8") from None
    if not _depth_ok(text, max_depth):
        raise Deny("schema", "nesting too deep")
    try:
        return json.loads(text, object_pairs_hook=_no_dupes, parse_constant=_no_constants)
    except Deny:
        raise
    except (ValueError, RecursionError) as e:
        raise Deny("schema", f"malformed json: {type(e).__name__}") from None
