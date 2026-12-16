# Copyright 2026 Bunyawat Dechanon (ElmatadorZ)
# SPDX-License-Identifier: Apache-2.0
"""Broker error types. A Deny is a normal, audited refusal; StartupRefused
means the Broker will not run at all (fail closed)."""
from __future__ import annotations


class Deny(Exception):
    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail[:200]


class StartupRefused(RuntimeError):
    pass
