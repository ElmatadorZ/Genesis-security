# Copyright 2026 Bunyawat Dechanon (ElmatadorZ)
# SPDX-License-Identifier: Apache-2.0
"""Kernel-reported identity of an IPC peer (SO_PEERCRED). Never taken from
message content: a session_id is not proof of identity (C6)."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class PeerCred:
    pid: int
    uid: int
    gid: int
