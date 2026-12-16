# Copyright 2026 Bunyawat Dechanon (ElmatadorZ)
# SPDX-License-Identifier: Apache-2.0
"""Transport interface only.

Phase 1 ships NO implementation. The Broker refuses to start without an
injected transport, and the only implementation in the repository is the test
double in tests/broker/fake_transport.py. A real (pinned-IP, TLS, no-redirect)
transport is Phase 2 and needs separate owner approval.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable


@dataclass(frozen=True)
class OutboundRequest:
    commit_id: str
    method: str            # GET | HEAD
    url: str
    host: str
    port: int
    headers: dict[str, str] = field(default_factory=dict)


@dataclass
class TransportResult:
    status: int
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""


@runtime_checkable
class Transport(Protocol):
    def send(self, request: OutboundRequest) -> TransportResult: ...
