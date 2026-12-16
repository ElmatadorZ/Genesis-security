# Copyright 2026 Bunyawat Dechanon (ElmatadorZ)
# SPDX-License-Identifier: Apache-2.0
"""TEST-ONLY transport. Opens no sockets. It records what the Broker would
have sent and returns a canned response. This is the only Transport
implementation in the repository during Phase 1."""
from __future__ import annotations

import threading
from typing import Callable, Optional

from genesis_broker.transport import OutboundRequest, TransportResult


class FakeTransport:
    def __init__(self, status: int = 200, body: bytes = b'{"ok": true}',
                 headers: Optional[dict[str, str]] = None,
                 on_send: Optional[Callable[[OutboundRequest], None]] = None):
        self.status, self.body = status, body
        self.headers = headers if headers is not None else {"Content-Type": "application/json"}
        self.on_send = on_send
        self.calls: list[OutboundRequest] = []
        self._lock = threading.Lock()

    def send(self, request: OutboundRequest) -> TransportResult:
        with self._lock:
            self.calls.append(request)
        if self.on_send:
            self.on_send(request)
        return TransportResult(self.status, dict(self.headers), self.body)
