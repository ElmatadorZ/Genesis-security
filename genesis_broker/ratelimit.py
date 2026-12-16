# Copyright 2026 Bunyawat Dechanon (ElmatadorZ)
# SPDX-License-Identifier: Apache-2.0
"""Token buckets. Only touched while the Broker holds auth_lock, so no
internal locking. Buckets start EMPTY-SAFE: a fresh bucket holds `capacity`
tokens, and restarts never carry state over (sessions end on restart anyway)."""
from __future__ import annotations

from typing import Callable


class TokenBucket:
    def __init__(self, capacity: int, per_s: float, clock: Callable[[], float]):
        self.capacity, self.per_s, self.clock = capacity, per_s, clock
        self.tokens = float(capacity)
        self.at = clock()

    def _refill(self) -> None:
        now = self.clock()
        if now > self.at:
            self.tokens = min(self.capacity, self.tokens + (now - self.at) * self.per_s)
        self.at = now

    def take(self) -> bool:
        self._refill()
        if self.tokens >= 1.0:
            self.tokens -= 1.0
            return True
        return False

    def refund(self) -> None:
        self.tokens = min(self.capacity, self.tokens + 1.0)
