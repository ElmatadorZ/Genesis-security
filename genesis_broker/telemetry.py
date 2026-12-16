# Copyright 2026 Bunyawat Dechanon (ElmatadorZ)
# SPDX-License-Identifier: Apache-2.0
"""Droppable operational telemetry (F5).

Every denial is written here in full, but this file is NOT evidence: it is not
hash-chained, it is size-capped (one rotated generation is kept, older data is
overwritten), and write errors are ignored. The tamper-evident security audit
keeps the bounded per-class record plus counts (see Broker._deny).
"""
from __future__ import annotations

import json
import os
import threading
from pathlib import Path


class Telemetry:
    def __init__(self, path: str | Path, max_bytes: int):
        self.path, self.max_bytes = Path(path), max_bytes
        self._lock = threading.Lock()
        self.dropped = 0

    def write(self, record: dict) -> None:
        line = (json.dumps(record, sort_keys=True, default=str) + "\n").encode("utf-8")
        with self._lock:
            try:
                if self.path.exists() and self.path.stat().st_size + len(line) > self.max_bytes:
                    os.replace(self.path, self.path.with_name(self.path.name + ".1"))
                fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                try:
                    os.write(fd, line)
                finally:
                    os.close(fd)
            except OSError:
                self.dropped += 1
