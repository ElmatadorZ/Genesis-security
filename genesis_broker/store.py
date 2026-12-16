# Copyright 2026 Bunyawat Dechanon (ElmatadorZ)
# SPDX-License-Identifier: Apache-2.0
"""Durable Broker state: single-instance lock, HALTED marker, policy version
high-water mark, consumed-grant ledger, revocation ledger.

Every write is fsync'd before the operation it protects proceeds. Sessions
themselves are deliberately NOT persisted (C5): a restart ends every session.
"""
from __future__ import annotations

import fcntl
import json
import os
import time
from pathlib import Path
from typing import Any, Iterator

from .errors import Deny, StartupRefused


def _boot_id() -> str:
    try:
        return Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        return "unknown"


class StateDir:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._lock_fd: int | None = None

    # ── layout ──
    @property
    def halted_marker(self) -> Path:
        return self.path / "HALTED"

    @property
    def lock_file(self) -> Path:
        return self.path / "broker.lock"

    @property
    def hwm_file(self) -> Path:
        return self.path / "policy_hwm.json"

    @property
    def clock_hwm_file(self) -> Path:
        return self.path / "clock_hwm.json"

    @property
    def grants_ledger(self) -> Path:
        return self.path / "consumed_grants.jsonl"

    @property
    def revocations_ledger(self) -> Path:
        return self.path / "revocations.jsonl"

    def ensure(self) -> None:
        self.path.mkdir(mode=0o700, parents=True, exist_ok=True)
        st = self.path.stat()
        if st.st_mode & 0o077:
            raise StartupRefused(f"state dir {self.path} must be mode 0700 (is {oct(st.st_mode & 0o777)})")
        if st.st_uid != os.geteuid():
            raise StartupRefused("state dir must be owned by the broker uid")

    # ── single instance ──
    def acquire_instance_lock(self) -> None:
        fd = os.open(self.lock_file, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            raise StartupRefused("another broker instance holds the lock") from None
        os.ftruncate(fd, 0)
        os.write(fd, json.dumps({"pid": os.getpid(), "boot_id": _boot_id(),
                                 "host": os.uname().nodename, "ts": time.time()}).encode())
        os.fsync(fd)
        self._lock_fd = fd          # the kernel drops the flock if this process dies

    def release_instance_lock(self) -> None:
        if self._lock_fd is not None:
            fcntl.flock(self._lock_fd, fcntl.LOCK_UN)
            os.close(self._lock_fd)
            self._lock_fd = None

    # ── halt ──
    def write_halted(self, reason: str) -> None:
        _atomic_write(self.halted_marker, json.dumps({"reason": reason[:500], "ts": time.time()}))

    # ── policy high-water mark ──
    def accept_policy_version(self, policy_id: str, version: int, digest: str) -> None:
        hwm = _read_json(self.hwm_file, {})
        seen = hwm.get(policy_id)
        if seen is not None:
            if version < seen["version"]:
                raise Deny("policy_rollback", f"version {version} < accepted {seen['version']}")
            if version == seen["version"] and digest != seen["digest"]:
                raise Deny("policy_equivocation", f"version {version} re-signed with different content")
        hwm[policy_id] = {"version": version, "digest": digest}
        _atomic_write(self.hwm_file, json.dumps(hwm, sort_keys=True))

    # ── wall-clock high-water mark (F4) ──
    def read_clock_hwm(self) -> float:
        d = _read_json(self.clock_hwm_file, {"wall": 0.0})
        w = d.get("wall") if isinstance(d, dict) else None
        if not isinstance(w, (int, float)) or isinstance(w, bool):
            raise StartupRefused("clock_hwm.json is corrupt")
        return float(w)

    def write_clock_hwm(self, wall: float) -> None:
        _atomic_write(self.clock_hwm_file, json.dumps({"wall": wall}))

    # ── append-only ledgers ──
    def append(self, ledger: Path, record: dict) -> None:
        """One O_APPEND write per record, fsync'd before returning."""
        line = (json.dumps(record, sort_keys=True) + "\n").encode("utf-8")
        fd = os.open(ledger, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            if os.write(fd, line) != len(line):
                raise OSError("short write to ledger")
            os.fsync(fd)
        finally:
            os.close(fd)

    def read(self, ledger: Path) -> Iterator[dict]:
        """Fail closed on any damage. A torn final line (crash mid-append) is reported
        separately because its repair procedure is specific (docs/broker/architecture.md §4):
        the owner removes the torn tail and, before signing new grants, revokes every
        grant issued before the crash — the torn record may be the only proof a grant
        was consumed."""
        if not ledger.exists():
            return
        data = ledger.read_bytes()
        if data and not data.endswith(b"\n"):
            raise StartupRefused(f"{ledger.name}: torn final record (crash during append) — "
                                 "owner repair required, see architecture.md §4")
        for n, line in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
            if not line.strip():
                continue
            try:
                yield json.loads(line)
            except ValueError:
                raise StartupRefused(f"{ledger.name} line {n} is corrupt") from None


def _read_json(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text("utf-8"))
    except ValueError:
        raise StartupRefused(f"{path.name} is corrupt") from None


def _atomic_write(path: Path, text: str) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, text.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    dfd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)
