# Copyright 2026 Bunyawat Dechanon (ElmatadorZ)
# SPDX-License-Identifier: Apache-2.0
"""Process-isolation interfaces (C6).

* Broker, research process and owner each run under a dedicated UID.
* The research process is launched in its own network namespace (no
  interfaces but a downed loopback), with no supplementary groups and a
  scrubbed environment, so it has no network and no key material.
* The Broker refuses to start if identities collide or key files are readable
  or writable by anyone else.

Linux and Python >= 3.12 only. On Windows run the Broker under WSL2 or a Linux container.
"""
from __future__ import annotations

import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Sequence

from .errors import StartupRefused

SAFE_ENV_KEYS = ("PATH", "LANG", "LC_ALL", "PYTHONPATH")


def check_identities(broker_uid: int, research_uid: int, owner_uid: int) -> None:
    """F3: three distinct identities. The Broker must not share a uid with the owner
    (it could read the owner's private key) or with research (it could be driven)."""
    if research_uid == 0:
        raise StartupRefused("research process must not run as root")
    if research_uid in (broker_uid, owner_uid):
        raise StartupRefused("research process must have its own dedicated UID")
    if broker_uid == owner_uid:
        raise StartupRefused("broker and owner must have distinct UIDs (separation of duties)")


def _check_path_chain(path: str | Path, allowed_owners: set[int], what: str) -> None:
    """No symlink anywhere in the path, and every parent directory is owned by an
    allowed uid and is not group/other writable (a sticky bit, as on /tmp, is allowed)."""
    absolute = os.path.abspath(path)
    if os.path.realpath(absolute) != absolute:
        raise StartupRefused(f"{what}: path contains a symlink ({path})")
    for parent in Path(absolute).parents:
        st = os.stat(parent)
        if st.st_uid not in allowed_owners:
            raise StartupRefused(f"{what}: parent dir {parent} owned by uid {st.st_uid}, "
                                 f"expected one of {sorted(allowed_owners)}")
        if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH) and not st.st_mode & stat.S_ISVTX:
            raise StartupRefused(f"{what}: parent dir {parent} is group/other writable")


def _read_fd_checked(path: str | Path, expected_uid: int, what: str, max_bytes: int,
                     secret: bool) -> bytes:
    """Open with O_NOFOLLOW, then validate the SAME descriptor with fstat() and read
    from it — no stat-then-open window for a swap."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NOCTTY | os.O_NONBLOCK)
        # O_NONBLOCK: a FIFO planted in place of the file must not hang start-up
    except OSError as e:
        raise StartupRefused(f"{what}: cannot open {path} safely: {e}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise StartupRefused(f"{what}: {path} is not a regular file")
        if st.st_uid != expected_uid:
            raise StartupRefused(f"{what}: {path} owned by uid {st.st_uid}, expected {expected_uid}")
        if st.st_nlink != 1:
            raise StartupRefused(f"{what}: {path} has {st.st_nlink} hard links"
                                 + (" (replaced or deleted while open)" if st.st_nlink == 0 else ""))
        if secret and st.st_mode & 0o077:
            raise StartupRefused(f"{what}: {path} must not be accessible to group/other "
                                 f"(mode {oct(st.st_mode & 0o777)})")
        if not secret and st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise StartupRefused(f"{what}: {path} must not be group/other writable")
        if st.st_size > max_bytes:
            raise StartupRefused(f"{what}: {path} is larger than {max_bytes} bytes")
        chunks, total = [], 0
        while True:
            b = os.read(fd, 65536)
            if not b:
                break
            total += len(b)
            if total > max_bytes:
                raise StartupRefused(f"{what}: {path} grew past {max_bytes} bytes while reading")
            chunks.append(b)
        return b"".join(chunks)
    finally:
        os.close(fd)


def read_owner_file(path: str | Path, owner_uid: int, what: str, max_bytes: int = 1 << 20) -> bytes:
    """F2: trusted_keys.json and the signed policy — installed by the OWNER uid, in
    directories only root or the owner can modify."""
    _check_path_chain(path, {0, owner_uid}, what)
    return _read_fd_checked(path, owner_uid, what, max_bytes, secret=False)


def read_broker_secret(path: str | Path, what: str = "gate key", max_bytes: int = 4096) -> bytes:
    """Broker-only secret (gate HMAC key): owned by the broker uid, mode 0600 or stricter."""
    _check_path_chain(path, {0, os.geteuid()}, what)
    return _read_fd_checked(path, os.geteuid(), what, max_bytes, secret=True)


def _drop_into_sandbox(uid: int, gid: int) -> None:          # runs in the child, before exec
    os.unshare(os.CLONE_NEWNET)          # new, empty network namespace (needs root/CAP_SYS_ADMIN)
    os.setgroups([])
    os.setgid(gid)
    os.setuid(uid)
    if os.getuid() != uid or os.geteuid() != uid:
        os._exit(97)


def spawn_research(argv: Sequence[str], uid: int, gid: int, cwd: str | None = None,
                   extra_env: dict[str, str] | None = None, **popen_kw) -> subprocess.Popen:
    """Launch a research process: dedicated uid/gid, no network namespace access,
    no inherited fds, environment reduced to SAFE_ENV_KEYS (+ extra_env)."""
    if sys.platform != "linux":
        raise StartupRefused("research sandbox requires Linux (use WSL2 or a container on Windows)")
    if uid == 0:
        raise StartupRefused("research process must not run as root")
    if not hasattr(os, "unshare"):          # added in Python 3.12; never fall back to no namespace
        raise StartupRefused("research sandbox needs Python >= 3.12 (os.unshare) — refusing to run "
                             "the research process without its own network namespace")
    env = {k: os.environ[k] for k in SAFE_ENV_KEYS if k in os.environ}
    env.update(extra_env or {})
    return subprocess.Popen(list(argv), preexec_fn=lambda: _drop_into_sandbox(uid, gid), env=env,
                            cwd=cwd, close_fds=True, **popen_kw)
