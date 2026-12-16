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
    if research_uid in (broker_uid, owner_uid):
        raise StartupRefused("research process must have its own dedicated UID")
    if research_uid == 0:
        raise StartupRefused("research process must not run as root")


def check_secret_file(path: str | Path) -> None:
    """Broker-only secret (gate HMAC key): owned by the broker uid, mode 0600 or stricter."""
    st = _stat(path)
    if st.st_uid != os.geteuid():
        raise StartupRefused(f"{path} must be owned by the broker uid")
    if st.st_mode & 0o077:
        raise StartupRefused(f"{path} must not be accessible to group/other (mode {oct(st.st_mode & 0o777)})")


def check_not_writable_by_others(path: str | Path, research_uid: int) -> None:
    """Owner-installed files the Broker only reads (trusted keys, signed policy)."""
    st = _stat(path)
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise StartupRefused(f"{path} must not be group/other writable")
    if st.st_uid == research_uid:
        raise StartupRefused(f"{path} must not be owned by the research uid")


def _stat(path: str | Path) -> os.stat_result:
    try:
        return os.stat(path)
    except OSError as e:
        raise StartupRefused(f"cannot stat {path}: {e}") from None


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
