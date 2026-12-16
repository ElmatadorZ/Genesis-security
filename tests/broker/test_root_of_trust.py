# Copyright 2026 Bunyawat Dechanon (ElmatadorZ)
# SPDX-License-Identifier: Apache-2.0
"""F2 / F3 — the Broker's root of trust.

F2: trusted_keys.json and the signed policy must be owned by the OWNER uid, sit in
directories only root/owner can modify, contain no symlink in their path, have a
single hard link, and be validated with fstat() on the very descriptor that is read.
F3: broker, owner and research uids are pairwise distinct.
"""
from __future__ import annotations

import itertools
import os
import shutil

import pytest
from fake_transport import FakeTransport

from genesis_broker import Broker
from genesis_broker.errors import StartupRefused
from genesis_broker.isolation import check_identities, read_owner_file

from .conftest import OWNER_GID, OWNER_UID, RESEARCH_UID

ATTACKER = 65000


def _start(env, **over):
    Broker(env.config(**over), FakeTransport()).start()


# ── F3 ──
@pytest.mark.parametrize("broker,research,owner", [
    (0, 0, OWNER_UID),                 # research == broker (and root)
    (1000, 1000, OWNER_UID),           # research == broker
    (0, OWNER_UID, OWNER_UID),         # research == owner
    (1000, RESEARCH_UID, 1000),        # broker == owner
    (7, 7, 7),                         # all equal
])
def test_every_uid_collision_is_refused(broker, research, owner):
    with pytest.raises(StartupRefused):
        check_identities(broker, research, owner)


def test_all_collision_combinations_exhaustive():
    uids = [0, 1000, OWNER_UID, RESEARCH_UID]
    for b, r, o in itertools.product(uids, repeat=3):
        distinct = len({b, r, o}) == 3 and r != 0
        if distinct:
            check_identities(b, r, o)
        else:
            with pytest.raises(StartupRefused):
                check_identities(b, r, o)


def test_broker_refuses_to_start_when_it_shares_the_owner_uid(env):
    with pytest.raises(StartupRefused, match="distinct UIDs"):
        _start(env, owner_uid=os.geteuid())


# ── F2: ownership ──
@pytest.mark.parametrize("which", ["trusted", "policy_path"])
@pytest.mark.parametrize("uid", [ATTACKER, RESEARCH_UID, 0])
def test_trusted_file_owned_by_anyone_but_owner_is_refused(env, which, uid):
    os.chown(getattr(env, which), uid, uid)
    with pytest.raises(StartupRefused, match="owned by uid"):
        _start(env)


def test_valid_owner_files_start(env):
    _start(env)


@pytest.mark.parametrize("which", ["trusted", "policy_path"])
def test_group_or_other_writable_trusted_file_is_refused(env, which):
    getattr(env, which).chmod(0o664)
    with pytest.raises(StartupRefused, match="writable"):
        _start(env)


# ── F2: parent directories ──
def _move_into(env, which, d):
    src = getattr(env, which)
    dst = d / src.name
    shutil.move(src, dst)
    setattr(env, which, dst)


def test_trusted_file_in_attacker_owned_dir_is_refused(env):
    d = env.root / "attacker_dir"
    d.mkdir(mode=0o755)
    os.chown(d, ATTACKER, ATTACKER)
    _move_into(env, "trusted", d)
    with pytest.raises(StartupRefused, match="parent dir"):
        _start(env)


def test_trusted_file_in_world_writable_dir_is_refused(env):
    d = env.root / "open_dir"
    d.mkdir()
    d.chmod(0o777)                                   # writable, NOT sticky
    _move_into(env, "policy_path", d)
    with pytest.raises(StartupRefused, match="group/other writable"):
        _start(env)


def test_sticky_root_dir_is_allowed(env):
    d = env.root / "sticky"
    d.mkdir()
    d.chmod(0o1777)                                  # like /tmp
    _move_into(env, "trusted", d)
    _start(env)


# ── F2: symlinks, hard links, non-regular files, TOCTOU ──
def test_symlinked_trusted_file_is_refused(env):
    real = env.trusted.with_name("real_keys.json")
    env.trusted.rename(real)
    env.trusted.symlink_to(real)                      # link points at a perfectly valid file
    with pytest.raises(StartupRefused, match="symlink"):
        _start(env)


def test_symlinked_parent_directory_is_refused(env):
    link = env.root / "linkdir"
    link.symlink_to(env.trusted.parent)
    env.trusted = link / env.trusted.name
    with pytest.raises(StartupRefused, match="symlink"):
        _start(env)


def test_hard_linked_trusted_file_is_refused(env):
    os.link(env.policy_path, env.root / "policy_alias.json")
    with pytest.raises(StartupRefused, match="hard links"):
        _start(env)


def test_fifo_instead_of_file_is_refused(env):
    env.trusted.unlink()
    os.mkfifo(env.trusted)
    os.chown(env.trusted, OWNER_UID, OWNER_GID)
    with pytest.raises(StartupRefused, match="regular file"):
        _start(env)


def test_symlink_swapped_in_after_path_checks_is_caught_by_o_nofollow(env, monkeypatch):
    """TOCTOU: the attacker swaps the file for a symlink AFTER the path-chain check
    but BEFORE open(). O_NOFOLLOW makes open() itself fail."""
    import genesis_broker.isolation as iso
    real_check = iso._check_path_chain
    evil = env.root / "evil_keys.json"
    shutil.copy(env.trusted, evil)

    def check_then_swap(path, allowed, what):
        real_check(path, allowed, what)
        if what == "trusted keys":
            os.unlink(path)
            os.symlink(evil, path)
    monkeypatch.setattr(iso, "_check_path_chain", check_then_swap)
    with pytest.raises(StartupRefused, match="cannot open .* safely"):
        _start(env)


def test_file_swapped_after_open_is_detected_on_the_descriptor(env, monkeypatch):
    """TOCTOU after open(): the path is replaced by a different file. The checks run
    on the descriptor actually being read, whose inode now has 0 links → refused,
    so neither the old nor the attacker's bytes are trusted."""
    import genesis_broker.isolation as iso
    real_open = os.open
    replaced = {}

    def open_then_replace(path, flags, *a):
        fd = real_open(path, flags, *a)
        if str(path) == str(env.trusted) and not replaced:
            os.unlink(path)
            with open(path, "w") as f:
                f.write('{"keys": {}, "revoked": []}')
            os.chown(path, OWNER_UID, OWNER_GID)
            replaced["done"] = True
        return fd
    monkeypatch.setattr(iso.os, "open", open_then_replace)
    with pytest.raises(StartupRefused, match="replaced or deleted while open"):
        read_owner_file(env.trusted, OWNER_UID, "trusted keys")
    assert replaced


def test_gate_key_symlink_and_owner_checked(env):
    real = env.gate_key.with_name("real.key")
    env.gate_key.rename(real)
    env.gate_key.symlink_to(real)
    with pytest.raises(StartupRefused, match="symlink"):
        _start(env)
    env.gate_key.unlink()
    real.rename(env.gate_key)
    os.chown(env.gate_key, ATTACKER, ATTACKER)
    with pytest.raises(StartupRefused, match="owned by uid"):
        _start(env)
