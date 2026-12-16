# Copyright 2026 Bunyawat Dechanon (ElmatadorZ)
# SPDX-License-Identifier: Apache-2.0
"""Consumed-grant ledger under crashes: a grant can never be activated twice."""
from __future__ import annotations

import pytest

from genesis_broker.errors import StartupRefused

from .conftest import RESEARCH, proposal


def _clear_halt(env):
    h = env.state / "HALTED"
    if h.exists():
        h.unlink()


def test_crash_after_ledger_write_before_session_keeps_grant_consumed(env, monkeypatch):
    """The ledger record is durable before the session exists. If the Broker dies
    right after it (here: the activation audit write fails), the grant stays consumed."""
    b = env.broker()
    g = env.grant()
    real = b.audit.record

    def boom(event, payload):
        if event == "broker.session_activated":
            raise OSError("crash point")
        return real(event, payload)
    monkeypatch.setattr(b.audit, "record", boom)
    assert b.activate_session(g)["ok"] is False and b.halted
    assert g["payload"]["session_id"] not in b.sessions
    b.stop()
    _clear_halt(env)
    b2 = env.broker()
    assert b2.activate_session(g)["code"] == "grant_consumed"
    b2.stop()


def test_torn_final_ledger_record_refuses_start(env):
    b = env.broker()
    g1 = env.grant()
    assert b.activate_session(g1)["ok"]
    b.stop()
    led = env.state / "consumed_grants.jsonl"
    with open(led, "ab") as f:
        f.write(b'{"grant_id": "g-torn0000000", "sess')          # crash mid-append
    with pytest.raises(StartupRefused, match="torn final record"):
        env.broker()


def test_corrupt_middle_ledger_record_refuses_start(env):
    b = env.broker()
    b.activate_session(env.grant())
    b.stop()
    led = env.state / "consumed_grants.jsonl"
    led.write_bytes(b"not json\n" + led.read_bytes())
    with pytest.raises(StartupRefused, match="corrupt"):
        env.broker()


def test_documented_repair_keeps_torn_grant_unusable(env):
    """Repair procedure: owner truncates the torn tail, starts the Broker and revokes
    every grant issued before the crash BEFORE signing new ones."""
    b = env.broker()
    torn = env.grant()                                   # the grant whose record was torn
    b.stop()
    led = env.state / "consumed_grants.jsonl"
    led.write_bytes(b'{"grant_id": "' + torn["payload"]["grant_id"].encode()[:5])
    with pytest.raises(StartupRefused):
        env.broker()
    led.write_bytes(b"")                                 # 1. owner removes the torn tail
    b2 = env.broker()
    assert b2.revoke(env.revocation("all"))["ok"]        # 2. revoke all pre-crash grants
    assert b2.activate_session(torn)["code"] == "revoked"
    env.clock.advance(5)
    fresh = env.grant()                                  # 3. new grants work
    assert b2.activate_session(fresh)["ok"]
    assert b2.handle(proposal(fresh["payload"]["session_id"], ts=env.clock.t), RESEARCH)["ok"]
    b2.stop()
