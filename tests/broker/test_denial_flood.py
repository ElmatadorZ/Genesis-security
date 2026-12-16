# Copyright 2026 Bunyawat Dechanon (ElmatadorZ)
# SPDX-License-Identifier: Apache-2.0
"""F5 — denial audit flood.

Guarantees under test:
  * audit growth from denials is bounded per (peer uid, code), not per request
  * every denial is accounted for: individual records + summary counts == total
  * one flooding class cannot hide another class
  * full detail goes to size-capped, droppable telemetry, outside the hash chain
  * before the audit budget or the disk runs out, the Broker halts while there is
    still room for the critical records — it never loses the ability to record why
"""
from __future__ import annotations

import os
from collections import Counter

from fake_transport import FakeTransport

from genesis_broker import Broker, PeerCred

from .conftest import RESEARCH, proposal

INTRUDER = PeerCred(9, 65532, 65532)


def _audit(env, event):
    return [e for e in env.audit_events() if e["event"] == event]


def _accounted(env, code, uid):
    individual = sum(1 for e in _audit(env, "broker.denied")
                     if e["payload"]["code"] == code and e["payload"]["peer_uid"] == uid)
    summarized = sum(e["payload"]["count"] for e in _audit(env, "broker.denied_summary")
                     if e["payload"]["code"] == code and e["payload"]["peer_uid"] == uid)
    return individual, summarized


def test_sustained_malformed_flood_is_bounded_and_fully_counted(env):
    b = env.broker()
    before = os.path.getsize(env.audit)
    for _ in range(5000):
        b.handle(b"{", RESEARCH)
    b.stop()                                            # flushes pending summaries
    grew = os.path.getsize(env.audit) - before
    ind, summ = _accounted(env, "schema", RESEARCH.uid)
    assert ind == 20 and ind + summ == 5000             # nothing silently discarded
    assert grew < 20_000, grew                          # was ~1.7 MB for 5000 before F5
    lines = sum(1 for _ in open(env.state / "telemetry.jsonl"))
    assert lines == 5000                                 # full detail, outside the chain


def test_unauthorized_peer_flood(env):
    b = env.broker()
    for _ in range(1000):
        b.handle(proposal("s-abcdef123456"), INTRUDER)
    b.stop()
    ind, summ = _accounted(env, "unauthorized_peer", INTRUDER.uid)
    assert ind == 20 and ind + summ == 1000


def test_replay_flood(running):
    env, b, t, sid = running
    raw = proposal(sid)
    assert b.handle(raw, RESEARCH)["ok"]
    for _ in range(1000):
        assert b.handle(raw, RESEARCH)["code"] == "replay"
    b.stop()
    ind, summ = _accounted(env, "replay", RESEARCH.uid)
    assert ind == 20 and ind + summ == 1000 and len(t.calls) == 1


def test_one_class_cannot_hide_another(env):
    """A malformed flood from the research uid must not suppress the FIRST records
    of a different class (scope violation) or of a different peer."""
    b = env.broker()
    g = env.grant()
    b.activate_session(g)
    sid = g["payload"]["session_id"]
    for _ in range(3000):
        b.handle(b"{", RESEARCH)
    b.handle(proposal(sid, url="https://app.example.com:8443/"), RESEARCH)
    b.handle(proposal(sid), INTRUDER)
    codes = Counter((e["payload"]["code"], e["payload"]["peer_uid"]) for e in _audit(env, "broker.denied"))
    assert codes[("scope", RESEARCH.uid)] == 1
    assert codes[("unauthorized_peer", INTRUDER.uid)] == 1
    b.stop()


def test_summary_written_periodically_without_stop(env):
    b = env.broker()
    for _ in range(100):
        b.handle(b"{", RESEARCH)
    assert _audit(env, "broker.denied_summary") == []
    env.clock.advance(61)
    b.handle(b"{", RESEARCH)                            # interval elapsed → summary now
    s = _audit(env, "broker.denied_summary")
    assert len(s) == 1 and s[0]["payload"]["count"] >= 80
    b.stop()


def test_audit_budget_halts_before_critical_records_are_lost(env):
    """Disk pressure (audit budget): the Broker stops while the reserve is intact,
    records why, and the chain still verifies."""
    probe = env.broker()
    probe.stop()
    used = sum(f.stat().st_size for f in probe.audit.files())
    b = Broker(env.config(audit_budget_bytes=used + 60_000, audit_reserve_bytes=40_000,
                          denial_burst=1000, denial_per_s=1000.0), FakeTransport())
    b.start()
    codes = Counter(b.handle(b"{", RESEARCH)["code"] for _ in range(2000))
    assert codes["halted"] > 0 and b.halted
    ex = _audit(env, "broker.storage_exhausted")
    assert len(ex) == 1
    total = sum(f.stat().st_size for f in b.audit.files())
    assert total <= used + 60_000                         # budget respected (reserve used only for criticals)
    assert b.audit.verify()[0]                            # chain intact
    assert (env.state / "HALTED").exists()
    b.stop()


def test_low_free_disk_halts(env, monkeypatch):
    b = env.broker()
    g = env.grant()
    b.activate_session(g)
    monkeypatch.setattr(b, "_free_bytes", lambda: 1024)   # disk almost full
    r = b.handle(proposal(g["payload"]["session_id"]), RESEARCH)
    assert r["code"] == "halted" and b.halted
    assert _audit(env, "broker.storage_exhausted")[0]["payload"]["free_bytes"] == 1024
    b.stop()


def test_telemetry_is_size_capped(env):
    cap = 50_000
    b = Broker(env.config(telemetry_max_bytes=cap), FakeTransport())
    b.start()
    for _ in range(3000):
        b.handle(b"{", RESEARCH)
    b.stop()
    tel = env.state / "telemetry.jsonl"
    assert tel.stat().st_size <= cap
    assert (env.state / "telemetry.jsonl.1").stat().st_size <= cap
    assert not list(env.state.glob("telemetry.jsonl.2"))   # only one old generation kept


# ── round 2: memory bound on denial tracking ──
def test_denial_tracking_memory_is_bounded_across_many_uids(env):
    b = Broker(env.config(max_denial_keys=64), FakeTransport())
    b.start()
    n = 10_000
    for uid in range(100_000, 100_000 + n):            # 10 000 distinct peer uids
        b.handle(proposal("s-abcdef123456"), PeerCred(1, uid, uid))
    from genesis_broker.broker import OVERFLOW_UID
    assert len(b._denial_buckets) <= 64 + 1             # 64 keys + one overflow key for this code
    assert len(b._summary_at) <= 65 and len(b._suppressed) <= 65
    b.stop()
    ind = sum(1 for e in _audit(env, "broker.denied") if e["payload"]["code"] == "unauthorized_peer")
    summ = sum(e["payload"]["count"] for e in _audit(env, "broker.denied_summary")
               if e["payload"]["code"] == "unauthorized_peer")
    assert ind + summ == n                              # every denial still accounted for
    assert any(e["payload"]["peer_uid"] == OVERFLOW_UID for e in _audit(env, "broker.denied")
               + _audit(env, "broker.denied_summary"))
    ov = _audit(env, "broker.denial_tracking_overflow")
    assert len(ov) == 1 and b.denial_overflow_events == n - 64


def test_overflow_keeps_codes_separate(env):
    """Once the table is full, different denial classes still get their own records."""
    b = Broker(env.config(max_denial_keys=4), FakeTransport())
    b.start()
    for uid in range(200_000, 200_010):
        b.handle(proposal("s-abcdef123456"), PeerCred(1, uid, uid))   # fills the table
    b.handle(b"{", RESEARCH)                                          # new class after overflow
    codes = {e["payload"]["code"] for e in _audit(env, "broker.denied")}
    assert {"unauthorized_peer", "schema"} <= codes
    b.stop()


def test_denial_code_is_sanitised(env):
    from genesis_broker.errors import Deny
    b = env.broker()
    b._deny(Deny("X" * 500), None, RESEARCH)
    assert (RESEARCH.uid, "invalid_code") in b._denial_buckets
    b.stop()
