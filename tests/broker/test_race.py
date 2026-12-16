# Copyright 2026 Bunyawat Dechanon (ElmatadorZ)
# SPDX-License-Identifier: Apache-2.0
"""Race scenarios R-1 … R-5 from Phase 0.7 §5, plus a randomized stress run.

Invariant under test (C7 wording): no action is COMMITTED after a revocation
is applied. A committed action may still be TRANSMITTED after it (R-2)."""
from __future__ import annotations

import random
import sys
import threading

from fake_transport import FakeTransport

from .conftest import RESEARCH, proposal

_INET_CONNECTS: list = []
_WATCH = threading.Event()


def _hook(event, args):
    if _WATCH.is_set() and event == "socket.connect":
        addr = args[1]
        if not isinstance(addr, (str, bytes)):          # AF_UNIX addresses are paths
            _INET_CONNECTS.append(addr)


sys.addaudithook(_hook)


def _events(env, name):
    return [e for e in env.audit_events() if e["event"] == name]


def test_R1_revoke_between_precheck_and_lock(running):
    env, b, t, sid = running
    b.hooks["before_lock"] = lambda p: b.revoke(env.revocation("session", sid))
    r = b.handle(proposal(sid), RESEARCH)
    assert r["code"] == "revoked"
    assert _events(env, "broker.authorization_committed") == [] and t.calls == []


def test_R1_threaded(running):
    """Same ordering with a real second thread holding the proposal outside the lock."""
    env, b, t, sid = running
    entered, go = threading.Event(), threading.Event()
    b.hooks["before_lock"] = lambda p: (entered.set(), go.wait(5))
    out = {}
    th = threading.Thread(target=lambda: out.setdefault("r", b.handle(proposal(sid), RESEARCH)))
    th.start()
    assert entered.wait(5)
    assert b.revoke(env.revocation("session", sid))["ok"]
    go.set()
    th.join(5)
    assert out["r"]["code"] == "revoked" and t.calls == []


def test_R2_revoke_after_commit_does_not_recall(running):
    env, b, t, sid = running
    b.hooks["after_commit"] = lambda c: b.revoke(env.revocation("session", sid))
    r = b.handle(proposal(sid), RESEARCH)
    assert r["ok"] and len(t.calls) == 1                      # committed before revoke → transmitted
    del b.hooks["after_commit"]
    assert b.handle(proposal(sid), RESEARCH)["code"] == "revoked"
    order = [e["event"] for e in env.audit_events()
             if e["event"] in ("broker.authorization_committed", "broker.session_revoked",
                               "broker.transmission_result")]
    assert order == ["broker.authorization_committed", "broker.session_revoked",
                     "broker.transmission_result"]            # sent AFTER revoke: documented (C7)


def test_R3_concurrent_proposals_never_exceed_tokens(env):
    """50 sessions, one proposal each, released together; host bucket = 2 → exactly 2
    commits. (Restructured for F6: within one session only the first request can be
    allowed, so concurrency against the token count is shown across sessions.)"""
    env.write_policy(session_cap=50, host_cap=2)
    t = FakeTransport()
    b = env.broker(t)
    sids = []
    for _ in range(50):
        g = env.grant()
        b.activate_session(g)
        sids.append(g["payload"]["session_id"])
    start = threading.Barrier(50)
    results = []

    def worker(sid):
        start.wait()
        results.append(b.handle(proposal(sid), RESEARCH))

    ths = [threading.Thread(target=worker, args=(s,)) for s in sids]
    [x.start() for x in ths]
    [x.join(10) for x in ths]
    assert sum(r["ok"] for r in results) == 2 and len(t.calls) == 2
    assert len(_events(env, "broker.authorization_committed")) == 2
    b.stop()


def test_R3_single_session_concurrency_never_exceeds_tokens(env):
    """50 concurrent proposals in ONE session, session bucket = 2: commits ≤ 2
    (it may be 1, because the first response taints the task and the gate HOLDs)."""
    env.write_policy(session_cap=2, host_cap=100)
    t = FakeTransport()
    b = env.broker(t)
    g = env.grant()
    b.activate_session(g)
    sid = g["payload"]["session_id"]
    start = threading.Barrier(50)
    results = []

    def worker():
        start.wait()
        results.append(b.handle(proposal(sid), RESEARCH))

    ths = [threading.Thread(target=worker) for _ in range(50)]
    [x.start() for x in ths]
    [x.join(10) for x in ths]
    n = sum(r["ok"] for r in results)
    assert 1 <= n <= 2 and len(t.calls) == n
    assert len(_events(env, "broker.authorization_committed")) == n
    b.stop()


def test_R4_commit_audit_failure_opens_no_socket(env):
    from genesis_security.audit import AuditTrail, derive_audit_key

    class FailCommit(AuditTrail):
        def record(self, event, payload):
            if event == "broker.authorization_committed":
                raise OSError("disk full")
            return super().record(event, payload)

    t = FakeTransport()
    b = env.broker(t, audit_factory=lambda p, k: FailCommit(p, key=derive_audit_key(k)))
    g = env.grant()
    b.activate_session(g)
    _INET_CONNECTS.clear()
    _WATCH.set()
    try:
        r = b.handle(proposal(g["payload"]["session_id"]), RESEARCH)
    finally:
        _WATCH.clear()
    assert r["code"] == "audit_failed" and t.calls == [] and _INET_CONNECTS == []
    assert b.halted and env.state.joinpath("HALTED").exists()
    assert b.handle(proposal(g["payload"]["session_id"]), RESEARCH)["code"] == "halted"
    b.stop()


def test_R5_policy_change_during_proposal_uses_policy_in_force(env):
    b = env.broker()
    g = env.grant()
    b.activate_session(g)
    sid = g["payload"]["session_id"]
    narrowed = env.signer.sign("broker_policy", env.policy_payload(version=2, hosts=["app.example.com"]))
    b.hooks["before_lock"] = lambda p: b.update_policy(narrowed)
    r = b.handle(proposal(sid, url="https://api.example.com/x"), RESEARCH)
    assert r["code"] in ("policy_changed", "scope")
    assert b.policy.version == 2 and _events(env, "broker.authorization_committed") == []
    del b.hooks["before_lock"]
    env.policy_version = 2
    g2 = env.grant(hosts=["app.example.com"])
    assert b.activate_session(g2)["ok"]
    s2 = g2["payload"]["session_id"]
    assert b.handle(proposal(s2, url="https://api.example.com/x"), RESEARCH)["code"] == "scope"
    assert b.handle(proposal(s2), RESEARCH)["ok"]
    b.stop()


def test_stress_no_commit_after_revocation(env):
    """200 rounds of a proposal thread racing a revocation thread. Whatever the
    interleaving, no commit for the session may appear after its revocation."""
    t = FakeTransport()
    b = env.broker(t)
    rng = random.Random(7)
    for _ in range(200):
        g = env.grant()
        assert b.activate_session(g)["ok"]
        sid = g["payload"]["session_id"]
        rev = env.revocation("session", sid)
        go = threading.Barrier(2)

        def prop():
            go.wait()
            for _ in range(rng.randint(1, 3)):
                b.handle(proposal(sid), RESEARCH)

        def kill():
            go.wait()
            b.revoke(rev)

        ths = [threading.Thread(target=prop), threading.Thread(target=kill)]
        [x.start() for x in ths]
        [x.join(5) for x in ths]
    revoked_at: dict[str, int] = {}
    for i, e in enumerate(env.audit_events()):
        if e["event"] == "broker.session_revoked":
            for s in e["payload"]["sessions"]:
                revoked_at[s] = i
        elif e["event"] == "broker.authorization_committed":
            s = e["payload"]["session_id"]
            assert s not in revoked_at, f"commit after revocation for {s}"
    assert len(revoked_at) == 200
    b.stop()
