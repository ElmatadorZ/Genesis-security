# Copyright 2026 Bunyawat Dechanon (ElmatadorZ)
# SPDX-License-Identifier: Apache-2.0
"""End-to-end proposal flow on the FakeTransport: evidence metadata,
redaction, replay, freshness, peer identity, budget, rate limit, expiry,
revocation."""
from __future__ import annotations

import hashlib

from fake_transport import FakeTransport

from genesis_broker import PeerCred

from .conftest import RESEARCH, RESEARCH_UID, proposal


def test_allowed_request_produces_hashed_evidence_and_t3_content(env):
    body = b'{"email":"victim@example.com","token":"password=hunter22hunter"}'
    t = FakeTransport(body=body, headers={"Set-Cookie": "sid=abc", "X-Api-Key": "k", "Server": "x"})
    b = env.broker(t)
    sid = env.grant()["payload"]["session_id"]
    g = env.grant(session_id=sid)
    assert b.activate_session(g)["ok"]
    r = b.handle(proposal(sid, intent="http_head"), RESEARCH)
    assert r["ok"] and t.calls[0].method == "HEAD" and t.calls[0].port == 443
    ev = r["evidence"]
    assert ev["body_sha256"] == hashlib.sha256(body).hexdigest() and ev["body_len"] == len(body)
    assert ev["headers"]["Set-Cookie"] == "[REDACTED]" and ev["headers"]["X-Api-Key"] == "[REDACTED]"
    assert ev["headers"]["Server"] == "x"
    assert r["tier"] == 3 and r["content"].startswith("<untrusted")
    assert "hunter22" not in r["content"]                       # core secret patterns redact
    events = [e["event"] for e in env.audit_events()]
    i, j = events.index("broker.authorization_committed"), events.index("broker.transmission_result")
    assert i < j                                                # commit is recorded before the result
    b.stop()


def test_replay_same_nonce_refused(running):
    env, b, t, sid = running
    raw = proposal(sid, nonce="ab" * 16)
    assert b.handle(raw, RESEARCH)["ok"]
    assert b.handle(raw, RESEARCH)["code"] == "replay"
    assert len(t.calls) == 1


def test_denied_proposal_still_burns_its_nonce(running):
    env, b, t, sid = running
    n = "cd" * 16
    assert b.handle(proposal(sid, nonce=n, url="https://app.example.com:8443/"), RESEARCH)["code"] == "scope"
    assert b.handle(proposal(sid, nonce=n), RESEARCH)["code"] == "replay"


def test_stale_and_future_proposals_refused(running):
    env, b, t, sid = running
    assert b.handle(proposal(sid, ts=env.clock.t - 301), RESEARCH)["code"] == "stale"
    assert b.handle(proposal(sid, ts=env.clock.t + 301), RESEARCH)["code"] == "stale"
    assert t.calls == []


def test_peer_identity_is_kernel_uid_not_session_id(running):
    """Knowing a valid session_id is not enough (C6)."""
    env, b, t, sid = running
    for uid in (0, 65533, 1000):
        assert b.handle(proposal(sid), PeerCred(1, uid, uid))["code"] == "unauthorized_peer"
    assert t.calls == []


def test_unknown_session_refused(running):
    env, b, t, sid = running
    assert b.handle(proposal("s-doesnotexist"), RESEARCH)["code"] == "unknown_session"


def test_intent_must_be_granted(env):
    b = env.broker()
    g = env.grant(intents=["http_head"])
    b.activate_session(g)
    assert b.handle(proposal(g["payload"]["session_id"]), RESEARCH)["code"] == "intent"
    b.stop()


def test_host_must_be_in_grant_subset(env):
    b = env.broker()
    g = env.grant(hosts=["app.example.com"])
    b.activate_session(g)
    sid = g["payload"]["session_id"]
    assert b.handle(proposal(sid, url="https://api.example.com/x"), RESEARCH)["code"] == "scope"
    b.stop()


def test_request_budget(env):
    t = FakeTransport()
    b = env.broker(t)
    g = env.grant(max_requests=3)
    b.activate_session(g)
    sid = g["payload"]["session_id"]
    codes = [b.handle(proposal(sid), RESEARCH).get("code") for _ in range(5)]
    assert codes == [None, None, None, "budget", "budget"] and len(t.calls) == 3
    b.stop()


def test_rate_limit_and_refill(env):
    env.write_policy(session_cap=2)
    t = FakeTransport()
    b = env.broker(t)
    g = env.grant()
    b.activate_session(g)
    sid = g["payload"]["session_id"]
    assert [b.handle(proposal(sid), RESEARCH).get("code") for _ in range(3)] == [None, None, "rate"]
    env.clock.advance(1.0)                              # 1 token/s
    assert b.handle(proposal(sid, ts=env.clock.t), RESEARCH)["ok"]
    assert len(t.calls) == 3
    b.stop()


def test_denied_by_gate_refunds_rate_token(env):
    env.write_policy(session_cap=1)
    b = env.broker()
    g = env.grant()
    b.activate_session(g)
    sid = g["payload"]["session_id"]
    assert b.handle(proposal(sid, headers={"Referer": "https://evil.example.net/"}), RESEARCH)["code"] == "gate_hold"
    assert b.handle(proposal(sid), RESEARCH)["ok"]
    b.stop()


def test_expiry_ends_session(running):
    env, b, t, sid = running
    env.clock.advance(3601)
    assert b.handle(proposal(sid, ts=env.clock.t), RESEARCH)["code"] == "expired"


def test_revocation_scopes(env):
    b = env.broker()
    g1, g2, g3 = env.grant(), env.grant(), env.grant()
    for g in (g1, g2, g3):
        assert b.activate_session(g)["ok"]
    s1, s2, s3 = (g["payload"]["session_id"] for g in (g1, g2, g3))
    assert b.revoke(env.revocation("session", s1))["revoked_sessions"] == [s1]
    assert b.revoke(env.revocation("grant", g2["payload"]["grant_id"]))["revoked_sessions"] == [s2]
    assert b.handle(proposal(s1), RESEARCH)["code"] == "revoked"
    assert b.handle(proposal(s3), RESEARCH)["ok"]
    assert b.revoke(env.revocation("all"))["revoked_sessions"] == [s3]
    assert b.handle(proposal(s3), RESEARCH)["code"] == "revoked"
    late = env.grant(issued_at=env.clock.t - 10)       # issued before "all" → covered
    assert b.activate_session(late)["code"] == "revoked"
    env.clock.advance(5)
    assert b.activate_session(env.grant())["ok"]       # issued after "all" → allowed
    b.stop()


def test_research_uid_constant_is_not_root():
    assert RESEARCH_UID != 0
