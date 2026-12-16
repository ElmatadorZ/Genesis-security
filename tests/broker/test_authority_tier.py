# Copyright 2026 Bunyawat Dechanon (ElmatadorZ)
# SPDX-License-Identifier: Apache-2.0
"""F1 / F6 — authority semantics between Broker and core gate.

F1: every research action reaches the gate as T2, whatever the grant or proposal says.
F6: touches_private=True on every action, so once the session has received T3 content
the core's L3 lethal-trifecta rule HOLDs further egress — and with no HOLD approval in
Phase 1 (C4) that HOLD is a denial. Consequence: one allowed request per session.
"""
from __future__ import annotations

import ast
from pathlib import Path

from fake_transport import FakeTransport

from genesis_broker.broker import RESEARCH_TIER, TOUCHES_PRIVATE_V1
from genesis_security.tiers import Tier

from .conftest import RESEARCH, proposal

PKG = Path(__file__).resolve().parents[2] / "genesis_broker"


def _spy(b):
    seen = []
    real = b.gate.pre_tool_call

    def spy(tool, args, ctx):
        seen.append(dict(ctx))
        return real(tool, args, ctx)
    b.gate.pre_tool_call = spy
    return seen


def test_constants():
    assert RESEARCH_TIER == Tier.T2 and TOUCHES_PRIVATE_V1 is True


def test_broker_source_never_names_T0_or_T1():
    for p in PKG.glob("*.py"):
        for node in ast.walk(ast.parse(p.read_text())):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "Tier":
                assert node.attr not in ("T0", "T1"), f"{p.name} uses Tier.{node.attr}"


def test_every_action_reaches_gate_as_T2_private(env):
    b = env.broker()
    seen = _spy(b)
    for over in ({}, {"max_requests": 10_000}, {"intents": ["http_head"]}):
        g = env.grant(**over)
        assert b.activate_session(g)["ok"]
        b.handle(proposal(g["payload"]["session_id"], intent=(over.get("intents") or ["http_get"])[0]),
                 RESEARCH)
    assert seen and all(c["origin_tier"] == Tier.T2 and c["touches_private"] is True for c in seen)
    assert all(set(c) == {"origin_tier", "touches_private", "agent", "task_id"} for c in seen)
    b.stop()


def test_proposal_and_grant_cannot_carry_a_tier(running):
    env, b, t, sid = running
    for f in ("origin_tier", "tier", "touches_private", "ctx"):
        assert b.handle(proposal(sid, **{f: 1}), RESEARCH)["code"] == "schema"
    forged = env.signer.sign("session_grant", {**env.grant()["payload"], "origin_tier": 1})
    assert b.activate_session(forged)["code"] == "grant"
    assert t.calls == []


def test_t3_task_taint_triggers_core_lethal_trifecta(running):
    """First request is clean; its response is wrapped as T3 and taints the task; the
    second egress from the same task is HOLD (GSX-06) in the core → denied, not sent."""
    env, b, t, sid = running
    r1 = b.handle(proposal(sid), RESEARCH)
    assert r1["ok"] and r1["tier"] == 3
    assert b.gate.task_taint[sid] == Tier.T3
    r2 = b.handle(proposal(sid), RESEARCH)
    assert r2["code"] == "gate_hold" and "GSX-06" in r2["detail"]
    assert len(t.calls) == 1
    held = [e for e in env.audit_events() if e["event"] == "tool_call"
            and e["payload"]["verdict"]["verdict"] == "HOLD"]
    assert held and "lethal trifecta" in " ".join(held[-1]["payload"]["verdict"]["layer_trace"])


def test_taint_is_per_session(env):
    t = FakeTransport()
    b = env.broker(t)
    g1, g2 = env.grant(), env.grant()
    b.activate_session(g1)
    b.activate_session(g2)
    s1, s2 = g1["payload"]["session_id"], g2["payload"]["session_id"]
    assert b.handle(proposal(s1), RESEARCH)["ok"]
    assert b.handle(proposal(s1), RESEARCH)["code"] == "gate_hold"
    assert b.handle(proposal(s2), RESEARCH)["ok"]                  # other session still clean
    assert len(t.calls) == 2
    b.stop()


def test_hold_is_never_converted_to_allow(running):
    env, b, t, sid = running
    b.handle(proposal(sid), RESEARCH)
    for _ in range(5):
        assert b.handle(proposal(sid), RESEARCH)["code"] == "gate_hold"
    assert b.gate.owner_confirm is None and len(t.calls) == 1
