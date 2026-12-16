# Copyright 2026 Bunyawat Dechanon (ElmatadorZ)
# SPDX-License-Identifier: Apache-2.0
"""Ed25519 authority: forged, altered, rolled-back or type-confused records are
refused; the Broker holds verify-only capability; research cannot forge T1."""
from __future__ import annotations

import ast
import copy
import json
from pathlib import Path

import pytest

from genesis_broker.errors import StartupRefused
from genesis_security.tiers import Tier
from genesis_owner import OwnerSigner, generate_keypair

from .conftest import OWNER_UID, RESEARCH, RESEARCH_UID, T0, proposal

PKG = Path(__file__).resolve().parents[2] / "genesis_broker"


def _flip(env_: dict) -> dict:
    e = copy.deepcopy(env_)
    e["payload"]["max_requests" if "max_requests" in e["payload"] else "issued_at"] += 1
    return e


# ── policy ──
def test_tampered_policy_refuses_start(env):
    p = json.loads(env.policy_path.read_text())
    p["payload"]["hosts"].append({"host": "evil.example.net", "ports": [443]})
    env.policy_path.write_text(json.dumps(p))
    with pytest.raises(StartupRefused, match="signature"):
        env.broker()


def test_policy_signed_by_unknown_key_refuses(env, tmp_path):
    k, _ = generate_keypair(tmp_path / "mallory", "owner-2026")       # same key_id, different key
    p = OwnerSigner.load(k, "owner-2026").sign("broker_policy", env.policy_payload())
    env.policy_path.write_text(json.dumps(p))
    with pytest.raises(StartupRefused, match="signature"):
        env.broker()


def test_revoked_key_id_refuses(env):
    t = json.loads(env.trusted.read_text())
    t["keys"]["owner-2027"] = t["keys"]["owner-2026"]
    t["revoked"] = ["owner-2026"]
    env.trusted.write_text(json.dumps(t))
    with pytest.raises(StartupRefused, match="revoked"):
        env.broker()


def test_policy_rollback_and_equivocation_refused(env):
    env.write_policy(version=3)
    env.broker().stop()
    env.write_policy(version=2)
    with pytest.raises(StartupRefused, match="rollback"):
        env.broker()
    env.write_policy(version=3, hosts=["app.example.com"])            # same version, new content
    with pytest.raises(StartupRefused, match="equivocation"):
        env.broker()
    env.write_policy(version=4, hosts=["app.example.com"])
    env.broker().stop()


@pytest.mark.parametrize("bad", [
    {"hosts": ["*.example.com"]}, {"hosts": ["10.0.0.1"]}, {"hosts": ["Example.com"]},
    {"intents": ["http_post"]}, {"ports": [0]},
])
def test_policy_content_rules(env, bad):
    env.write_policy(**bad)
    with pytest.raises(StartupRefused):
        env.broker()


def test_type_confusion_refused(running):
    """A signed grant presented as a revocation (or policy) must not verify."""
    env, b, _, _ = running
    g = env.grant()
    assert b.revoke(g)["code"] == "signature"
    assert b.update_policy(g)["code"] == "signature"
    g2 = copy.deepcopy(g)
    g2["payload"]["type"] = "revocation"
    assert b.revoke(g2)["code"] == "signature"


@pytest.mark.parametrize("mutate", [
    lambda e: _flip(e),
    lambda e: {**e, "sig": "AAAA"},
    lambda e: {**e, "sig": 123},
    lambda e: {**e, "key_id": "nope"},
    lambda e: {**e, "extra": 1},
    lambda e: {"payload": e["payload"], "key_id": e["key_id"]},
])
def test_grant_signature_attacks(running, mutate):
    env, b, _, _ = running
    assert b.activate_session(mutate(env.grant()))["code"] == "signature"


# ── grant content ──
@pytest.mark.parametrize("over", [
    {"expires_at": T0 + 8 * 3600 + 10},                  # > 8 h window
    {"hosts": ["app.example.com", "evil.example.net"]},  # not a subset
    {"hosts": []},
    {"intents": ["http_post"]},
    {"policy_version": 2},
    {"peer_uid": OWNER_UID},                             # bound to the wrong identity
    {"expires_at": T0 - 5, "not_before": T0 - 100},      # already expired
    {"max_requests": 0},
])
def test_grant_content_rules(running, over):
    env, b, _, _ = running
    r = b.activate_session(env.grant(**over))
    assert r["ok"] is False and r["code"] == "grant"


def test_grant_extra_field_rejected(running):
    env, b, _, _ = running
    env_ = env.signer.sign("session_grant", {**env.grant()["payload"], "tier": 0})
    assert b.activate_session(env_)["code"] == "grant"       # exact-keys check


# ── authority: what tier does the gate see? ──
def test_gate_context_comes_from_broker_not_proposal(running):
    env, b, t, sid = running
    seen = []
    real = b.gate.pre_tool_call
    b.gate.pre_tool_call = lambda tool, args, ctx: (seen.append((tool, args, ctx)), real(tool, args, ctx))[1]
    assert b.handle(proposal(sid), RESEARCH)["ok"]
    tool, args, ctx = seen[0]
    assert set(args) == {"url", "headers"}
    assert ctx["agent"] == f"research:{sid}" and ctx["origin_tier"] == Tier.T2      # F1
    assert ctx["touches_private"] is True                                          # F6
    assert b.handle(proposal(sid, origin_tier=0), RESEARCH)["code"] == "schema"
    assert len(seen) == 1


# ── verify-only capability (static evidence) ──
def _sources():
    return {p.name: p.read_text() for p in PKG.glob("*.py")}


def test_broker_package_has_no_private_key_capability():
    for name, src in _sources().items():
        assert "Ed25519PrivateKey" not in src, name
        assert "private_bytes" not in src and ".sign(" not in src, name


def test_broker_package_never_imports_owner_package():
    for name, src in _sources().items():
        for node in ast.walk(ast.parse(src)):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                mods = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""]
                assert not any(m.startswith("genesis_owner") for m in mods), name


def test_research_uid_must_differ(env):
    from fake_transport import FakeTransport

    from genesis_broker import Broker
    for uid in (OWNER_UID, 0):                      # same as owner, or same as broker (root)
        with pytest.raises(StartupRefused, match="dedicated UID|root"):
            Broker(env.config(research_uid=uid), FakeTransport()).start()
    assert RESEARCH_UID != OWNER_UID
