# Copyright 2026 Bunyawat Dechanon (ElmatadorZ)
# SPDX-License-Identifier: Apache-2.0
"""Restart, crash and audit-failure behaviour (C5, C7).

Acceptance: replay before AND after restart is refused; old sessions never
resume on their own; a crash between commit and send leaves an
outcome_unknown record; any audit failure halts the Broker."""
from __future__ import annotations

import json
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest
from fake_transport import FakeTransport

from genesis_broker.errors import StartupRefused
from genesis_security.audit import AuditTrail, derive_audit_key

from .conftest import RESEARCH, proposal

ROOT = Path(__file__).resolve().parents[2]


def test_restart_ends_sessions_and_blocks_replay(env):
    b = env.broker()
    g = env.grant()
    assert b.activate_session(g)["ok"]
    sid = g["payload"]["session_id"]
    raw = proposal(sid)
    assert b.handle(raw, RESEARCH)["ok"]
    assert b.handle(raw, RESEARCH)["code"] == "replay"         # before restart
    b.stop()

    b2 = env.broker()
    assert b2.epoch != b.epoch
    assert b2.handle(raw, RESEARCH)["code"] == "unknown_session"          # after restart
    assert b2.handle(proposal(sid), RESEARCH)["code"] == "unknown_session"  # fresh nonce, old session
    assert b2.activate_session(g)["code"] == "grant_consumed"            # grant can't be re-used
    g2 = env.grant()                                                     # owner signs a new grant
    assert b2.activate_session(g2)["ok"]
    assert b2.handle(raw.replace(sid.encode(), g2["payload"]["session_id"].encode()), RESEARCH)["ok"]
    b2.stop()


def test_single_instance_lock(env):
    b = env.broker()
    with pytest.raises(StartupRefused, match="another broker"):
        env.broker()
    b.stop()
    env.broker().stop()


def test_revocations_survive_restart(env):
    b = env.broker()
    pending = env.grant()                     # signed but never activated
    b.revoke(env.revocation("grant", pending["payload"]["grant_id"]))
    b.stop()
    b2 = env.broker()
    assert b2.activate_session(pending)["code"] == "revoked"
    b2.stop()


def test_tampered_revocation_ledger_refuses_start(env):
    b = env.broker()
    b.revoke(env.revocation("all"))
    b.stop()
    led = env.state / "revocations.jsonl"
    rec = json.loads(led.read_text())
    rec["payload"]["scope"] = "session"
    rec["payload"]["target"] = "s-nothing-here"
    led.write_text(json.dumps(rec) + "\n")
    with pytest.raises(StartupRefused, match="revocation ledger"):
        env.broker()


def test_tampered_audit_chain_refuses_start(env):
    b = env.broker()
    g = env.grant()
    b.activate_session(g)
    b.handle(proposal(g["payload"]["session_id"]), RESEARCH)
    b.stop()
    lines = env.audit.read_text().splitlines()
    e = json.loads(lines[1])
    e["payload"]["grant_id"] = "g-forged000000"
    lines[1] = json.dumps(e)
    env.audit.write_text("\n".join(lines) + "\n")
    with pytest.raises(StartupRefused, match="audit chain"):
        env.broker()


class _FailOn(AuditTrail):
    fail_event = ""

    def record(self, event, payload):
        if event == self.fail_event:
            raise OSError(f"injected failure on {event}")
        return super().record(event, payload)


def _failing(event):
    cls = type("F", (_FailOn,), {"fail_event": event})
    return lambda p, k: cls(p, key=derive_audit_key(k))


def test_result_audit_failure_halts_after_send(env):
    """C7: the request was committed (and here, sent) — the result cannot be
    recorded, so it is not evidence and the Broker stops taking work."""
    t = FakeTransport()
    b = env.broker(t, audit_factory=_failing("broker.transmission_result"))
    g = env.grant()
    b.activate_session(g)
    sid = g["payload"]["session_id"]
    r = b.handle(proposal(sid), RESEARCH)
    assert r["code"] == "result_unaudited" and "content" not in r and len(t.calls) == 1
    assert b.halted
    assert b.handle(proposal(sid), RESEARCH)["code"] == "halted" and len(t.calls) == 1
    b.stop()
    with pytest.raises(StartupRefused, match="HALTED"):
        env.broker()
    (env.state / "HALTED").unlink()                    # owner investigated and cleared it
    b3 = env.broker()
    assert len(b3.recovered) == 1                      # committed, result never recorded → outcome_unknown
    b3.stop()


def test_denial_audit_failure_halts(env):
    b = env.broker(audit_factory=_failing("broker.denied"))
    b.handle(b"{", RESEARCH)
    assert b.halted
    b.stop()


def test_gate_audit_failure_fails_closed(env):
    t = FakeTransport()
    b = env.broker(t, audit_factory=_failing("tool_call"))       # the core gate's own record
    g = env.grant()
    b.activate_session(g)
    assert b.handle(proposal(g["payload"]["session_id"]), RESEARCH)["code"] == "halted"
    assert t.calls == [] and b.halted
    b.stop()


CRASH_SCRIPT = textwrap.dedent("""
    import json, os, signal, sys, time
    sys.path.insert(0, sys.argv[2])
    from genesis_broker import Broker, BrokerConfig, PeerCred
    from genesis_broker.transport import TransportResult
    c = json.loads(open(sys.argv[1]).read())
    class Die:
        def send(self, req):
            os.kill(os.getpid(), signal.SIGKILL)        # crash between commit and send
            return TransportResult(200)
    cfg = BrokerConfig(state_dir=c["state"], trusted_keys_path=c["trusted"], policy_path=c["policy"],
                       audit_path=c["audit"], gate_key_path=c["gate_key"], research_uid=65534,
                       owner_uid=65533, clock=lambda: c["now"])
    b = Broker(cfg, Die()); b.start()
    assert b.activate_session(c["grant"])["ok"]
    b.handle(c["proposal"].encode(), PeerCred(1, 65534, 65534))
""")


def test_kill_9_between_commit_and_send(env, tmp_path):
    g = env.grant()
    sid = g["payload"]["session_id"]
    cfgf = tmp_path / "crash.json"
    cfgf.write_text(json.dumps({"state": str(env.state), "trusted": str(env.trusted),
                                "policy": str(env.policy_path), "audit": str(env.audit),
                                "gate_key": str(env.gate_key), "now": env.clock.t, "grant": g,
                                "proposal": proposal(sid).decode()}))
    script = tmp_path / "crash.py"
    script.write_text(CRASH_SCRIPT)
    p = subprocess.run([sys.executable, str(script), str(cfgf), str(ROOT)], capture_output=True, timeout=60)
    assert p.returncode == -9, p.stderr.decode()[-2000:]

    b = env.broker()                           # flock was released by the kernel on death
    assert len(b.recovered) == 1
    unknown = [e for e in env.audit_events() if e["event"] == "broker.outcome_unknown"]
    assert unknown[0]["payload"]["commit_id"] == b.recovered[0]
    assert b.handle(proposal(sid), RESEARCH)["code"] == "unknown_session"   # does not resume
    assert b.activate_session(g)["code"] == "grant_consumed"
    b.stop()
    b2 = env.broker()
    assert b2.recovered == []                  # recovery is recorded once, not repeated
    b2.stop()


def test_broker_requires_injected_transport(env):
    from genesis_broker import Broker
    with pytest.raises(StartupRefused, match="no transport"):
        Broker(env.config(), None)
    with pytest.raises(StartupRefused, match="no transport"):
        Broker(env.config(), object())


def test_key_file_permissions_enforced(env):
    env.gate_key.chmod(0o644)
    with pytest.raises(StartupRefused, match="group/other"):
        env.broker()
    env.gate_key.chmod(0o600)
    env.trusted.chmod(0o666)
    with pytest.raises(StartupRefused, match="writable"):
        env.broker()
