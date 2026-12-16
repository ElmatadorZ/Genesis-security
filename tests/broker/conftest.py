# Copyright 2026 Bunyawat Dechanon (ElmatadorZ)
# SPDX-License-Identifier: Apache-2.0
"""Shared fixtures: an owner keypair, a signed policy, a Broker wired to the
FakeTransport, and helpers to sign grants/revocations and build proposals."""
from __future__ import annotations

import json
import os
import secrets
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from fake_transport import FakeTransport  # noqa: E402

from genesis_broker import Broker, BrokerConfig, PeerCred  # noqa: E402
from genesis_owner import OwnerSigner, generate_keypair  # noqa: E402

RESEARCH_UID = 65534        # "nobody" — dedicated research identity in tests
RESEARCH_GID = 65534
OWNER_UID = 65533
OWNER_GID = 65533
T0 = 1_800_000_000.0
HOSTS = ["app.example.com", "api.example.com"]


class FakeClock:
    """Wall clock (`t`, callable) and monotonic clock (`m`, via .mono) for tests.
    advance() moves both, like real time; set_wall() moves only the wall clock,
    like an attacker or a bad NTP step (F4)."""
    def __init__(self, t: float = T0):
        self.t = t
        self.m = 1000.0

    def __call__(self) -> float:
        return self.t

    def mono(self) -> float:
        return self.m

    def advance(self, s: float) -> None:
        self.t += s
        self.m += s

    def set_wall(self, t: float) -> None:
        self.t = t


@dataclass
class Env:
    root: Path
    signer: OwnerSigner
    trusted: Path
    policy_path: Path
    gate_key: Path
    state: Path
    audit: Path
    clock: FakeClock
    policy_version: int = 1
    extra: dict[str, Any] = field(default_factory=dict)

    # ── owner-signed records ──
    def policy_payload(self, version: int = 1, hosts=None, ports=None, session_cap: int = 50,
                       host_cap: int = 100, intents=None) -> dict:
        hosts = hosts if hosts is not None else HOSTS
        return {"policy_id": "program-acme-01", "version": version, "issued_at": self.clock.t,
                "hosts": [{"host": h, "ports": ports or [443]} for h in hosts],
                "intents": intents or ["http_get", "http_head"],
                "rate": {"session": {"capacity": session_cap, "per_s": 1.0},
                         "host": {"capacity": host_cap, "per_s": 1.0}},
                "max_session_s": 8 * 3600}

    def write_policy(self, **kw) -> dict:
        env = self.signer.sign("broker_policy", self.policy_payload(**kw))
        self.policy_path.write_text(json.dumps(env))
        os.chmod(self.policy_path, 0o644)
        os.chown(self.policy_path, OWNER_UID, OWNER_GID)       # installed by the owner (F2)
        return env

    def grant(self, **over) -> dict:
        g = {"grant_id": "g-" + secrets.token_hex(6), "session_id": "s-" + secrets.token_hex(6),
             "policy_id": "program-acme-01", "policy_version": self.policy_version,
             "peer_uid": RESEARCH_UID, "hosts": list(HOSTS), "intents": ["http_get", "http_head"],
             "issued_at": self.clock.t, "not_before": self.clock.t - 1,
             "expires_at": self.clock.t + 3600, "max_requests": 100}
        g.update(over)
        return self.signer.sign("session_grant", g)

    def revocation(self, scope: str, target: str = "") -> dict:
        return self.signer.sign("revocation", {"revocation_id": "r-" + secrets.token_hex(6),
                                               "scope": scope, "target": target,
                                               "issued_at": self.clock.t})

    def config(self, **over) -> BrokerConfig:
        kw = dict(state_dir=self.state, trusted_keys_path=self.trusted, policy_path=self.policy_path,
                  audit_path=self.audit, gate_key_path=self.gate_key, research_uid=RESEARCH_UID,
                  owner_uid=OWNER_UID, clock=self.clock, monotonic=self.clock.mono)
        kw.update(over)
        return BrokerConfig(**kw)

    def broker(self, transport=None, start: bool = True, **kw) -> Broker:
        b = Broker(self.config(), transport if transport is not None else FakeTransport(), **kw)
        if start:
            b.start()
        return b

    def audit_events(self) -> list[dict]:
        out = []
        for p in sorted(self.audit.parent.glob(self.audit.name + "*")):
            if p.suffix == ".lock":
                continue
            out += [json.loads(line) for line in p.read_text().splitlines() if line.strip()]
        return out


def proposal(session_id: str, url: str = "https://app.example.com/v1/users/42", *, ts: float = T0,
             nonce: str | None = None, intent: str = "http_get", headers=None, **extra) -> bytes:
    d = {"v": 1, "session_id": session_id, "nonce": nonce or secrets.token_hex(16), "ts": ts,
         "intent": intent, "url": url, "headers": headers if headers is not None else {"Accept": "application/json"},
         "body": None, "purpose": "IDOR check on user object"}
    d.update(extra)
    return json.dumps(d).encode()


RESEARCH = PeerCred(pid=4242, uid=RESEARCH_UID, gid=RESEARCH_GID)


@pytest.fixture
def env(tmp_path: Path) -> Env:
    owner_dir = tmp_path / "owner"
    key_path, trusted = generate_keypair(owner_dir, "owner-2026")
    os.chown(trusted, OWNER_UID, OWNER_GID)                     # owner-installed (F2)
    signer = OwnerSigner.load(key_path, "owner-2026")
    gate_key = tmp_path / "gate.key"
    fd = os.open(gate_key, os.O_WRONLY | os.O_CREAT, 0o600)
    os.write(fd, secrets.token_hex(32).encode())
    os.close(fd)
    e = Env(root=tmp_path, signer=signer, trusted=trusted, policy_path=tmp_path / "policy.json",
            gate_key=gate_key, state=tmp_path / "state", audit=tmp_path / "audit" / "broker.jsonl",
            clock=FakeClock())
    e.write_policy()
    return e


@pytest.fixture
def running(env: Env):
    """(env, broker, transport, session_id) with one active session."""
    t = FakeTransport()
    b = env.broker(t)
    g = env.grant()
    r = b.activate_session(g)
    assert r["ok"], r
    yield env, b, t, g["payload"]["session_id"]
    b.stop()
