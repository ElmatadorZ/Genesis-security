# Copyright 2026 Bunyawat Dechanon (ElmatadorZ)
# SPDX-License-Identifier: Apache-2.0
"""Owner-signed Broker policy: exact hosts, explicit ports, intents, rate limits.

v1 rules (owner decisions, Phase 0.7):
  * exact hosts only — no wildcard authorization, no IP literals
  * https only, every host lists its ports explicitly
  * intents ⊆ {http_get, http_head}
  * version is monotonic per policy_id (rollback and equivocation refused)
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from .canonical import canonical
from .errors import Deny

INTENTS_V1 = frozenset({"http_get", "http_head"})
MAX_SESSION_S = 8 * 3600
ID_RE = re.compile(r"^[A-Za-z0-9_\-]{8,64}$")
_LABEL = re.compile(r"^[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?$")


def valid_exact_host(h: object) -> bool:
    """Lowercase ASCII DNS name (punycode allowed), ≥2 labels, no wildcard,
    no trailing dot, top label not numeric — so IP literals never qualify."""
    if not isinstance(h, str) or not h or len(h) > 253 or h != h.lower() or h.endswith("."):
        return False
    labels = h.split(".")
    if len(labels) < 2 or not all(_LABEL.match(lab) for lab in labels):
        return False
    return not labels[-1].isdigit() and any(c.isalpha() for c in labels[-1])


def _exact_keys(d: object, keys: set[str], what: str) -> dict:
    if not isinstance(d, dict) or set(d) != keys:
        got = sorted(d) if isinstance(d, dict) else type(d).__name__
        raise Deny("policy", f"{what} must have exactly {sorted(keys)}, got {got}")
    return d


def _int(v: object, lo: int, hi: int, what: str) -> int:
    if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
        raise Deny("policy", f"{what} must be an int in [{lo}, {hi}]")
    return v


def _num(v: object, lo: float, hi: float, what: str) -> float:
    if not isinstance(v, (int, float)) or isinstance(v, bool) or not lo <= v <= hi:
        raise Deny("policy", f"{what} must be a number in [{lo}, {hi}]")
    return float(v)


@dataclass(frozen=True)
class Bucket:
    capacity: int
    per_s: float


@dataclass(frozen=True)
class BrokerPolicy:
    policy_id: str
    version: int
    issued_at: float
    hosts: dict[str, frozenset[int]]
    intents: frozenset[str]
    session_rate: Bucket
    host_rate: Bucket
    max_session_s: int
    digest: str

    @classmethod
    def parse(cls, p: dict) -> "BrokerPolicy":
        _exact_keys(p, {"type", "policy_id", "version", "issued_at", "hosts", "intents", "rate",
                        "max_session_s"}, "policy")
        if not isinstance(p["policy_id"], str) or not ID_RE.match(p["policy_id"]):
            raise Deny("policy", "bad policy_id")
        hosts: dict[str, frozenset[int]] = {}
        if not isinstance(p["hosts"], list) or not 1 <= len(p["hosts"]) <= 256:
            raise Deny("policy", "hosts must be a list of 1..256 entries")
        for h in p["hosts"]:
            _exact_keys(h, {"host", "ports"}, "host entry")
            if not valid_exact_host(h["host"]):
                raise Deny("policy", f"not an exact hostname: {str(h['host'])[:80]!r}")
            if h["host"] in hosts:
                raise Deny("policy", f"duplicate host {h['host']}")
            if not isinstance(h["ports"], list) or not 1 <= len(h["ports"]) <= 8:
                raise Deny("policy", f"{h['host']}: ports must list 1..8 explicit ports")
            hosts[h["host"]] = frozenset(_int(x, 1, 65535, "port") for x in h["ports"])
        if not isinstance(p["intents"], list) or not p["intents"]:
            raise Deny("policy", "intents must be a non-empty list")
        intents = frozenset(p["intents"])
        if not intents <= INTENTS_V1:
            raise Deny("policy", f"intents outside v1 allowlist: {sorted(intents - INTENTS_V1)}")
        r = _exact_keys(p["rate"], {"session", "host"}, "rate")
        buckets = []
        for name in ("session", "host"):
            b = _exact_keys(r[name], {"capacity", "per_s"}, f"rate.{name}")
            buckets.append(Bucket(_int(b["capacity"], 1, 100, f"rate.{name}.capacity"),
                                  _num(b["per_s"], 0.001, 10.0, f"rate.{name}.per_s")))
        return cls(policy_id=p["policy_id"],
                   version=_int(p["version"], 1, 2**53, "version"),
                   issued_at=_num(p["issued_at"], 0, 2**40, "issued_at"),
                   hosts=hosts, intents=intents, session_rate=buckets[0], host_rate=buckets[1],
                   max_session_s=_int(p["max_session_s"], 60, MAX_SESSION_S, "max_session_s"),
                   digest=hashlib.sha256(canonical(p)).hexdigest())
