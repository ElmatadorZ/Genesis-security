# Copyright 2026 Bunyawat Dechanon (ElmatadorZ)
# SPDX-License-Identifier: Apache-2.0
"""Owner-signed session grants and revocations.

A grant is bound to: one policy_id + version, one research peer UID, a host and
intent subset, a time window of at most 8 h, and a request budget. Each grant
can be activated exactly once, ever (consumed-grant ledger survives restarts),
and sessions live only in memory — after a restart the owner must sign a new
grant (C5).
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .errors import Deny
from .policy import ID_RE, MAX_SESSION_S, BrokerPolicy, _exact_keys, _int, _num

GRANT_KEYS = {"type", "grant_id", "session_id", "policy_id", "policy_version", "peer_uid", "hosts",
              "intents", "issued_at", "not_before", "expires_at", "max_requests"}
REVOCATION_KEYS = {"type", "revocation_id", "scope", "target", "issued_at"}


def _id(v: object, what: str) -> str:
    if not isinstance(v, str) or not ID_RE.match(v):
        raise Deny("grant", f"bad {what}")
    return v


@dataclass
class Session:
    grant_id: str
    session_id: str
    policy_id: str
    policy_version: int
    peer_uid: int
    hosts: frozenset[str]
    intents: frozenset[str]
    issued_at: float
    not_before: float
    expires_at: float
    max_requests: int
    epoch: str = ""
    state: str = "active"              # active | revoked | expired   (revoked/expired are terminal)
    mono_deadline: float = float("-inf")   # set at activation from the monotonic clock (F4)
    requests_used: int = 0
    nonces: dict[str, float] = field(default_factory=dict)

    @classmethod
    def from_grant(cls, g: dict, policy: BrokerPolicy, now: float) -> "Session":
        try:
            return cls._from_grant(g, policy, now)
        except Deny as d:
            raise Deny("grant", d.detail) from None

    @classmethod
    def _from_grant(cls, g: dict, policy: BrokerPolicy, now: float) -> "Session":
        _exact_keys(g, GRANT_KEYS, "session grant")
        s = cls(grant_id=_id(g["grant_id"], "grant_id"), session_id=_id(g["session_id"], "session_id"),
                policy_id=_id(g["policy_id"], "policy_id"),
                policy_version=_int(g["policy_version"], 1, 2**53, "policy_version"),
                peer_uid=_int(g["peer_uid"], 1, 2**31 - 1, "peer_uid"),
                hosts=frozenset(g["hosts"]) if isinstance(g["hosts"], list) else frozenset(),
                intents=frozenset(g["intents"]) if isinstance(g["intents"], list) else frozenset(),
                issued_at=_num(g["issued_at"], 0, 2**40, "issued_at"),
                not_before=_num(g["not_before"], 0, 2**40, "not_before"),
                expires_at=_num(g["expires_at"], 0, 2**40, "expires_at"),
                max_requests=_int(g["max_requests"], 1, 10_000, "max_requests"))
        if (s.policy_id, s.policy_version) != (policy.policy_id, policy.version):
            raise Deny("grant", "grant is for a different policy id/version than the one in force")
        if not s.hosts or not s.hosts <= set(policy.hosts):
            raise Deny("grant", "grant hosts must be a non-empty subset of the signed policy hosts")
        if not s.intents or not s.intents <= policy.intents:
            raise Deny("grant", "grant intents must be a non-empty subset of the policy intents")
        if s.expires_at <= s.not_before:
            raise Deny("grant", "expires_at must be after not_before")
        if s.expires_at - s.not_before > min(MAX_SESSION_S, policy.max_session_s):
            raise Deny("grant", "session window longer than the allowed maximum")
        if now >= s.expires_at:
            raise Deny("grant", "grant already expired")
        return s

    def time_expired(self, now_wall: float, now_mono: float) -> bool:
        """Expired by EITHER clock. Rolling the wall clock back cannot extend a session,
        because the monotonic deadline still runs out (F4)."""
        return now_wall >= self.expires_at or now_mono >= self.mono_deadline

    def latch_expiry(self, now_wall: float, now_mono: float) -> bool:
        """Expiry is terminal: once observed, the session never becomes active again."""
        if self.state == "active" and self.time_expired(now_wall, now_mono):
            self.state = "expired"
            return True
        return False


@dataclass(frozen=True)
class Revocation:
    revocation_id: str
    scope: str           # session | grant | all
    target: str
    issued_at: float

    @classmethod
    def parse(cls, r: dict) -> "Revocation":
        _exact_keys(r, REVOCATION_KEYS, "revocation")
        scope = r["scope"]
        if scope not in ("session", "grant", "all"):
            raise Deny("revocation", "scope must be session | grant | all")
        target = r["target"]
        if scope == "all":
            if target != "":
                raise Deny("revocation", "scope 'all' takes an empty target")
        else:
            target = _id(target, "target")
        return cls(_id(r["revocation_id"], "revocation_id"), scope, target,
                   _num(r["issued_at"], 0, 2**40, "issued_at"))

    def covers(self, s: Session) -> bool:
        if self.scope == "session":
            return s.session_id == self.target
        if self.scope == "grant":
            return s.grant_id == self.target
        return s.issued_at <= self.issued_at

    def covers_grant(self, g: dict) -> bool:
        if self.scope == "session":
            return g.get("session_id") == self.target
        if self.scope == "grant":
            return g.get("grant_id") == self.target
        issued = g.get("issued_at")
        return not isinstance(issued, (int, float)) or issued <= self.issued_at
