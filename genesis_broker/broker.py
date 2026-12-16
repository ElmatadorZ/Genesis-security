# Copyright 2026 Bunyawat Dechanon (ElmatadorZ)
# SPDX-License-Identifier: Apache-2.0
"""The Research Broker (Phase 1, no network).

Proposal path (one request)
---------------------------
  outside auth_lock   size → strict schema → session exists → peer UID matches
                      grant (C6) → ts window + nonce (replay) → intent/host/port
                      pre-check
  inside auth_lock    session live + not revoked + policy version current →
                      scope re-check against the policy IN FORCE (R-5) →
                      request budget → rate tokens (session + host) →
                      existing gate.pre_tool_call → anything but ALLOW is a
                      denial (HOLD included, C4) → audit
                      "broker.authorization_committed"      ← LINEARIZATION POINT
  after the lock      transport.send → audit "broker.transmission_result"

C7 — what the linearization point does and does not promise
------------------------------------------------------------
Revocation takes the same auth_lock, so no action can be *committed* after a
revocation is applied. An action committed just before a revocation may still
be *transmitted* after it: revocation never recalls a committed action.

Audit-failure rule: if the commit record cannot be written, nothing is sent.
If any later audit write fails (result, denial, start-up), the Broker halts:
it writes a HALTED marker, stops accepting work, and refuses to start again
until the owner removes the marker.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from genesis_security.audit import AuditTrail, derive_audit_key
from genesis_security.tiers import Tier

from . import isolation
from .canonical import canonical
from .errors import Deny, StartupRefused
from .gatecfg import build_gate, validate_gate
from .peer import PeerCred
from .policy import BrokerPolicy
from .ratelimit import TokenBucket
from .schema import INTENT_METHOD, Proposal, parse_proposal
from .session import Revocation, Session
from .signing import TrustedKeys
from .store import StateDir
from .telemetry import Telemetry
from .transport import OutboundRequest, Transport, TransportResult

PROXY_ENV = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
             "http_proxy", "https_proxy", "all_proxy", "no_proxy")
DENIAL_CODE_RE = re.compile(r"^[a-z_]{1,32}$")
OVERFLOW_UID = "overflow"          # aggregate key once max_denial_keys distinct keys exist
RESEARCH_TIER = Tier.T2            # F1 — never T0/T1
TOUCHES_PRIVATE_V1 = True          # F6 — conservative default, no downgrade path in v1
SENSITIVE_HEADER_WORDS = ("cookie", "authorization", "token", "key", "secret", "session")


@dataclass
class BrokerConfig:
    state_dir: Path
    trusted_keys_path: Path
    policy_path: Path
    audit_path: Path
    gate_key_path: Path
    research_uid: int
    owner_uid: int
    max_age_s: float = 300.0
    max_nonces_per_session: int = 20_000
    max_response_bytes: int = 1 << 20
    clock: Callable[[], float] = field(default=time.time)          # wall clock (expiry, ts)
    monotonic: Callable[[], float] = field(default=time.monotonic)  # in-epoch durations (F4)
    clock_tolerance_s: float = 2.0      # wall-clock step-back tolerated before halting (F4)
    clock_monitor_interval_s: float = 1.0   # background check while idle (F4, round 2); 0 disables
    # F5 — bounded denial audit
    denial_burst: int = 20              # individual audit records per (peer uid, denial code) …
    denial_per_s: float = 0.2           # … refilled at this rate; the rest are counted
    denial_summary_interval_s: float = 60.0
    audit_budget_bytes: int = 512 << 20  # total size of the security audit chain
    audit_reserve_bytes: int = 8 << 20   # kept free for critical records (commit, result, halt …)
    telemetry_path: Optional[Path] = None   # default: <state_dir>/telemetry.jsonl
    telemetry_max_bytes: int = 8 << 20
    max_denial_keys: int = 256          # memory bound on (peer uid, code) tracking (F5, round 2)


class Broker:
    def __init__(self, config: BrokerConfig, transport: Transport, *,
                 gate_factory=build_gate,
                 audit_factory: Optional[Callable[[Path, bytes], AuditTrail]] = None):
        if transport is None or not isinstance(transport, Transport):
            raise StartupRefused("no transport injected — Phase 1 ships no network transport")
        self.cfg = config
        self.transport = transport
        self.gate_factory = gate_factory
        self.audit_factory = audit_factory
        self.state = StateDir(config.state_dir)
        self.clock = config.clock
        self.mono = config.monotonic
        self._wall_hwm = 0.0
        self._hwm_saved_at = 0.0
        self._max_offset = float("-inf")
        self._denial_lock = threading.RLock()
        self._denial_buckets: dict[tuple, TokenBucket] = {}
        self._suppressed: dict[tuple, dict] = {}
        self._summary_at: dict[tuple, float] = {}
        self._monitor: Optional[threading.Thread] = None
        self._monitor_stop = threading.Event()
        self.denial_overflow_events = 0
        self.telemetry = Telemetry(config.telemetry_path or Path(config.state_dir) / "telemetry.jsonl",
                                   config.telemetry_max_bytes)
        self.auth_lock = threading.Lock()          # the single linearization lock
        self._nonce_lock = threading.Lock()
        self.sessions: dict[str, Session] = {}
        self.session_buckets: dict[str, TokenBucket] = {}
        self.host_buckets: dict[str, TokenBucket] = {}
        self.revocations: list[Revocation] = []
        self.consumed_grants: set[str] = set()
        self.recovered: list[str] = []
        self.hooks: dict[str, Callable[..., None]] = {}   # test seams: before_lock, after_commit
        self.halted = False
        self.started = False
        self._seq = 0

    # ═════════════════════════ lifecycle ═════════════════════════
    def start(self) -> None:
        if self.started:
            return
        st = self.state
        st.ensure()
        if st.halted_marker.exists():
            raise StartupRefused("HALTED marker present — owner must investigate and remove it")
        st.acquire_instance_lock()
        try:
            self._start_locked()
        except BaseException:
            st.release_instance_lock()
            raise
        self.started = True
        if self.cfg.clock_monitor_interval_s > 0:
            self._monitor_stop.clear()
            self._monitor = threading.Thread(target=self._clock_monitor, name="broker-clock-monitor",
                                             daemon=True)
            self._monitor.start()

    def _start_locked(self) -> None:
        cfg, st = self.cfg, self.state
        isolation.check_identities(os.geteuid(), cfg.research_uid, cfg.owner_uid)
        try:
            key = bytes.fromhex(isolation.read_broker_secret(cfg.gate_key_path).decode("ascii").strip())
        except (ValueError, UnicodeDecodeError):
            raise StartupRefused("gate key file must be hex") from None
        if len(key) < 32:
            raise StartupRefused("gate key must be at least 32 bytes")
        self._gate_key = key
        self.keys = TrustedKeys.from_bytes(
            isolation.read_owner_file(cfg.trusted_keys_path, cfg.owner_uid, "trusted keys"))
        try:
            policy = self._verify_policy(json.loads(
                isolation.read_owner_file(cfg.policy_path, cfg.owner_uid, "signed policy")))
        except (Deny, ValueError) as e:
            raise StartupRefused(f"policy refused: {e}") from None
        self.audit = (self.audit_factory(cfg.audit_path, key) if self.audit_factory
                      else AuditTrail(cfg.audit_path, key=derive_audit_key(key)))
        ok, _ = self.audit.verify()
        if not ok:
            raise StartupRefused("audit chain does not verify — possible tampering")
        gate = self.gate_factory(policy, key, self.audit)
        validate_gate(gate, policy)
        for rec in st.read(st.revocations_ledger):
            try:
                self.revocations.append(Revocation.parse(self.keys.verify(rec, "revocation")))
            except Deny as e:
                raise StartupRefused(f"revocation ledger entry does not verify: {e}") from None
        self.consumed_grants = {str(r.get("grant_id")) for r in st.read(st.grants_ledger)}
        self.policy, self.gate = policy, gate
        hwm, now = st.read_clock_hwm(), self.clock()
        if now + cfg.clock_tolerance_s < hwm:
            raise StartupRefused(f"wall clock {now:.0f} is {hwm - now:.0f}s behind the persisted high-water "
                                 f"mark {hwm:.0f} — clock rollback; owner must investigate")
        self._wall_hwm = max(hwm, now)
        self._max_offset = now - self.mono()
        st.write_clock_hwm(self._wall_hwm)
        self._hwm_saved_at = self._wall_hwm
        for v in PROXY_ENV:
            os.environ.pop(v, None)
        self.epoch = secrets.token_hex(8)
        self.recovered = self._recover()
        self._audit_or_halt("broker.started", {"epoch": self.epoch, "policy_id": policy.policy_id,
                                               "policy_version": policy.version,
                                               "policy_digest": policy.digest,
                                               "outcome_unknown": self.recovered})
        if self.halted:
            raise StartupRefused("could not write the start-up audit record")

    def stop(self) -> None:
        self._monitor_stop.set()
        if self._monitor is not None:
            self._monitor.join(timeout=5)
            self._monitor = None
        if self.started:
            self.flush_denial_summaries()
        self.started = False
        self.state.release_instance_lock()

    def _recover(self) -> list[str]:
        """Committed actions with no recorded result are marked outcome_unknown:
        the request may or may not have left the machine before the crash."""
        committed, finished = [], set()
        for f in self.audit.files():
            with open(f, encoding="utf-8") as fh:
                for line in fh:
                    try:
                        e = json.loads(line)
                    except ValueError:
                        continue
                    cid = (e.get("payload") or {}).get("commit_id")
                    if e.get("event") == "broker.authorization_committed":
                        committed.append(cid)
                    elif e.get("event") in ("broker.transmission_result", "broker.outcome_unknown"):
                        finished.add(cid)
        unknown = [c for c in committed if c not in finished]
        for cid in unknown:
            self.audit.record("broker.outcome_unknown",
                              {"commit_id": cid, "reason": "broker stopped between commit and result"})
        return unknown

    # ═════════════════════════ owner operations ═════════════════════════
    def _verify_policy(self, envelope: object) -> BrokerPolicy:
        policy = BrokerPolicy.parse(self.keys.verify(envelope, "broker_policy"))
        self.state.accept_policy_version(policy.policy_id, policy.version, policy.digest)
        return policy

    def activate_session(self, envelope: object) -> dict:
        try:
            self._require_running()
            self._require_storage()
            g = self.keys.verify(envelope, "session_grant")
            with self.auth_lock:
                now = self.clock()
                self._check_clock_locked(now)
                s = Session.from_grant(g, self.policy, now)
                if s.peer_uid != self.cfg.research_uid:
                    raise Deny("grant", "grant peer_uid is not the configured research uid")
                if s.grant_id in self.consumed_grants:
                    raise Deny("grant_consumed", "this grant was already activated (restart ends sessions)")
                if s.session_id in self.sessions:
                    raise Deny("grant", "session_id already in use")
                if any(r.covers(s) for r in self.revocations):
                    raise Deny("revoked", "grant is covered by a revocation")
                self.state.append(self.state.grants_ledger,
                                  {"grant_id": s.grant_id, "session_id": s.session_id, "ts": now})
                self.consumed_grants.add(s.grant_id)
                s.epoch = self.epoch
                s.mono_deadline = self.mono() + (s.expires_at - now)
                self.audit.record("broker.session_activated",
                                  {"grant_id": s.grant_id, "session_id": s.session_id, "epoch": self.epoch,
                                   "hosts": sorted(s.hosts), "expires_at": s.expires_at})
                self.sessions[s.session_id] = s
                self.session_buckets[s.session_id] = TokenBucket(
                    self.policy.session_rate.capacity, self.policy.session_rate.per_s, self.mono)
            return {"ok": True, "session_id": s.session_id, "epoch": self.epoch}
        except Deny as d:
            return self._deny(d, None, None)
        except Exception as e:  # noqa: BLE001
            self._halt(f"state/audit write failed during activation: {e}")
            return {"ok": False, "code": "halted"}

    def revoke(self, envelope: object) -> dict:
        try:
            self._require_running(allow_halted=True)
            r = Revocation.parse(self.keys.verify(envelope, "revocation"))
            with self.auth_lock:                           # same lock as commit (C7)
                self.state.append(self.state.revocations_ledger, envelope)  # durable first
                self.revocations.append(r)
                hit = [s.session_id for s in self.sessions.values() if s.state == "active" and r.covers(s)]
                for sid in hit:
                    self.sessions[sid].state = "revoked"
                self._audit_or_halt("broker.session_revoked",
                                    {"revocation_id": r.revocation_id, "scope": r.scope, "sessions": hit})
            return {"ok": True, "revoked_sessions": hit}
        except Deny as d:
            return self._deny(d, None, None)
        except Exception as e:  # noqa: BLE001
            self._halt(f"revocation could not be persisted: {e}")
            return {"ok": False, "code": "halted"}

    def update_policy(self, envelope: object) -> dict:
        try:
            self._require_running()
            new = BrokerPolicy.parse(self.keys.verify(envelope, "broker_policy"))
            gate = self.gate_factory(new, self._gate_key, self.audit)
            validate_gate(gate, new)
            with self.auth_lock:
                self.state.accept_policy_version(new.policy_id, new.version, new.digest)
                self.policy, self.gate = new, gate
                self.host_buckets.clear()
                self._audit_or_halt("broker.policy_updated", {"policy_id": new.policy_id,
                                                              "policy_version": new.version,
                                                              "policy_digest": new.digest})
            return {"ok": True, "policy_version": new.version}
        except StartupRefused as e:
            return self._deny(Deny("policy", str(e)), None, None)
        except Deny as d:
            return self._deny(d, None, None)

    # ═════════════════════════ research proposals ═════════════════════════
    def handle(self, raw: bytes, peer: PeerCred) -> dict:
        sid: Optional[str] = None
        try:
            self._require_running()
            self._require_storage()
            if peer.uid != self.cfg.research_uid:
                raise Deny("unauthorized_peer", f"uid {peer.uid} is not the research uid")
            p = parse_proposal(raw)
            sid = p.session_id
            s = self.sessions.get(sid)
            if s is None:
                raise Deny("unknown_session", "no such session in this broker epoch")
            if peer.uid != s.peer_uid:
                raise Deny("unauthorized_peer", "peer uid does not match the session grant")
            self._check_freshness(s, p)
            self._check_scope(s, p, self.policy)               # fast pre-check, repeated in lock
            if "before_lock" in self.hooks:
                self.hooks["before_lock"](p)
            commit = self._authorize(s, p)                     # ← linearization point inside
        except Deny as d:
            return self._deny(d, sid, peer)
        return self._transmit(s, p, commit)

    def _check_freshness(self, s: Session, p: Proposal) -> None:
        now = self.clock()
        if abs(now - p.ts) > self.cfg.max_age_s:
            raise Deny("stale", f"proposal ts is {now - p.ts:.0f}s from broker clock")
        mono = self.mono()
        with self._nonce_lock:
            # Nonces are remembered for max_age_s of MONOTONIC time plus the clock
            # tolerance, so a wall-clock step back cannot shorten the replay window (F4).
            # A nonce only leaves the set once its ts could no longer pass the check above.
            for n, t in list(s.nonces.items()):
                if mono - t > 2 * self.cfg.max_age_s + self.cfg.clock_tolerance_s:
                    del s.nonces[n]
            if p.nonce in s.nonces:
                raise Deny("replay", "nonce already used in this session")
            if len(s.nonces) >= self.cfg.max_nonces_per_session:
                raise Deny("rate", "too many proposals in the replay window")
            s.nonces[p.nonce] = mono

    @staticmethod
    def _check_scope(s: Session, p: Proposal, policy: BrokerPolicy) -> None:
        if p.intent not in s.intents or p.intent not in policy.intents:
            raise Deny("intent", f"intent {p.intent} not granted")
        if p.host not in s.hosts or p.host not in policy.hosts:
            raise Deny("scope", f"host {p.host} not in signed scope")
        if p.port not in policy.hosts[p.host]:
            raise Deny("scope", f"port {p.port} not signed for {p.host}")

    def _authorize(self, s: Session, p: Proposal) -> dict:
        with self.auth_lock:
            now = self.clock()
            if self.halted:
                raise Deny("halted", "broker halted")
            self._check_clock_locked(now)
            if s.latch_expiry(now, self.mono()):
                self._audit_or_halt("broker.session_expired", {"session_id": s.session_id})
            if s.state == "active" and any(r.covers(s) for r in self.revocations):
                s.state = "revoked"
            if s.state != "active":
                raise Deny(s.state, "session not live")
            if now < s.not_before:
                raise Deny("not_yet_valid", "session not_before is in the future")
            if s.policy_version != self.policy.version or s.policy_id != self.policy.policy_id:
                raise Deny("policy_changed", "session was granted under a different policy version")
            self._check_scope(s, p, self.policy)               # R-5: against the policy in force
            if s.requests_used >= s.max_requests:
                raise Deny("budget", "session request budget exhausted")
            sb = self.session_buckets[s.session_id]
            hb = self.host_buckets.setdefault(
                p.host, TokenBucket(self.policy.host_rate.capacity, self.policy.host_rate.per_s, self.mono))
            if not sb.take():
                raise Deny("rate", "session rate limit")
            if not hb.take():
                sb.refund()
                raise Deny("rate", "host rate limit")
            try:
                v = self.gate.pre_tool_call(p.intent, {"url": p.url, "headers": p.headers},
                                            self._gate_ctx(s))
            except Exception as e:  # noqa: BLE001 — gate failure (e.g. its audit write) fails closed
                sb.refund(); hb.refund()
                self._halt_locked(f"gate raised: {type(e).__name__}: {e}")
                raise Deny("halted", "gate error") from None
            if v.verdict != "ALLOW":                           # HOLD is a denial (C4)
                sb.refund(); hb.refund()
                raise Deny(f"gate_{v.verdict.lower()}", f"{v.gsx} {v.reason}")
            self._seq += 1
            commit = {"commit_id": f"{self.epoch}-{self._seq}", "session_id": s.session_id,
                      "grant_id": s.grant_id, "policy_id": self.policy.policy_id,
                      "policy_version": self.policy.version, "method": INTENT_METHOD[p.intent],
                      "url": p.url, "port": p.port, "purpose": p.purpose,
                      "request_sha256": hashlib.sha256(canonical(
                          {"method": INTENT_METHOD[p.intent], "url": p.url, "headers": p.headers})).hexdigest()}
            try:
                self.audit.record("broker.authorization_committed", commit)   # LINEARIZATION POINT
            except Exception as e:  # noqa: BLE001
                sb.refund(); hb.refund()
                self._halt_locked(f"commit audit failed: {e}")
                raise Deny("audit_failed", "commit could not be recorded; nothing was sent") from None
            s.requests_used += 1
            return commit

    def _transmit(self, s: Session, p: Proposal, commit: dict) -> dict:
        if "after_commit" in self.hooks:
            self.hooks["after_commit"](commit)
        req = OutboundRequest(commit["commit_id"], commit["method"], p.url, p.host, p.port, dict(p.headers))
        err: Optional[str] = None
        try:
            res = self.transport.send(req)
            if not isinstance(res, TransportResult):
                raise TypeError("transport returned a non-TransportResult")
        except Exception as e:  # noqa: BLE001
            res, err = TransportResult(0), f"{type(e).__name__}: {e}"[:200]
        body = res.body[: self.cfg.max_response_bytes]
        evidence = {"commit_id": commit["commit_id"], "status": res.status, "error": err,
                    "body_sha256": hashlib.sha256(res.body).hexdigest(), "body_len": len(res.body),
                    "truncated": len(res.body) > len(body),
                    "headers": self._redact_headers(res.headers),
                    "request_sha256": commit["request_sha256"], "grant_id": commit["grant_id"],
                    "policy_version": commit["policy_version"], "epoch": self.epoch,
                    "result_at": self.clock()}
        try:
            self.audit.record("broker.transmission_result", evidence)
            tainted, _ = self.gate.on_external_content(f"broker:{commit['commit_id']}",
                                                       self.gate._redact(body.decode("utf-8", "replace")),
                                                       task_id=s.session_id)
        except Exception as e:  # noqa: BLE001 — sent but unrecorded: stop taking work (C7)
            self._halt(f"result audit failed after transmission: {e}")
            return {"ok": False, "code": "result_unaudited", "commit_id": commit["commit_id"],
                    "detail": "request was committed and may have been sent; result is not evidence"}
        return {"ok": True, "commit_id": commit["commit_id"], "evidence": evidence,
                "content": tainted.value, "tier": int(tainted.tier)}

    # ═════════════════════════ helpers ═════════════════════════
    @staticmethod
    def _gate_ctx(s: Session) -> dict:
        """Gate context for a research action — built ONLY here, never from a Proposal.

        F1: a research agent is at most T2 ("verified internal agent"). An owner-signed
        grant authorises the session; it does not turn the agent into an owner
        message (T1). F6: touches_private=True is the v1 conservative default, so the
        core's L3 lethal-trifecta rule applies once the session has seen T3 content.
        """
        return {"origin_tier": RESEARCH_TIER, "touches_private": TOUCHES_PRIVATE_V1,
                "agent": f"research:{s.session_id}", "task_id": s.session_id}

    @staticmethod
    def _redact_headers(h: dict[str, str]) -> dict[str, str]:
        return {k: ("[REDACTED]" if any(w in k.lower() for w in SENSITIVE_HEADER_WORDS) else str(v)[:512])
                for k, v in list(h.items())[:50]}

    def _clock_monitor(self) -> None:
        """F4 round 2: check the clock while idle, so a step back halts the Broker within
        clock_monitor_interval_s even if no proposal or activation arrives."""
        while not self._monitor_stop.wait(self.cfg.clock_monitor_interval_s):
            if self.halted:
                return
            with self.auth_lock:
                try:
                    self._check_clock_locked(self.clock())
                except Deny:
                    return                      # already halted + recorded

    def _check_clock_locked(self, now: float) -> None:
        """F4 rollback detection.

        In-process: (wall - monotonic) only grows (forward NTP steps raise it; time
        passing leaves it unchanged), so a drop of more than clock_tolerance_s means the
        wall clock was stepped back — even if it happened while the Broker was idle.
        Across restarts/reboots (monotonic restarts): the persisted wall high-water mark.
        """
        offset = now - self.mono()
        floor = max(self._max_offset, self._wall_hwm - now + offset)
        if offset + self.cfg.clock_tolerance_s < floor:
            self._halt(f"wall clock stepped back {floor - offset:.1f}s (tolerance {self.cfg.clock_tolerance_s}s)")
            self._audit_or_halt("broker.clock_rollback", {"wall": now, "step_back_s": round(floor - offset, 3)})
            raise Deny("halted", "clock rollback detected")
        self._max_offset = max(self._max_offset, offset)
        if now > self._wall_hwm:
            self._wall_hwm = now
            if now - self._hwm_saved_at >= 1.0:
                self.state.write_clock_hwm(now)
                self._hwm_saved_at = now

    def _require_running(self, allow_halted: bool = False) -> None:
        if not self.started:
            raise Deny("not_started", "broker not started")
        if self.halted and not allow_halted:
            raise Deny("halted", "broker halted — owner action required")

    def _deny(self, d: Deny, sid: Optional[str], peer: Optional[PeerCred]) -> dict:
        """F5: every denial goes to droppable telemetry in full. The security audit gets
        the first `denial_burst` records per (peer uid, code) and then a token-bucket
        trickle; the rest are COUNTED and written as broker.denied_summary, so no denial
        class ever disappears from the evidence and no class can starve another."""
        resp = {"ok": False, "code": d.code, "detail": d.detail}
        if not self.started or d.code in ("halted", "not_started"):
            return resp
        uid = peer.uid if peer else None
        now_m = self.mono()
        rec = {"code": d.code, "detail": d.detail, "session_id": sid, "peer_uid": uid}
        self.telemetry.write({"ts": self.clock(), **rec})
        code = d.code if DENIAL_CODE_RE.match(d.code) else "invalid_code"
        with self._denial_lock:
            key = (uid, code)
            if key not in self._denial_buckets and len(self._denial_buckets) >= self.cfg.max_denial_keys:
                # F5 round 2: tracking table full → fold into one overflow key per code.
                # The code survives, the count survives (summary), only the uid is lost
                # (it stays in telemetry). Codes are a fixed finite set, so memory is
                # bounded by max_denial_keys + |codes|.
                if self.denial_overflow_events == 0:
                    self._audit_or_halt("broker.denial_tracking_overflow",
                                        {"max_denial_keys": self.cfg.max_denial_keys, "first_uid": uid})
                self.denial_overflow_events += 1
                key = (OVERFLOW_UID, code)
            b = self._denial_buckets.get(key)
            if b is None:
                b = self._denial_buckets[key] = TokenBucket(self.cfg.denial_burst, self.cfg.denial_per_s,
                                                            self.mono)
                self._summary_at[key] = now_m
            if b.take():
                if self._require_storage(raise_=False):
                    self._audit_or_halt("broker.denied", rec)
            else:
                sup = self._suppressed.setdefault(key, {"count": 0, "first_ts": self.clock()})
                sup["count"] += 1
                sup["last_ts"] = self.clock()
            if key in self._suppressed and now_m - self._summary_at[key] >= self.cfg.denial_summary_interval_s:
                self._write_summary(key)
        return resp

    def _write_summary(self, key: tuple) -> None:
        sup = self._suppressed.pop(key, None)
        self._summary_at[key] = self.mono()
        if sup:
            self._audit_or_halt("broker.denied_summary", {"peer_uid": key[0], "code": key[1], **sup})

    def flush_denial_summaries(self) -> None:
        with self._denial_lock:
            for key in list(self._suppressed):
                self._write_summary(key)

    def _free_bytes(self) -> int:
        st = os.statvfs(Path(self.cfg.audit_path).parent)
        return st.f_bavail * st.f_frsize

    def _require_storage(self, raise_: bool = True) -> bool:
        """F5: stop taking work while there is still room for the critical records
        (commit, result, revocation, halt). The last `audit_reserve_bytes` of the
        audit budget, and of the disk, are never spent on routine events."""
        if self.halted:
            if raise_:
                raise Deny("halted", "broker halted")
            return False
        used = sum(f.stat().st_size for f in self.audit.files())
        free = self._free_bytes()
        reserve = self.cfg.audit_reserve_bytes
        if used + reserve <= self.cfg.audit_budget_bytes and free >= reserve:
            return True
        self._halt(f"audit storage low: used={used} budget={self.cfg.audit_budget_bytes} free={free}")
        self.flush_denial_summaries()
        self._audit_or_halt("broker.storage_exhausted", {"used_bytes": used, "free_bytes": free,
                                                         "budget_bytes": self.cfg.audit_budget_bytes,
                                                         "reserve_bytes": reserve})
        if raise_:
            raise Deny("halted", "audit storage low — owner action required")
        return False

    def _audit_or_halt(self, event: str, payload: dict[str, Any]) -> None:
        try:
            self.audit.record(event, payload)
        except Exception as e:  # noqa: BLE001
            self._halt(f"audit write failed for {event}: {e}")

    def _halt(self, reason: str) -> None:
        self.halted = True
        try:
            self.state.write_halted(reason)
        except OSError:
            pass

    _halt_locked = _halt
