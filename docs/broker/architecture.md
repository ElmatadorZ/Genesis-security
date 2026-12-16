# Research Broker — Architecture & Security (Phase 1, no network)

Status: **Phase 1 prototype on branch `phase1/no-network-broker`. Not production ready. Not merged.**
Scope approved by the owner on 2026-12-16 ("Phase 1 Approved — Conditional").

## 1. What the Broker is

The Research Broker is a new trusted component that sits between an untrusted
research process and the outside world. It is the only place a research
*Proposal* can become an *action*. In Phase 1 it has **no network transport**:
every test runs against `tests/broker/fake_transport.py`, which opens no sockets.

```
 research process (uid R, own netns)          owner machine
        │  Proposal (JSON over AF_UNIX)               │ Ed25519 private key
        ▼                                             ▼ signed policy / grant / revocation
 ┌──────────────── Broker (uid B) ───────────────────────────────┐
 │ strict schema → SO_PEERCRED uid check → nonce/ts → scope       │
 │ ┌── auth_lock ────────────────────────────────────────────┐   │
 │ │ session live? revoked? policy version? scope re-check   │   │
 │ │ budget → rate tokens → EXISTING GenesisSecurityGate     │   │
 │ │ ALLOW only → audit "broker.authorization_committed"  ◀── linearization point
 │ └─────────────────────────────────────────────────────────┘   │
 │ transport.send (Phase 1: injected fake only) → audit result    │
 └────────────────────────────────────────────────────────────────┘
```

Packages:

| Package | Runs where | Holds |
| --- | --- | --- |
| `genesis_security` (core) | Broker | **unchanged** — gate, tiers, audit chain, scanner |
| `genesis_broker` | Broker uid | Ed25519 *public* keys only; gate HMAC key (0600) |
| `genesis_owner` | owner machine only | Ed25519 *private* key; `genesis-owner` CLI |

`cryptography` is an optional extra (`pip install genesis-security[broker]`);
the core remains stdlib-only.

## 2. Authority model

* **Only owner-signed records grant authority**: `broker_policy`, `session_grant`, `revocation`.
  Each is verified with Ed25519 over `DOMAIN || type || 0x00 || canonical_json(payload)`,
  so a record of one type can never verify as another.
* The Broker **cannot sign** (no private key, no signing code — enforced by a static test).
* A Proposal has a closed schema with **no field for tier, ctx, agent, tool or approval**.
  The gate context (`origin_tier=T1`, `agent=research:<session>`) is built by the Broker
  from the verified grant, never from the Proposal.
* The existing gate remains the only authorization authority. The Broker adds only
  *denials* in front of it; it never turns a gate BLOCK or HOLD into ALLOW.

### Gate construction rules (refuse to start if any fails)

| Rule | Requirement | Spike finding it closes |
| --- | --- | --- |
| G1 | `egress_allowlist` == exact signed hosts | wildcard strings never match |
| G2 | `owner_confirm is None` | C1: HOLD→ALLOW via callback |
| G3 | every research intent ∈ `egress_tools`; Proposal is URL-only | C2: bare-host bypass |
| G4 | `open_tools` empty | spike case 6 |
| G5 | explicit ports per host; research intents not irreversible | C3: gate ignores ports |

## 3. Owner design corrections C4–C7 (as implemented)

**C4 — No HOLD approval in Phase 1.** `owner_confirm` is `None` and the Broker treats
any verdict other than `ALLOW` (including `HOLD`) as a denial. With exact hosts and
GET/HEAD only, an in-scope request is `ALLOW` anyway. There is no approval channel
to attack because none exists.

**C5 — No automatic resume after restart.** Sessions live only in memory and carry the
Broker's random `epoch`. Every activated `grant_id` is written (fsync) to
`consumed_grants.jsonl` *before* the session exists, so the same grant can never be
activated again. After any restart the owner must sign a new grant. Old proposals
are refused (`unknown_session`) and their nonces are irrelevant.

**C6 — Process identity from the kernel.** Broker, research and owner each have a
dedicated uid. Each IPC connection's uid is read with `SO_PEERCRED`; the research
socket accepts only the research uid, the control socket only the owner uid, and
every grant is bound to `peer_uid`. A `session_id` is never treated as identity.
File modes are defence in depth (socket 0660 + group; socket dir not writable by
research); the peer-credential check is the decision. `spawn_research()` launches
the research process in a new, empty network namespace with no supplementary
groups and a scrubbed environment.

**C7 — Commit time ≠ transmission time.** The linearization point is the successful
write of `broker.authorization_committed` while holding `auth_lock`. Revocation takes
the same lock. Guarantee: *no action is committed after a revocation is applied.*
Non-guarantee: *an action committed just before a revocation may be transmitted
after it — revocation does not recall a committed action* (test R-2 shows this
ordering explicitly). Audit-failure rules:

| Failure | Result |
| --- | --- |
| commit record cannot be written | nothing is sent, tokens refunded, Broker **halts** |
| gate's own audit record fails | fail closed, nothing sent, Broker **halts** |
| result record fails after send | response withheld (not evidence), Broker **halts** |
| denial / start-up / revocation record fails | Broker **halts** |

A halt writes `state/HALTED`; the Broker refuses to start until the owner removes it.

## 4. Durable state (`state_dir`, mode 0700, broker uid)

| File | Purpose |
| --- | --- |
| `broker.lock` | `flock` single-instance lock (kernel releases it if the process dies) + pid/boot_id |
| `policy_hwm.json` | highest accepted version + digest per `policy_id` (rollback/equivocation refused) |
| `consumed_grants.jsonl` | every grant ever activated |
| `revocations.jsonl` | full signed revocation envelopes, re-verified at every start |
| `HALTED` | present ⇒ Broker will not start |

The tamper-evident audit chain is the existing `AuditTrail`; the Broker refuses to
start if it does not verify. On start, every commit with no recorded result is
marked `broker.outcome_unknown` once.

## 5. Limits (v1)

https only · exact hosts · explicit ports · GET/HEAD · no request body ·
≤64 KiB frames · ≤20 headers (hop-by-hop / Host / Proxy-* / X-Forwarded-* refused) ·
≤32 in-flight connections · session ≤8 h · per-session and per-host token buckets ·
per-session request budget · nonce window = `max_age_s` (300 s).

GET/HEAD are still treated as active requests that need explicit authorization:
they can have side effects on the server.

## 6. Platform

Linux and Python ≥ 3.12 only (`os.unshare` is 3.12+; on 3.11 the sandbox refuses to start rather than run without a network namespace) (`SO_PEERCRED`, `unshare(CLONE_NEWNET)`, `flock`). On Windows run the
Broker and research process under WSL2 or a Linux container.
