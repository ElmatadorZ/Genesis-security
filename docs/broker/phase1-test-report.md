# Phase 1 — No-Network Broker: Test Execution Report

## Round 2 remediation (after independent review of `c387505`)

Baselines kept: `22acb3f` (review 1) and `c387505` (review 2) are both unchanged ancestors of the head.

| Change | Tests added |
| --- | --- |
| F4: background clock monitor — idle rollback halts within 1 s; round-1 wording corrected | `test_clock.py` +4 (idle rollback halts with no request; no false halt while time passes; request after idle rollback refused; monitor thread stops with the Broker) |
| F5: denial tracking memory bound (`max_denial_keys`, overflow key per code, sanitised codes) | `test_denial_flood.py` +3 (10 000 distinct uids → ≤ 65 keys and every denial counted; overflow keeps classes separate; code sanitising) |

| Suite | Local (Linux, Python 3.13, root) |
| --- | --- |
| Broker suite | **205 passed, 1 xfailed** (206 collected = 199 + 7), 3 consecutive runs |
|   isolation (needs Linux + root + Python ≥ 3.12 + permission to create a network namespace) | 6 passed |
| Core under `unittest` | Ran 46, OK (expected failures=2) |
| Whole tree (pytest) | 249 passed, 3 xfailed |
| Red-team CLI | 45 cases, 0 security failures |

Note on the reviewer's environment: the 2 isolation failures reported in review 2 are `os.unshare(CLONE_NEWNET)`
being refused there (no CAP_SYS_ADMIN). They are not skipped by design, because a skip would hide exactly that
condition in CI. In CI the broker job runs them as root on GitHub-hosted Ubuntu runners.

## Remediation round 1 (after independent review of `22acb3f`)

Reviewed baseline `22acb3f` is unchanged and remains on the branch; fixes are follow-up commits.

| Suite | Count (local, Linux 6.18, Python 3.13.18, root) |
| --- | --- |
| Core unit tests (unchanged files) | 43 passed (+10 subtests) |
| Core known-gap tracking (`tests/test_known_core_gaps.py`, new) | 1 passed, 2 expected failures |
| Core under `unittest` (what the core CI job runs, no pytest/cryptography) | `Ran 46 tests … OK (expected failures=2)` |
| Broker suite `tests/broker/` | **198 passed, 1 xfailed** (199 collected) |
|   of which isolation (`test_isolation_ipc.py`, needs Linux + root + Python ≥3.12) | 6 passed |
| Whole tree (pytest) | 242 passed, 3 xfailed |
| Red-team CLI | 45 cases, 0 security failures (unchanged) |
| `git diff main -- genesis_security/` | empty |

**Count reconciliation** (the review found 184 vs 142):
`184` = whole tree at `ce846b8` (43 core + 141 broker passed). `142 passed, 1 xfailed` = broker suite at
`22acb3f` (143 collected; +1 test for the Python 3.12 refusal). Skynet's run of the same snapshot:
136 passed + 1 xfailed outside isolation, and of the 6 isolation tests 2 could not create a network namespace
in that environment (the remaining 4 do not need one). This round: 199 collected = 143 baseline
+ 26 root-of-trust + 7 authority + 9 clock + 8 flood + 4 ledger + 2 from splitting restructured tests
(`test_rate_limit_and_refill` → session + host variants; R-3 → multi-session + single-session).

**Restructured tests (F6 consequence, see architecture §7):** `test_request_budget`,
`test_rate_limit_and_refill` (now `…_session_bucket` and `…_host_bucket`), `test_R3_…`,
`test_full_flow_opens_no_inet_socket` assumed several allowed requests in one session, which F6 now
forbids. Each still checks the same mechanism (budget, refill, token bound under concurrency, zero inet
sockets); none was deleted.

---

## Baseline report (`ce846b8` / `22acb3f`)

Date: 2026-12-16 · Branch: `phase1/no-network-broker` (base `8573183`, v1.0.0)
Environment: Linux 6.18 (container, root), Python 3.13.18, pytest 9.1.1, cryptography 50.0.1
Raw evidence: [`evidence/`](evidence/) — full `pytest -v` log, red-team CLI output,
and the JSON the sandboxed research process printed about itself.

> This report is written by the implementer. It is **not** an independent review.
> Every result below comes from a run whose output is committed in `evidence/`.

## 1. Totals

| Suite | Result |
| --- | --- |
| Core unit tests (`tests/test_*.py`, unchanged) | **43 passed** (+10 subtests) — same as the Phase 0 baseline |
| Core red-team CLI (`genesis-security redteam`) | **45 cases, 0 security failures** (39 PASS, 6 MISS informational) — identical before and after this branch |
| New Broker tests (`tests/broker/`) | **141 passed, 1 xfailed (strict, documented gap)** |
| Whole tree | 184 passed, 1 xfailed |
| Stability | Broker suite run 3× back to back: 141/141 each time |
| Core diff | `git diff main -- genesis_security tests/test_*.py skill docs/adr` is **empty** |

### CI correction (added after first push)

The first push (`ce846b8`) turned CI **red** on all 6 matrix jobs. Core: 43 ok. But `unittest discover`
also imported the pytest-based broker modules without pytest or cryptography installed (9 import errors),
so the demo and red-team CI steps never ran. The local pytest run had hidden this. Fix (test infrastructure
only, no source change): `tests/broker/__init__.py` opts that package out of unittest discovery, and a
new `broker` CI job installs `.[broker]` + pytest and runs the suite as root so the isolation tests
execute (that step fails if any are skipped). The core job still installs **without** cryptography,
which keeps the packaging guarantee under continuous test.

The new job then failed on Python 3.11: `os.unshare` exists only from 3.12, so the sandbox's `preexec_fn` crashed. Fix (`5302184` → next commit): `spawn_research()` now refuses with `StartupRefused` on Python < 3.12 instead of crashing, a test covers that refusal, and the broker CI job runs on 3.12 and 3.13. The core still supports 3.11.

## 2. Acceptance criteria (owner's table) → evidence

| Area | Acceptance | Tests | Result |
| --- | --- | --- | --- |
| Gate Config | any rule violation ⇒ cannot start | `test_gate_compat::test_each_construction_rule_blocks_start` (6 cases, G1–G5) | pass |
| Authority | research cannot fake T1 | `test_ipc_schema::test_extra_fields_cannot_claim_authority` (7), `test_signing_authority::test_gate_context_comes_from_broker_not_proposal` | pass |
| Signing | forged / altered / rolled-back policy refused | `test_tampered_policy…`, `…unknown_key…`, `…revoked_key_id…`, `…rollback_and_equivocation…`, `…type_confusion…`, `…grant_signature_attacks` (6) | pass |
| Replay | refused before **and** after restart | `test_flow…::test_replay_same_nonce_refused`, `test_recovery::test_restart_ends_sessions_and_blocks_replay` | pass |
| IPC | malformed / oversized / unauthorized peer refused | `test_ipc_schema` (52), `test_isolation_ipc::test_end_to_end_isolation` (oversized, busy), `…same_group_intruder…` | pass |
| Revocation | R-1 … R-5 | `test_race` R1, R1-threaded, R2, R3, R4, R5 + 200-round stress | pass |
| Audit | audit failure ⇒ no network action | `test_race::test_R4…` (CPython audit hook: 0 inet connects), `test_recovery::test_result_audit_failure…`, `…gate_audit_failure…`, `…denial_audit_failure…` | pass |
| Recovery | crash ⇒ old session never resumes | `test_recovery::test_kill_9_between_commit_and_send` (real SIGKILL), `…single_instance_lock`, `…revocations_survive_restart`, `…tampered_*` | pass |
| Isolation | research has no network and no key | `test_isolation_ipc::test_end_to_end_isolation` (real uid 65534 in its own netns) | pass |
| Core regression | 45 red-team + 43 unit unchanged | see §1 | pass |
| No network capability | none exists in the Phase 1 runtime | `test_no_network` (static AST + dynamic audit hook) | pass |

## 3. Gate spike regression (Phase 0.7 §1), now run through the Broker

| # | Input | Bare gate (0.7) | Through Broker | Sent |
| --- | --- | --- | --- | --- |
| 1 | exact host | ALLOW | ALLOW | 1 |
| 2 | `*.example.com` | HOLD | denied `url` | 0 |
| 3 | unlisted host | HOLD | denied `scope` | 0 |
| 4 | bare host, non-egress tool | **ALLOW** | denied `url` (URL-only schema) | 0 |
| 5 | bare host, egress tool | HOLD | denied `url` | 0 |
| 6 | `open_tools` | **ALLOW** | Broker refuses to start (G4) | — |
| 7 | origin T3 | BLOCK | no tier field exists → `schema` | 0 |
| 8 | IP literal | HOLD | denied `url` | 0 |
| 9 | port 8443 | **ALLOW** | denied `scope` | 0 |

The three cases where the bare gate said ALLOW (4, 6, 9) are all closed by the Broker.

## 4. Isolation evidence (what the research process saw)

From `evidence/isolation-research-process-2026-12-16.json`, printed by the sandboxed process itself:

| Attempt | Outcome |
| --- | --- |
| identity | uid 65534, gid 65534, supplementary groups `[]`, `GENESIS_SECURITY_KEY` absent from env |
| authorized proposal over `research.sock` | ok, content returned as T3 `<untrusted>` |
| same proposal again | `replay` |
| connect to `control.sock` | `PermissionError` |
| TCP to 1.1.1.1:443 / 127.0.0.1 (broker-side listener) | `ENETUNREACH` (101) both |
| DNS lookup | `gaierror` |
| read gate key / owner private key / trusted keys / policy / state dir | `PermissionError` ×5 |
| write trusted keys, create file in socket dir, unlink socket | `PermissionError` ×3 |
| 10 MiB frame header | `oversized` (body never read) |
| 33rd concurrent connection | `busy` |

A second process with uid 65532 **in the research group** (so it can open the socket
file) was refused with `unauthorized_peer` by `SO_PEERCRED`, and the denial is in the audit chain.

## 5. Findings while building

1. **Core scanner does not URL-decode** (informational, core not modified).
   `scan_injection` scores `%20`/`+`-encoded injection text in a URL as clean. Recorded
   as a strict `xfail` (`test_known_gap_url_encoded_injection`) so it flips to a failure
   if the core changes. Impact is low for the Broker (it concerns text sent *to* a
   target, not text entering the agent), but it is the same class as red-team R6.
2. **`all` revocations need a time anchor.** Implemented as "covers every grant with
   `issued_at ≤ revocation.issued_at`", including grants signed but not yet activated.
3. **Revocation ordering is visible in the audit chain**: R-2 shows
   `committed → session_revoked → transmission_result`, which is exactly the C7 caveat.

## 6. Unresolved risks (explicit)

| Risk | Why still open | Mitigation now |
| --- | --- | --- |
| Compromised Broker can act anywhere inside the signed scope and forge evidence | Broker is trusted by design | short sessions, small Broker, owner reproduces findings before any report |
| Clock trust | expiry, nonce window and rate limit use the Broker host clock | run on a host with trusted NTP; not tested against clock attacks |
| Denial-audit flooding | an authorized research uid can generate many audited denials (disk growth) | 32-slot connection cap; per-session rate limits apply only after a session matches |
| Single-host trust | state dir, audit and keys on the same host as the Broker | owner should keep audit checkpoints off-host (existing core feature) |
| No real transport yet | DNS pinning, IP classification, TLS, redirects untested | Phase 2, separate owner approval |
| Isolation tests need root + Linux | namespaces/uid switching | skipped elsewhere; Windows must use WSL2/containers |
| Core still trusts caller-supplied `origin_tier` | core unchanged by mandate | the Broker is the only caller and builds ctx itself |
| Policy → asset list is human work | out of scope for code | owner signs exact hosts only |
| Test seams (`broker.hooks`) exist in the class | needed for R-1/R-2/R-5 ordering | in-process only; no IPC path sets them |

## 7. Not done (by mandate)

No real HTTP client or production transport · no real target requests · no active
testing · no core / Trust Tier changes · no second authorization system · no HOLD
approval · no merge into main · no production-readiness claim.
