# Changelog

## Unreleased — Phase 1 prototype (branch `phase1/no-network-broker`, not merged)

- New `genesis_broker` package: Research Broker with **no network transport** (strict IPC schema,
  Ed25519 verify-only authority, session grants, revocation, single auth lock, rate limits,
  gate-configuration checks G1–G5, audit-failure halting, restart recovery, SO_PEERCRED identity)
- New `genesis_owner` package + `genesis-owner` CLI for owner-side signing (private key never on the Broker)
- Optional extra `broker = ["cryptography>=42"]`; the core `genesis_security` is unchanged and stays stdlib-only
- Docs: `docs/broker/architecture.md`, `docs/broker/phase1-test-report.md`

## 1.0.0 — 2026-11-20

First public release.

- L0–L5 gate with five hooks: external content, tool calls, agent messages, memory writes, skill loads
- 13 threat classes (GSX-01 … GSX-13)
- HMAC-signed agent envelopes with scope, hop budget, and taint propagation
- Append-only SHA-256 audit chain with file locking (POSIX + Windows) and rotation
- TOML policy, env-based key loading, fail-closed brain adapters for Claude (API) and Ollama (local)
- CLI: `demo`, `scan`, `verify-audit`, `keygen`, `pin`, `policy`
- Thai-aware injection scanning (handles NFKC splitting of สระอำ)
- Red-team hardened before release (see docs/redteam-report.md): 22 bypasses found across two rounds and fixed —
  wrapper breakout, URL/egress evasions, encoded and split secrets, `python -c` / `git -c`,
  agent message replay / misdelivery / staleness, memory rule phrasing, audit rewrite / truncation / deletion
- HMAC-keyed audit chain, `checkpoint` command, `verify-audit --checkpoint`
- `genesis-security redteam` command; red-team suite runs in CI
- 43 unit tests + 45 red-team cases, stdlib only
