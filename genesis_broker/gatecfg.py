# Copyright 2026 Bunyawat Dechanon (ElmatadorZ)
# SPDX-License-Identifier: Apache-2.0
"""Build the EXISTING GenesisSecurityGate for the Broker and prove its
configuration is one where the Broker cannot widen anything.

The five construction rules come from the Phase 0.7 gate spike:
  G1  egress_allowlist == the exact hosts in the owner-signed policy
  G2  owner_confirm is None — a HOLD can never be turned into ALLOW (C1, C4)
  G3  every research intent is an egress tool (closes the bare-host bypass, C2)
  G4  open_tools is empty (no tool may bypass the allowlist)
  G5  every host has explicit ports and the Broker owns the port check (C3)
Any violation → StartupRefused. The core gate itself is not modified.
"""
from __future__ import annotations

from genesis_security.audit import AuditTrail
from genesis_security.gate import GenesisSecurityGate
from genesis_security.policy import Policy

from .errors import StartupRefused
from .policy import INTENTS_V1, BrokerPolicy, valid_exact_host

RESEARCH_TOOLS = frozenset(INTENTS_V1)


def build_gate(policy: BrokerPolicy, hmac_key: bytes, audit: AuditTrail) -> GenesisSecurityGate:
    base = Policy.default()                      # keep the shipped secret patterns + limits
    gp = Policy(egress_allowlist=set(policy.hosts), egress_tools=set(RESEARCH_TOOLS),
                open_tools=set(), irreversible_tools=set(base.irreversible_tools),
                shell_allowlist=set(), shell_deny_args={}, hop_budget=base.hop_budget,
                quarantine_after=base.quarantine_after, max_age_s=base.max_age_s,
                secret_patterns=list(base.secret_patterns))
    return GenesisSecurityGate(hmac_key, policy=gp, audit=audit, brain=None, owner_confirm=None)


def validate_gate(gate: GenesisSecurityGate, policy: BrokerPolicy) -> None:
    gp = gate.policy
    if gp.egress_allowlist != set(policy.hosts) or not all(valid_exact_host(h) for h in gp.egress_allowlist):
        raise StartupRefused("G1: gate egress_allowlist must equal the exact signed hosts")
    if gate.owner_confirm is not None:
        raise StartupRefused("G2: owner_confirm must be None (no HOLD→ALLOW path)")
    if not RESEARCH_TOOLS <= gp.egress_tools or not policy.intents <= RESEARCH_TOOLS:
        raise StartupRefused("G3: every research intent must be a gate egress tool")
    if gp.open_tools:
        raise StartupRefused("G4: open_tools must be empty")
    if not all(policy.hosts.get(h) for h in policy.hosts) or RESEARCH_TOOLS & gp.irreversible_tools:
        raise StartupRefused("G5: every host needs explicit ports; research intents must not be irreversible")
    if not gp.secret_patterns:
        raise StartupRefused("gate has no secret patterns; refusing to run without egress secret checks")
