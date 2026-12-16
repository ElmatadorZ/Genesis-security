# Copyright 2026 Bunyawat Dechanon (ElmatadorZ)
# SPDX-License-Identifier: Apache-2.0
"""Genesis Research Broker — Phase 1 (no network).

The Broker is the only component that may turn a research Proposal into an
action. It holds no signing key (verify-only), never loosens a verdict of the
existing GenesisSecurityGate, and in Phase 1 ships **no network transport at
all**: a Transport must be injected, and the only implementation lives in the
test suite (tests/broker/fake_transport.py).

Authority comes only from owner-signed records (policy, session grant,
revocation). Nothing a research process sends can raise its own trust.
"""
from .broker import Broker, BrokerConfig
from .errors import Deny, StartupRefused
from .peer import PeerCred

__all__ = ["Broker", "BrokerConfig", "Deny", "StartupRefused", "PeerCred"]
__version__ = "0.1.0-phase1"
