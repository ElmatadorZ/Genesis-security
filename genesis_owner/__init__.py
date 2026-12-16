# Copyright 2026 Bunyawat Dechanon (ElmatadorZ)
# SPDX-License-Identifier: Apache-2.0
"""Owner signing environment. Holds the Ed25519 private key.

Run this ONLY on the owner's machine. The Broker never imports this package
and never has the private key, so it cannot sign the records it verifies.
"""
from .signer import OwnerSigner, generate_keypair

__all__ = ["OwnerSigner", "generate_keypair"]
