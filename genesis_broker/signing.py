# Copyright 2026 Bunyawat Dechanon (ElmatadorZ)
# SPDX-License-Identifier: Apache-2.0
"""Ed25519 **verification only**.

This module never imports or constructs a private key. The owner signs in a
separate environment (genesis_owner); the Broker can only check signatures, so
it cannot issue the policy, grants or revocations it enforces.

Envelope: {"payload": {...,"type": T}, "key_id": str, "sig": base64(64 bytes)}
Signed bytes: DOMAIN || T || 0x00 || canonical(payload)   (domain-separated per type)
"""
from __future__ import annotations

import base64
import binascii
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .canonical import canonical
from .errors import Deny, StartupRefused

DOMAIN = b"genesis-broker/v1\x00"
RECORD_TYPES = ("broker_policy", "session_grant", "revocation")
KEY_ID_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")


def signed_bytes(record_type: str, payload: dict) -> bytes:
    return DOMAIN + record_type.encode("ascii") + b"\x00" + canonical(payload)


@dataclass
class TrustedKeys:
    keys: dict[str, Ed25519PublicKey] = field(default_factory=dict)
    revoked: set[str] = field(default_factory=set)

    @classmethod
    def load(cls, path: str | Path) -> "TrustedKeys":
        """Convenience for tools/tests. The Broker itself uses from_bytes() on bytes
        read through isolation.read_owner_file() (ownership + symlink checks)."""
        return cls.from_bytes(Path(path).read_bytes())

    @classmethod
    def from_bytes(cls, raw_file: bytes) -> "TrustedKeys":
        try:
            d = json.loads(raw_file.decode("utf-8"))
            if set(d) != {"keys", "revoked"}:
                raise ValueError("trusted keys file must have exactly 'keys' and 'revoked'")
            keys = {}
            for kid, b64 in d["keys"].items():
                if not KEY_ID_RE.match(kid):
                    raise ValueError(f"bad key id {kid!r}")
                raw = base64.b64decode(b64, validate=True)
                if len(raw) != 32:
                    raise ValueError(f"key {kid} is not a 32-byte Ed25519 public key")
                keys[kid] = Ed25519PublicKey.from_public_bytes(raw)
            revoked = {str(k) for k in d["revoked"]}
        except (OSError, ValueError, TypeError, binascii.Error, AttributeError, UnicodeDecodeError) as e:
            raise StartupRefused(f"trusted keys unreadable: {e}") from None
        if not set(keys) - revoked:
            raise StartupRefused("no usable (non-revoked) owner key")
        return cls(keys, revoked)

    def verify(self, envelope: object, expected_type: str) -> dict:
        """Return the payload if `envelope` is a valid owner signature over a
        record of `expected_type`; otherwise raise Deny."""
        if expected_type not in RECORD_TYPES:
            raise Deny("signature", f"unknown record type {expected_type!r}")
        if not isinstance(envelope, dict) or set(envelope) != {"payload", "key_id", "sig"}:
            raise Deny("signature", "envelope must be exactly {payload, key_id, sig}")
        payload, kid, sig = envelope["payload"], envelope["key_id"], envelope["sig"]
        if not isinstance(payload, dict) or payload.get("type") != expected_type:
            raise Deny("signature", f"payload type is not {expected_type!r}")
        if not isinstance(kid, str) or kid not in self.keys:
            raise Deny("signature", "unknown key_id")
        if kid in self.revoked:
            raise Deny("signature", "key_id revoked")
        try:
            raw_sig = base64.b64decode(sig, validate=True) if isinstance(sig, str) else b""
        except (binascii.Error, ValueError):
            raw_sig = b""
        if len(raw_sig) != 64:
            raise Deny("signature", "malformed signature")
        try:
            self.keys[kid].verify(raw_sig, signed_bytes(expected_type, payload))
        except (InvalidSignature, ValueError):
            raise Deny("signature", "signature does not verify") from None
        return payload
