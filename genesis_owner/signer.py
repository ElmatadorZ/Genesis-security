# Copyright 2026 Bunyawat Dechanon (ElmatadorZ)
# SPDX-License-Identifier: Apache-2.0
"""Ed25519 signing for owner records (policy, session grant, revocation)."""
from __future__ import annotations

import base64
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from genesis_broker.signing import RECORD_TYPES, signed_bytes


def generate_keypair(out_dir: str | Path, key_id: str) -> tuple[Path, Path]:
    """Write owner_<key_id>.key (private, 0600) and trusted_keys.json (public)."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    priv = Ed25519PrivateKey.generate()
    raw = priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                             serialization.NoEncryption())
    key_path = out / f"owner_{key_id}.key"
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(base64.b64encode(raw).decode())
    pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    trusted = out / "trusted_keys.json"
    trusted.write_text(json.dumps({"keys": {key_id: base64.b64encode(pub).decode()}, "revoked": []},
                                  indent=2))
    os.chmod(trusted, 0o644)
    return key_path, trusted


class OwnerSigner:
    def __init__(self, private_key: Ed25519PrivateKey, key_id: str):
        self._key, self.key_id = private_key, key_id

    @classmethod
    def load(cls, key_path: str | Path, key_id: str) -> "OwnerSigner":
        raw = base64.b64decode(Path(key_path).read_text().strip(), validate=True)
        return cls(Ed25519PrivateKey.from_private_bytes(raw), key_id)

    def public_b64(self) -> str:
        return base64.b64encode(self._key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()

    def sign(self, record_type: str, payload: dict) -> dict:
        if record_type not in RECORD_TYPES:
            raise ValueError(f"unknown record type {record_type!r}")
        payload = {**payload, "type": record_type}
        sig = self._key.sign(signed_bytes(record_type, payload))
        return {"payload": payload, "key_id": self.key_id, "sig": base64.b64encode(sig).decode()}
