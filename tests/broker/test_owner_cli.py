# Copyright 2026 Bunyawat Dechanon (ElmatadorZ)
# SPDX-License-Identifier: Apache-2.0
"""Owner CLI: keygen writes a 0600 private key; sign output verifies in the Broker."""
from __future__ import annotations

import json
import stat

from genesis_broker.signing import TrustedKeys
from genesis_owner.cli import main


def test_keygen_and_sign_roundtrip(tmp_path, capsys):
    assert main(["keygen", "--out", str(tmp_path), "--key-id", "k1"]) == 0
    key = tmp_path / "owner_k1.key"
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    payload = tmp_path / "rev.json"
    payload.write_text(json.dumps({"revocation_id": "r-12345678", "scope": "all", "target": "",
                                   "issued_at": 1.0}))
    capsys.readouterr()
    assert main(["sign", "--type", "revocation", "--key", str(key), "--key-id", "k1", str(payload)]) == 0
    env = json.loads(capsys.readouterr().out)
    assert TrustedKeys.load(tmp_path / "trusted_keys.json").verify(env, "revocation")["scope"] == "all"
