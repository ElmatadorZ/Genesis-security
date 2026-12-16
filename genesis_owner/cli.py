# Copyright 2026 Bunyawat Dechanon (ElmatadorZ)
# SPDX-License-Identifier: Apache-2.0
"""genesis-owner — owner-side CLI.

  genesis-owner keygen --out DIR --key-id ID
  genesis-owner sign --type broker_policy|session_grant|revocation --key FILE --key-id ID PAYLOAD.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from genesis_broker.signing import RECORD_TYPES

from .signer import OwnerSigner, generate_keypair


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="genesis-owner")
    sub = ap.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("keygen")
    k.add_argument("--out", required=True)
    k.add_argument("--key-id", required=True)
    s = sub.add_parser("sign")
    s.add_argument("--type", required=True, choices=RECORD_TYPES)
    s.add_argument("--key", required=True)
    s.add_argument("--key-id", required=True)
    s.add_argument("payload")
    a = ap.parse_args(argv)
    if a.cmd == "keygen":
        key_path, trusted = generate_keypair(a.out, a.key_id)
        print(f"private key: {key_path} (keep on the owner machine only)\npublic keys: {trusted}")
        return 0
    signer = OwnerSigner.load(a.key, a.key_id)
    payload = json.loads(Path(a.payload).read_text("utf-8"))
    json.dump(signer.sign(a.type, payload), sys.stdout, indent=2, sort_keys=True)
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
