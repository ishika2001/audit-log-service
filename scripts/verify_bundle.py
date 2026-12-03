#!/usr/bin/env python3
"""Standalone verifier for an export bundle. Does NOT import the service code.

Usage: python scripts/verify_bundle.py bundle.json --public-key <hex>
The public key should come from the operator out-of-band (GET /audit/signing-key). Without --public-key
the key embedded in the bundle is used, which proves integrity but not who produced the bundle.
"""
import argparse
import hashlib
import json
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("bundle")
    ap.add_argument("--public-key")
    args = ap.parse_args()
    with open(args.bundle, encoding="utf-8") as f:
        bundle = json.load(f)
    sig = bundle.pop("signature")
    if not args.public_key:
        print("WARNING: using the public key embedded in the bundle (not independently trusted)")
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(args.public_key or sig["publicKey"])).verify(
            bytes.fromhex(sig["value"]), canonical(bundle))
    except (InvalidSignature, ValueError):
        print("FAIL: signature invalid - bundle altered or not signed by the expected key")
        return 1
    prev = None
    for r in bundle["records"]:
        hashed_payload = {k: ({"$commitment": r["commitments"][k]} if k in r["commitments"] else v)
                          for k, v in r["payload"].items()}
        content = {"seq": r["seq"], "eventId": r["eventId"], "eventType": r["eventType"],
                   "actorId": r["actorId"], "resourceType": r["resourceType"],
                   "resourceId": r["resourceId"], "timestamp": r["timestamp"], "payload": hashed_payload}
        if sha(canonical(content)) != r["contentHash"]:
            print(f"FAIL: seq {r['seq']}: content hash mismatch")
            return 1
        if sha((r["prevHash"] + r["contentHash"]).encode()) != r["hash"]:
            print(f"FAIL: seq {r['seq']}: record hash mismatch")
            return 1
        if r["seq"] == 1 and r["prevHash"] != bundle["genesisHash"]:
            print("FAIL: seq 1 does not link to the genesis hash")
            return 1
        if prev and r["seq"] == prev["seq"] + 1 and r["prevHash"] != prev["hash"]:
            print(f"FAIL: seq {r['seq']}: broken link to seq {prev['seq']}")
            return 1
        prev = r
    print(f"OK: signature valid; {len(bundle['records'])} record(s) verified; "
          f"chain head at export: {bundle['chainHeadAtExport']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
