#!/usr/bin/env python3
"""Standalone Agent Trail verifier. Needs only Python 3.10+ and the `cryptography` package.

    python tools/verify_trail.py export.json --pubkey signing_key.pub.pem

It does not import Agent Trail and does not talk to the gateway. It recomputes every
event hash, checks the chain links and sequence numbers, and checks every signed
checkpoint against the public key. For an independent check, pass a public key you
obtained separately (--pubkey); without it, the key embedded in the export is used,
which proves only that the export is internally consistent.

Exit code 0 = intact, 1 = tampering found, 2 = could not verify.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys

GENESIS = "0" * 64


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def digest(seq, ts, type_, session_id, payload_json, prev_hash) -> str:
    return hashlib.sha256(f"{seq}|{ts}|{type_}|{session_id}|{payload_json}|{prev_hash}".encode()).hexdigest()


def checkpoint_message(chain_id, upto_seq, head_hash, signed_at, key_id) -> bytes:
    return canonical({"chain_id": chain_id, "upto_seq": upto_seq, "head_hash": head_hash,
                      "signed_at": signed_at, "key_id": key_id}).encode()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("export", help="JSON produced by `python -m agent_trail export` or GET /api/trail/export")
    ap.add_argument("--pubkey", help="PEM public key obtained separately (recommended)")
    a = ap.parse_args()
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
    except ImportError:
        print("Install the 'cryptography' package to verify signatures.", file=sys.stderr)
        return 2
    data = json.load(open(a.export, encoding="utf-8"))
    pem = open(a.pubkey, encoding="utf-8").read() if a.pubkey else data.get("public_key_pem")
    if not a.pubkey:
        print("Note: using the public key embedded in the export (pass --pubkey for an independent check).")
    issues = []
    prev_hash, prev_seq, by_seq = GENESIS, 0, {}
    for r in data["events"]:
        seq = r["seq"]
        if seq != prev_seq + 1:
            issues.append((prev_seq + 1, f"events #{prev_seq + 1}-#{seq - 1} are missing"))
        if r["prev_hash"] != prev_hash:
            issues.append((seq, "does not link to the event before it"))
        if digest(seq, r["ts"], r["type"], r["session_id"], r["payload"], r["prev_hash"]) != r["hash"]:
            issues.append((seq, "contents do not match its hash (edited after it was written)"))
        by_seq[seq] = r["hash"]
        prev_hash, prev_seq = r["hash"], seq
    valid = 0
    if pem:
        pub = load_pem_public_key(pem.encode())
        for cp in data.get("checkpoints", []):
            msg = checkpoint_message(data["chain_id"], cp["upto_seq"], cp["head_hash"], cp["signed_at"], cp["key_id"])
            try:
                pub.verify(base64.b64decode(cp["signature"]), msg)
            except (InvalidSignature, ValueError):
                issues.append((cp["upto_seq"], "checkpoint signature is invalid"))
                continue
            if by_seq.get(cp["upto_seq"]) is None:
                issues.append((cp["upto_seq"], "event covered by a signed checkpoint is missing"))
            elif by_seq[cp["upto_seq"]] != cp["head_hash"]:
                issues.append((cp["upto_seq"], "chain was rewritten after this checkpoint was signed"))
            else:
                valid += 1
    last = max((c["upto_seq"] for c in data.get("checkpoints", [])), default=0)
    print(f"Events: {len(data['events'])}. Signed checkpoints valid: {valid} of {len(data.get('checkpoints', []))}. "
          f"Events after the last checkpoint (chain only): {max(0, prev_seq - last)}.")
    if issues:
        print("TAMPERING FOUND:")
        for seq, msg in sorted(issues):
            print(f"  #{seq}: {msg}")
        return 1
    print("Intact: every hash matches and every checkpoint signature is valid.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
