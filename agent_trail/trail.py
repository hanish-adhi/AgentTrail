"""The trail: a tamper-evident, append-only log of everything the agent did.

Each event stores the SHA-256 hash of its own contents plus the previous event's
hash. Editing, deleting or reordering any record breaks the chain from that point,
and verify() says exactly where.

Signed checkpoints close the bigger gap: someone with write access to the
database could edit a record and recompute every later hash so the chain looks
intact. A checkpoint is an Ed25519 signature over the chain head, made with a key
kept outside the database folder. A rewrite changes the hash at a checkpointed
position, so the signature no longer matches the chain. Events after the last
checkpoint are protected by the chain only.
"""
from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def canonical(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def digest(seq: int, ts: str, type_: str, session_id: str, payload_json: str, prev_hash: str) -> str:
    return hashlib.sha256(f"{seq}|{ts}|{type_}|{session_id}|{payload_json}|{prev_hash}".encode()).hexdigest()


def checkpoint_message(chain_id: str, upto_seq: int, head_hash: str, signed_at: str, key_id: str) -> bytes:
    return canonical({"chain_id": chain_id, "upto_seq": upto_seq, "head_hash": head_hash,
                      "signed_at": signed_at, "key_id": key_id}).encode()


class Trail:
    def __init__(self, db_path: str | Path, keystore=None, checkpoint_every: int = 50,
                 checkpoint_seconds: float = 60.0) -> None:
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self.keystore = keystore
        self.checkpoint_every, self.checkpoint_seconds = checkpoint_every, checkpoint_seconds
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False, isolation_level=None, timeout=10)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY, ts TEXT NOT NULL, type TEXT NOT NULL, "
            "session_id TEXT NOT NULL, payload TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL)")
        self._conn.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS checkpoints (id INTEGER PRIMARY KEY, upto_seq INTEGER NOT NULL, "
            "head_hash TEXT NOT NULL, signed_at TEXT NOT NULL, key_id TEXT NOT NULL, signature TEXT NOT NULL)")
        row = self._conn.execute("SELECT value FROM meta WHERE key='chain_id'").fetchone()
        if row:
            self.chain_id = row["value"]
        else:
            self.chain_id = uuid.uuid4().hex
            self._conn.execute("INSERT INTO meta VALUES ('chain_id', ?)", (self.chain_id,))
        self._last_cp_time = time.time()

    # -- writing -------------------------------------------------------------------

    def append(self, type_: str, session_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        payload_json = canonical(payload)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute("SELECT seq, hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
                seq, prev = (row["seq"] + 1, row["hash"]) if row else (1, GENESIS)
                ts = datetime.now(timezone.utc).isoformat(timespec="microseconds")
                h = digest(seq, ts, type_, session_id, payload_json, prev)
                self._conn.execute("INSERT INTO events VALUES (?,?,?,?,?,?,?)", (seq, ts, type_, session_id, payload_json, prev, h))
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
            if self.keystore is not None:
                last = self.last_checkpoint()
                since = seq - (last["upto_seq"] if last else 0)
                if since >= self.checkpoint_every or (since and time.time() - self._last_cp_time >= self.checkpoint_seconds):
                    self.checkpoint()
        return {"seq": seq, "ts": ts, "type": type_, "session_id": session_id, "payload": payload, "hash": h}

    def checkpoint(self) -> dict[str, Any] | None:
        """Sign the current chain head. Returns None if there is nothing new to sign."""
        if self.keystore is None:
            raise RuntimeError("No signing key configured")
        with self._lock:
            head = self._conn.execute("SELECT seq, hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
            last = self.last_checkpoint()
            if not head or (last and last["upto_seq"] >= head["seq"]):
                return None
            signed_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
            msg = checkpoint_message(self.chain_id, head["seq"], head["hash"], signed_at, self.keystore.key_id)
            sig = base64.b64encode(self.keystore.sign(msg)).decode()
            self._conn.execute("INSERT INTO checkpoints (upto_seq, head_hash, signed_at, key_id, signature) VALUES (?,?,?,?,?)",
                               (head["seq"], head["hash"], signed_at, self.keystore.key_id, sig))
            self._last_cp_time = time.time()
            return {"upto_seq": head["seq"], "head_hash": head["hash"], "signed_at": signed_at, "key_id": self.keystore.key_id}

    # -- reading -------------------------------------------------------------------

    def events(self, session_id: str | None = None, after: int = 0, limit: int = 5000,
               types: list[str] | None = None) -> list[dict[str, Any]]:
        q, params = "SELECT * FROM events WHERE seq > ?", [after]
        if session_id:
            q += " AND session_id = ?"
            params.append(session_id)
        if types:
            q += f" AND type IN ({','.join('?' * len(types))})"
            params += types
        with self._lock:
            rows = self._conn.execute(q + " ORDER BY seq LIMIT ?", [*params, limit]).fetchall()
        return [{"seq": r["seq"], "ts": r["ts"], "type": r["type"], "session_id": r["session_id"],
                 "payload": json.loads(r["payload"]), "prev_hash": r["prev_hash"], "hash": r["hash"]} for r in rows]

    def head(self) -> int:
        with self._lock:
            r = self._conn.execute("SELECT MAX(seq) FROM events").fetchone()
        return r[0] or 0

    def last_checkpoint(self) -> dict[str, Any] | None:
        with self._lock:
            r = self._conn.execute("SELECT * FROM checkpoints ORDER BY upto_seq DESC LIMIT 1").fetchone()
        return dict(r) if r else None

    def checkpoints(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(r) for r in self._conn.execute("SELECT * FROM checkpoints ORDER BY upto_seq").fetchall()]

    # -- verification --------------------------------------------------------------

    def verify(self, public_key_pem: str | None = None) -> dict[str, Any]:
        with self._lock:
            rows = [dict(r) for r in self._conn.execute("SELECT * FROM events ORDER BY seq").fetchall()]
            cps = self.checkpoints()
        pem = public_key_pem or (self.keystore.public_pem if self.keystore else None)
        return verify_records(self.chain_id, rows, cps, pem)

    def export(self) -> dict[str, Any]:
        """Everything a standalone verifier needs, except the public key file itself."""
        with self._lock:
            rows = [dict(r) for r in self._conn.execute("SELECT * FROM events ORDER BY seq").fetchall()]
        return {"format": "agent-trail-export/1", "chain_id": self.chain_id, "events": rows, "checkpoints": self.checkpoints(),
                "public_key_pem": self.keystore.public_pem if self.keystore else None,
                "key_id": self.keystore.key_id if self.keystore else None,
                "exported_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}

    # -- demo attacks (they really modify the database) ----------------------------

    def _pick_target(self) -> int:
        r = self._conn.execute("SELECT seq FROM events WHERE type='tool.call' AND "
                               "json_extract(payload,'$.args.amount') IS NOT NULL ORDER BY seq DESC LIMIT 1").fetchone() \
            or self._conn.execute("SELECT seq FROM events WHERE type='tool.call' ORDER BY seq DESC LIMIT 1").fetchone()
        if not r:
            raise ValueError("Nothing to tamper with yet: run a scenario first")
        return r["seq"]

    @staticmethod
    def _edit(payload: dict[str, Any]) -> str:
        if "amount" in payload.get("args", {}):
            payload["args"]["amount"] = 1
            return "changed the payment amount to ₹1"
        if "decision" in payload:
            payload["decision"]["action"] = "allow"
            return "changed the decision to 'allow'"
        payload["edited"] = True
        return "added a field"

    def tamper(self, seq: int | None = None) -> dict[str, Any]:
        """Demo only: edit one past record without fixing the hashes."""
        with self._lock:
            seq = seq or self._pick_target()
            row = self._conn.execute("SELECT * FROM events WHERE seq=?", (seq,)).fetchone()
            if not row:
                raise ValueError(f"No event #{seq}")
            payload = json.loads(row["payload"])
            change = self._edit(payload)
            self._conn.execute("UPDATE events SET payload=? WHERE seq=?", (canonical(payload), seq))
        return {"seq": seq, "session_id": row["session_id"], "change": change}

    def rewrite(self, seq: int | None = None) -> dict[str, Any]:
        """Demo only: edit a record AND recompute every later hash, as an attacker with
        database access (but not the signing key) would. Only a checkpoint catches this."""
        with self._lock:
            seq = seq or self._pick_target()
            rows = [dict(r) for r in self._conn.execute("SELECT * FROM events WHERE seq>=? ORDER BY seq", (seq,)).fetchall()]
            if not rows:
                raise ValueError(f"No event #{seq}")
            payload = json.loads(rows[0]["payload"])
            change = self._edit(payload)
            rows[0]["payload"] = canonical(payload)
            prev = rows[0]["prev_hash"]
            self._conn.execute("BEGIN IMMEDIATE")
            for r in rows:
                h = digest(r["seq"], r["ts"], r["type"], r["session_id"], r["payload"], prev)
                self._conn.execute("UPDATE events SET payload=?, prev_hash=?, hash=? WHERE seq=?", (r["payload"], prev, h, r["seq"]))
                prev = h
            self._conn.execute("COMMIT")
        return {"seq": seq, "session_id": rows[0]["session_id"], "change": change + ", then recomputed every later hash"}

    def close(self) -> None:
        with self._lock:
            self._conn.close()


def verify_records(chain_id: str, rows: list[dict[str, Any]], checkpoints: list[dict[str, Any]],
                   public_key_pem: str | None) -> dict[str, Any]:
    """Shared by the gateway and the standalone verifier's logic (kept identical there)."""
    issues: list[dict[str, Any]] = []
    prev_hash, prev_seq = GENESIS, 0
    by_seq: dict[int, str] = {}
    for r in rows:
        seq = r["seq"]
        if seq != prev_seq + 1:
            issues.append({"seq": prev_seq + 1, "kind": "gap", "message": f"Events #{prev_seq + 1}–#{seq - 1} are missing: records were deleted"})
        if r["prev_hash"] != prev_hash:
            issues.append({"seq": seq, "kind": "chain_break", "message": f"Event #{seq} does not link to the event before it"})
        if digest(seq, r["ts"], r["type"], r["session_id"], r["payload"], r["prev_hash"]) != r["hash"]:
            issues.append({"seq": seq, "kind": "hash_mismatch",
                           "message": f"Event #{seq} was changed after it was written: its contents no longer match its hash"})
        by_seq[seq] = r["hash"]
        prev_hash, prev_seq = r["hash"], seq
    cp_ok, cp_checked = 0, 0
    if checkpoints and public_key_pem:
        from cryptography.exceptions import InvalidSignature

        from .keys import load_public_key
        pub = load_public_key(public_key_pem)
        for cp in checkpoints:
            cp_checked += 1
            msg = checkpoint_message(chain_id, cp["upto_seq"], cp["head_hash"], cp["signed_at"], cp["key_id"])
            try:
                pub.verify(base64.b64decode(cp["signature"]), msg)
            except (InvalidSignature, ValueError):
                issues.append({"seq": cp["upto_seq"], "kind": "bad_signature",
                               "message": f"Checkpoint at #{cp['upto_seq']} has an invalid signature: it was forged or edited"})
                continue
            actual = by_seq.get(cp["upto_seq"])
            if actual is None:
                issues.append({"seq": cp["upto_seq"], "kind": "checkpoint_missing_event",
                               "message": f"Event #{cp['upto_seq']}, covered by a signed checkpoint, is missing"})
            elif actual != cp["head_hash"]:
                issues.append({"seq": cp["upto_seq"], "kind": "checkpoint_mismatch",
                               "message": f"The chain up to #{cp['upto_seq']} was rewritten after it was signed "
                                          f"at {cp['signed_at']}: the hashes no longer match the signed checkpoint"})
            else:
                cp_ok += 1
    last_cp = max((c["upto_seq"] for c in checkpoints), default=0)
    issues.sort(key=lambda i: i["seq"])
    return {"ok": not issues, "events": len(rows), "head_hash": prev_hash, "issues": issues,
            "checkpoints": {"total": len(checkpoints), "checked": cp_checked, "valid": cp_ok, "last_upto": last_cp,
                            "unsigned_tail": max(0, prev_seq - last_cp),
                            "signature_checked": bool(public_key_pem)}}
