"""Keys and tokens, kept outside the trail's data folder.

    ~/.agent_trail_keys/            (or $AGENT_TRAIL_KEYS)
        signing_key.pem             Ed25519 private key, mode 600: signs checkpoints
        signing_key.pub.pem         public key: anyone can verify an exported trail with it
        agent.token                 lets an agent (the SDK) propose actions
        approver.token              lets a person approve or deny held actions

The agent token cannot approve anything, and the approver token is never given to
the agent. Keep this folder outside anything an agent's tools can read.
"""
from __future__ import annotations

import hashlib
import os
import secrets
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def default_dir() -> Path:
    return Path(os.environ.get("AGENT_TRAIL_KEYS") or Path.home() / ".agent_trail_keys")


def _write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


class KeyStore:
    def __init__(self, directory: str | Path | None = None) -> None:
        self.dir = Path(directory) if directory else default_dir()
        self.dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.dir, 0o700)
        except OSError:
            pass
        key_path = self.dir / "signing_key.pem"
        if key_path.exists():
            self._key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
        else:
            self._key = Ed25519PrivateKey.generate()
            _write_private(key_path, self._key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                             serialization.NoEncryption()))
        self.public_pem = self._key.public_key().public_bytes(serialization.Encoding.PEM,
                                                              serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        (self.dir / "signing_key.pub.pem").write_text(self.public_pem)
        raw = self._key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.key_id = hashlib.sha256(raw).hexdigest()[:16]

    def sign(self, message: bytes) -> bytes:
        return self._key.sign(message)

    def token(self, name: str, rotate: bool = False) -> str:
        """Read or create a bearer token (agent or approver)."""
        env = os.environ.get(f"AGENT_TRAIL_{name.upper()}_TOKEN")
        if env:
            return env
        p = self.dir / f"{name}.token"
        if p.exists() and not rotate:
            return p.read_text().strip()
        t = secrets.token_urlsafe(24)
        _write_private(p, t.encode())
        return t


def load_public_key(pem: str) -> Ed25519PublicKey:
    return serialization.load_pem_public_key(pem.encode())
