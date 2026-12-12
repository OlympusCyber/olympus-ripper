"""
Olympus Incident Responder | Custody Ledger
(c) 2026 Olympus Cyber. All rights reserved.

Append-only, hash-chained, Ed25519-signed event log.

Every action in an engagement (credential intake, key minting, query run,
evidence stored, pivot added, finding written, status update published,
revocation) is one ledger entry. Each entry carries the SHA-256 of the
previous entry, so altering or deleting any line breaks the chain from that
point forward. Each entry hash is also signed with the instance key, so a
rebuilt chain cannot be passed off as the original.

Entry layout (one JSON object per line):
    seq, ts, actor, type, data, prev_hash, hash, sig
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import threading
from pathlib import Path
from typing import Any, Iterator, Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

GENESIS = "0" * 64


def utcnow() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def canonical(obj: Any) -> bytes:
    """Deterministic JSON encoding used for hashing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class SigningKey:
    """Per-engagement Ed25519 key. Private key never leaves the case folder."""

    def __init__(self, key_path: Path):
        self.key_path = key_path
        if key_path.exists():
            self._priv = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
        else:
            self._priv = Ed25519PrivateKey.generate()
            pem = self._priv.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
            key_path.write_bytes(pem)
            os.chmod(key_path, 0o400)

    @property
    def public_hex(self) -> str:
        raw = self._priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        return raw.hex()

    def sign(self, message: bytes) -> str:
        return self._priv.sign(message).hex()


def verify_sig(public_hex: str, message: bytes, sig_hex: str) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex)).verify(
            bytes.fromhex(sig_hex), message
        )
        return True
    except Exception:
        return False


class Ledger:
    def __init__(self, path: Path, signer: SigningKey):
        self.path = path
        self.signer = signer
        self._lock = threading.Lock()
        self.path.touch(exist_ok=True)

    # -- read --
    def entries(self) -> Iterator[dict]:
        with open(self.path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    yield json.loads(line)

    def all(self) -> list[dict]:
        return list(self.entries())

    def last(self) -> Optional[dict]:
        last = None
        for e in self.entries():
            last = e
        return last

    def head_hash(self) -> str:
        last = self.last()
        return last["hash"] if last else GENESIS

    # -- write --
    def append(self, etype: str, data: dict, actor: str) -> dict:
        with self._lock:
            last = self.last()
            body = {
                "seq": (last["seq"] + 1) if last else 1,
                "ts": utcnow(),
                "actor": actor,
                "type": etype,
                "data": data,
                "prev_hash": last["hash"] if last else GENESIS,
            }
            h = sha256_hex(canonical(body))
            entry = {**body, "hash": h, "sig": self.signer.sign(bytes.fromhex(h))}
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
                f.flush()
                os.fsync(f.fileno())
            return entry

    # -- verify --
    def verify(self, public_hex: Optional[str] = None) -> dict:
        """Recompute every hash, link and signature. Returns a verdict dict."""
        public_hex = public_hex or self.signer.public_hex
        prev = GENESIS
        count = 0
        for i, e in enumerate(self.entries(), start=1):
            count = i
            body = {k: e[k] for k in ("seq", "ts", "actor", "type", "data", "prev_hash")}
            if e["seq"] != i:
                return {"ok": False, "count": count, "broken_at": i, "reason": "sequence gap"}
            if e["prev_hash"] != prev:
                return {"ok": False, "count": count, "broken_at": i, "reason": "chain link mismatch"}
            if sha256_hex(canonical(body)) != e["hash"]:
                return {"ok": False, "count": count, "broken_at": i, "reason": "entry content altered"}
            if not verify_sig(public_hex, bytes.fromhex(e["hash"]), e["sig"]):
                return {"ok": False, "count": count, "broken_at": i, "reason": "signature invalid"}
            prev = e["hash"]
        return {"ok": True, "count": count, "head": prev, "public_key": public_hex}
