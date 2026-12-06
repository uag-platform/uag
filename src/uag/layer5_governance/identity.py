"""Ed25519 identity management for agents, Reference Monitor, operators, and fallback."""

from __future__ import annotations

import base64
import hashlib
import os
import sqlite3
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pydantic import BaseModel

from uag.core.models import AgentRole, PrincipalType, canonical_json


class KeyPair:
    """Ed25519 key pair for signing canonical JSON payloads."""

    def __init__(self, private_key: Ed25519PrivateKey | None = None) -> None:
        self._private_key = private_key or Ed25519PrivateKey.generate()
        self._public_key = self._private_key.public_key()

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self._public_key

    def public_key_pem(self) -> str:
        """Return SubjectPublicKeyInfo PEM representation of the Ed25519 public key."""
        return self.public_key_to_pem(self._public_key)

    def key_fingerprint(self) -> str:
        """Return short SHA-256 fingerprint of raw Ed25519 public key bytes."""
        raw = self._public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return hashlib.sha256(raw).hexdigest()[:16]

    @staticmethod
    def public_key_to_pem(public_key: Ed25519PublicKey) -> str:
        """Serialize an Ed25519 public key to PEM."""
        return public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("ascii")

    @staticmethod
    def public_key_from_pem(pem_str: str) -> Ed25519PublicKey:
        """Load an Ed25519 public key from SubjectPublicKeyInfo PEM."""
        loaded = serialization.load_pem_public_key(pem_str.encode("ascii"))
        if not isinstance(loaded, Ed25519PublicKey):
            raise ValueError("PEM does not contain an Ed25519 public key.")
        return loaded

    def sign(self, payload: Any) -> str:
        """Sign canonical JSON representation of payload and return base64 signature."""
        msg = canonical_json(payload).encode("utf-8")
        sig = self._private_key.sign(msg)
        return base64.b64encode(sig).decode("ascii")

    @staticmethod
    def verify_with_public_key(
        public_key: Ed25519PublicKey, payload: Any, signature_b64: str
    ) -> bool:
        """Verify base64 Ed25519 signature against canonical JSON payload."""
        if not signature_b64:
            return False
        try:
            sig = base64.b64decode(signature_b64.encode("ascii"), validate=True)
            msg = canonical_json(payload).encode("utf-8")
            public_key.verify(sig, msg)
            return True
        except (InvalidSignature, ValueError, TypeError):
            return False


class OperatorChallenge(BaseModel):
    """Single-use anti-replay challenge issued to a human operator before signing."""

    nonce: str
    operator_id: str
    action: str
    issued_at: datetime
    expires_at: datetime


class EncryptedFileKeyStore:
    """PKCS8 password-encrypted Ed25519 key persistence for out-of-band services."""

    @staticmethod
    def save_private_key(path: Path | str, keypair: KeyPair, passphrase: str) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        pem_bytes = keypair._private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(
                passphrase.encode("utf-8")
            ),
        )
        target.write_bytes(pem_bytes)
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
        return target

    @staticmethod
    def load_private_key(path: Path | str, passphrase: str) -> KeyPair:
        target = Path(path)
        loaded = serialization.load_pem_private_key(
            target.read_bytes(), password=passphrase.encode("utf-8")
        )
        if not isinstance(loaded, Ed25519PrivateKey):
            raise ValueError(f"File '{target}' does not contain an Ed25519 private key.")
        return KeyPair(loaded)

    @classmethod
    def load_or_create(cls, path: Path | str, passphrase: str) -> KeyPair:
        target = Path(path)
        if target.exists():
            return cls.load_private_key(target, passphrase)
        kp = KeyPair()
        cls.save_private_key(target, kp, passphrase)
        return kp


@dataclass(frozen=True)
class RegisteredPrincipal:
    principal_id: str
    principal_type: PrincipalType
    public_key: Ed25519PublicKey
    role: AgentRole | None = None
    active: bool = True


@runtime_checkable
class IdentityStore(Protocol):
    """Durable backend for IdentityRegistry principal records."""

    def save(self, entry: RegisteredPrincipal) -> None:
        ...

    def load_all(self) -> list[RegisteredPrincipal]:
        ...


class SqliteIdentityStore:
    """SQLite WAL-backed durable store for IdentityRegistry."""

    def __init__(self, db_path: Path | str) -> None:
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = self._connect()
        try:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS principals (
                    principal_id TEXT PRIMARY KEY,
                    principal_type TEXT NOT NULL,
                    public_key_pem TEXT NOT NULL,
                    role TEXT,
                    active INTEGER NOT NULL
                )
                """
            )
            conn.commit()
        finally:
            conn.close()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path, timeout=10.0)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        return conn

    def save(self, entry: RegisteredPrincipal) -> None:
        conn = self._connect()
        try:
            conn.execute(
                """
                INSERT INTO principals (principal_id, principal_type, public_key_pem, role, active)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(principal_id) DO UPDATE SET
                    principal_type = excluded.principal_type,
                    public_key_pem = excluded.public_key_pem,
                    role = excluded.role,
                    active = excluded.active
                """,
                (
                    entry.principal_id,
                    entry.principal_type.value,
                    KeyPair.public_key_to_pem(entry.public_key),
                    entry.role.value if entry.role is not None else None,
                    1 if entry.active else 0,
                ),
            )
            conn.commit()
        finally:
            conn.close()

    def load_all(self) -> list[RegisteredPrincipal]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT principal_id, principal_type, public_key_pem, role, active FROM principals"
            ).fetchall()
            result: list[RegisteredPrincipal] = []
            for principal_id, p_type, pem, role_str, active in rows:
                result.append(
                    RegisteredPrincipal(
                        principal_id=principal_id,
                        principal_type=PrincipalType(p_type),
                        public_key=KeyPair.public_key_from_pem(pem),
                        role=AgentRole(role_str) if role_str else None,
                        active=bool(active),
                    )
                )
            return result
        finally:
            conn.close()


class IdentityRegistry:
    """Independent registry mapping principal IDs to Ed25519 public keys and roles."""

    def __init__(
        self,
        storage_path: Path | str | None = None,
        store: IdentityStore | None = None,
    ) -> None:
        self._principals: dict[str, RegisteredPrincipal] = {}
        if store is not None:
            self._store: IdentityStore | None = store
        elif storage_path is not None:
            self._store = SqliteIdentityStore(storage_path)
        else:
            self._store = None

        if self._store is not None:
            for entry in self._store.load_all():
                self._principals[entry.principal_id] = entry

    def register(
        self,
        principal_id: str,
        principal_type: PrincipalType,
        public_key: Ed25519PublicKey,
        role: AgentRole | None = None,
    ) -> RegisteredPrincipal:
        entry = RegisteredPrincipal(
            principal_id=principal_id,
            principal_type=principal_type,
            public_key=public_key,
            role=role,
            active=True,
        )
        self._principals[principal_id] = entry
        if self._store is not None:
            self._store.save(entry)
        return entry

    def register_pem(
        self,
        principal_id: str,
        principal_type: PrincipalType,
        public_key_pem: str,
        role: AgentRole | None = None,
    ) -> RegisteredPrincipal:
        """Register a principal using an Ed25519 SubjectPublicKeyInfo PEM string."""
        pub_key = KeyPair.public_key_from_pem(public_key_pem)
        return self.register(principal_id, principal_type, pub_key, role=role)

    def deactivate(self, principal_id: str) -> None:
        existing = self._principals.get(principal_id)
        if existing:
            updated = RegisteredPrincipal(
                principal_id=existing.principal_id,
                principal_type=existing.principal_type,
                public_key=existing.public_key,
                role=existing.role,
                active=False,
            )
            self._principals[principal_id] = updated
            if self._store is not None:
                self._store.save(updated)

    def get(self, principal_id: str) -> RegisteredPrincipal | None:
        return self._principals.get(principal_id)

    def verify_signature(
        self, principal_id: str, payload: Any, signature_b64: str
    ) -> bool:
        principal = self._principals.get(principal_id)
        if not principal or not principal.active:
            return False
        return KeyPair.verify_with_public_key(principal.public_key, payload, signature_b64)

    def list_principals(self) -> list[dict[str, Any]]:
        return [
            {
                "principal_id": p.principal_id,
                "principal_type": p.principal_type.value,
                "role": p.role.value if p.role else None,
                "active": p.active,
            }
            for p in self._principals.values()
        ]
