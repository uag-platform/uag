"""Tamper-evident, SHA-256 hash-chained and Ed25519-signed AuditLedger with WORM persistence."""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import json
import os
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator, Protocol, runtime_checkable

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel

from uag.core.models import AuditRecord, canonical_json, sha256_hex, utc_now
from uag.layer5_governance.identity import KeyPair

GENESIS_HASH = "0" * 64


def compute_checkpoint_digest(
    *,
    record_count: int,
    chain_tip_hash: str,
    checkpoint_signature: str,
    monitor_public_key_pem: str,
) -> str:
    """Compute canonical SHA-256 digest binding an audit checkpoint and monitor identity."""
    return sha256_hex(
        {
            "record_count": record_count,
            "chain_tip_hash": chain_tip_hash,
            "checkpoint_signature": checkpoint_signature,
            "monitor_public_key_pem": monitor_public_key_pem.strip(),
        }
    )


class TransparencyCheckpoint(BaseModel):
    """External transparency log / TSA checkpoint anchoring an audit chain tip."""

    anchor_type: str  # "rekor" | "local-tsa"
    log_id: str
    log_index: int
    integrated_time: str
    chain_tip_hash: str
    record_count: int
    checkpoint_digest: str
    entry_uuid: str | None = None
    entry_body: str | None = None
    integrated_time_unix: int | None = None
    inclusion_proof: dict[str, Any] | None = None
    anchor_signature: str = ""
    anchor_public_key_pem: str | None = None

    def signable_payload(self) -> dict[str, Any]:
        return {
            "anchor_type": self.anchor_type,
            "log_id": self.log_id,
            "log_index": self.log_index,
            "integrated_time": self.integrated_time,
            "chain_tip_hash": self.chain_tip_hash,
            "record_count": self.record_count,
            "checkpoint_digest": self.checkpoint_digest,
        }


def compute_rfc6962_leaf_hash(leaf_bytes: bytes) -> bytes:
    """Compute RFC 6962 Merkle leaf hash SHA-256(0x00 || leaf_bytes)."""
    return hashlib.sha256(b"\x00" + leaf_bytes).digest()


def compute_rfc6962_node_hash(left: bytes, right: bytes) -> bytes:
    """Compute RFC 6962 Merkle interior node hash SHA-256(0x01 || left || right)."""
    return hashlib.sha256(b"\x01" + left + right).digest()


def _parse_sha256_hex(hex_digest: str, label: str) -> bytes:
    if not isinstance(hex_digest, str) or len(hex_digest) != 64:
        raise ValueError(f"{label} must be a 64-character hex SHA-256 digest.")
    try:
        return bytes.fromhex(hex_digest)
    except ValueError as exc:
        raise ValueError(f"{label} is not valid hex: {exc}") from exc


def verify_rfc6962_inclusion_proof(
    leaf_bytes: bytes,
    log_index: int,
    tree_size: int,
    hashes: list[str],
    expected_root_hash: str,
) -> tuple[bool, str]:
    """Verify an RFC 6962 / Trillian Merkle inclusion proof against expected_root_hash."""
    if tree_size <= 0 or log_index < 0 or log_index >= tree_size:
        return (
            False,
            f"Invalid Merkle inclusionProof indices: log_index={log_index}, tree_size={tree_size}.",
        )
    try:
        expected_root = _parse_sha256_hex(expected_root_hash, "rootHash")
    except ValueError as exc:
        return (False, str(exc))

    r = compute_rfc6962_leaf_hash(leaf_bytes)
    if tree_size == 1:
        if hashes:
            return (False, "Inclusion proof for tree_size=1 must have empty hashes.")
        if r != expected_root:
            return (False, "RFC 6962 Merkle root mismatch for single-entry tree.")
        return (True, "ok")

    fn = int(log_index)
    sn = int(tree_size) - 1
    for idx, h_hex in enumerate(hashes):
        try:
            h = _parse_sha256_hex(h_hex, f"inclusionProof.hashes[{idx}]")
        except ValueError as exc:
            return (False, str(exc))
        if sn == 0:
            return (False, "Inclusion proof contains excess sibling hashes.")
        if (fn & 1) == 1 or fn == sn:
            r = compute_rfc6962_node_hash(h, r)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            r = compute_rfc6962_node_hash(r, h)
        fn >>= 1
        sn >>= 1

    if sn != 0:
        return (False, "Inclusion proof is incomplete (missing sibling hashes).")
    if r != expected_root:
        return (False, "RFC 6962 Merkle inclusionProof rootHash mismatch.")
    return (True, "ok")


def compute_rekor_log_id(public_key_pem: str) -> str:
    """Compute Rekor logID = SHA-256(DER SubjectPublicKeyInfo) hex."""
    pub = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
    der = pub.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).hexdigest()


def _verify_sigstore_signature(
    pub: Any, sig_bytes: bytes, payload_bytes: bytes
) -> None:
    if isinstance(pub, Ed25519PublicKey):
        pub.verify(sig_bytes, payload_bytes)
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        hash_alg: hashes.HashAlgorithm = (
            hashes.SHA384() if pub.curve.key_size >= 384 else hashes.SHA256()
        )
        pub.verify(sig_bytes, payload_bytes, ec.ECDSA(hash_alg))
    elif isinstance(pub, rsa.RSAPublicKey):
        pub.verify(sig_bytes, payload_bytes, padding.PKCS1v15(), hashes.SHA256())
    else:
        raise ValueError(f"Unsupported Rekor public key type: {type(pub).__name__}")


def sign_rekor_checkpoint_note(
    origin: str,
    tree_size: int,
    root_hash_hex: str,
    private_key: Any,
    *,
    signer_name: str | None = None,
) -> str:
    """Sign a C2SP-formatted Rekor checkpoint note with 4-byte SPKI key hint."""
    root_bytes = _parse_sha256_hex(root_hash_hex, "root_hash_hex")
    root_b64 = base64.b64encode(root_bytes).decode("ascii")
    note_body = f"{origin.strip()}\n{int(tree_size)}\n{root_b64}"
    signed_bytes = (note_body + "\n").encode("utf-8")

    pub = private_key.public_key()
    der = pub.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    key_hint = hashlib.sha256(der).digest()[:4]

    if isinstance(pub, Ed25519PublicKey):
        sig_bytes = private_key.sign(signed_bytes)
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        hash_alg: hashes.HashAlgorithm = (
            hashes.SHA384() if pub.curve.key_size >= 384 else hashes.SHA256()
        )
        sig_bytes = private_key.sign(signed_bytes, ec.ECDSA(hash_alg))
    elif isinstance(pub, rsa.RSAPublicKey):
        sig_bytes = private_key.sign(
            signed_bytes, padding.PKCS1v15(), hashes.SHA256()
        )
    else:
        raise ValueError(f"Unsupported Rekor signing key type: {type(pub).__name__}")

    sig_blob = base64.b64encode(key_hint + sig_bytes).decode("ascii")
    name = (signer_name or origin.strip().split()[0] or "rekor").strip()
    return f"{note_body}\n\n\u2014 {name} {sig_blob}\n"


def verify_rekor_checkpoint_note(
    checkpoint_note: str,
    public_key_pem: str,
    *,
    expected_root_hash: str,
    expected_tree_size: int,
    expected_origin: str | None = None,
    require_signature: bool = True,
) -> tuple[bool, str]:
    """Verify a C2SP signed Rekor checkpoint note against origin, tree size, root hash, and key."""
    if not isinstance(checkpoint_note, str) or not checkpoint_note.strip():
        return (False, "Rekor checkpoint note is empty.")

    if "\n\n" in checkpoint_note:
        note_body, sig_section = checkpoint_note.split("\n\n", 1)
    else:
        note_body = checkpoint_note.rstrip("\n")
        sig_section = ""

    body_lines = note_body.splitlines()
    if len(body_lines) < 3:
        return (False, "Rekor checkpoint note body must contain at least 3 lines.")

    origin = body_lines[0].strip()
    if not origin:
        return (False, "Rekor checkpoint note origin line is empty.")
    if expected_origin is not None and origin != expected_origin:
        return (
            False,
            f"Rekor checkpoint origin mismatch: got '{origin}', expected '{expected_origin}'.",
        )

    size_line = body_lines[1].strip()
    if not size_line.isdigit() or int(size_line) != int(expected_tree_size):
        return (
            False,
            f"Rekor checkpoint treeSize mismatch: got '{size_line}', expected {expected_tree_size}.",
        )

    try:
        ckpt_root = base64.b64decode(body_lines[2].strip(), validate=True)
    except Exception as exc:
        return (False, f"Invalid Rekor checkpoint root hash base64: {exc}")
    if len(ckpt_root) != 32 or ckpt_root.hex() != expected_root_hash.lower():
        return (False, "Rekor inclusion_proof signed checkpoint root mismatch.")

    sig_lines = [
        line.strip()
        for line in sig_section.splitlines()
        if line.strip().startswith("\u2014 ")
    ]
    if not sig_lines:
        if require_signature:
            return (False, "Rekor checkpoint note is missing a C2SP signature line.")
        return (True, "ok")

    try:
        pub = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
        spki_der = pub.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        expected_key_hint = hashlib.sha256(spki_der).digest()[:4]
    except Exception as exc:
        return (False, f"Invalid Rekor checkpoint public key PEM: {exc}")

    signed_bytes = (note_body + "\n").encode("utf-8")
    hint_mismatch = False
    for sig_line in sig_lines:
        remainder = sig_line[2:].strip()
        parts = remainder.rsplit(None, 1)
        if len(parts) != 2:
            continue
        _, sig_b64 = parts
        try:
            blob = base64.b64decode(sig_b64, validate=True)
        except Exception:
            continue
        if len(blob) <= 4:
            continue
        key_hint = blob[:4]
        if key_hint != expected_key_hint:
            hint_mismatch = True
            continue
        sig_bytes = blob[4:]
        try:
            _verify_sigstore_signature(pub, sig_bytes, signed_bytes)
            return (True, "ok")
        except Exception:
            continue

    if hint_mismatch:
        return (False, "Invalid Rekor checkpoint note: 4-byte SPKI key hint mismatch.")
    return (False, "Invalid Rekor checkpoint note cryptographic signature.")


def verify_rekor_set_signature(
    public_key_pem: str,
    *,
    body_b64: str,
    integrated_time: int,
    log_id: str,
    log_index: int,
    set_b64: str,
) -> tuple[bool, str]:
    """Verify a Sigstore Rekor Signed Entry Timestamp (SET) against a Rekor log public key."""
    try:
        pub = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
        sig_bytes = base64.b64decode(set_b64, validate=True)
    except Exception as exc:
        return (False, f"Invalid Rekor public key or SET base64 encoding: {exc}")

    if len(log_id) == 64:
        try:
            expected_log_id = compute_rekor_log_id(public_key_pem)
        except Exception as exc:
            return (False, f"Failed to derive Rekor logID from public key: {exc}")
        if log_id.lower() != expected_log_id.lower():
            return (
                False,
                f"Rekor logID mismatch: checkpoint={log_id}, trusted_key={expected_log_id}.",
            )

    payload_bytes = canonical_json(
        {
            "body": body_b64,
            "integratedTime": int(integrated_time),
            "logID": log_id,
            "logIndex": int(log_index),
        }
    ).encode("utf-8")

    try:
        _verify_sigstore_signature(pub, sig_bytes, payload_bytes)
    except Exception as exc:
        return (False, f"Invalid Rekor SET signature: {exc}")
    return (True, "ok")


@runtime_checkable
class TransparencyAnchor(Protocol):
    """Protocol for external transparency log / timestamp authority anchoring."""

    def anchor_checkpoint(
        self,
        *,
        record_count: int,
        chain_tip_hash: str,
        checkpoint_signature: str,
        monitor_public_key_pem: str,
    ) -> TransparencyCheckpoint:
        ...


class LocalTransparencyWitness:
    """Independent Ed25519 witness TSA signing monotonic checkpoint attestations."""

    def __init__(
        self,
        witness_id: str = "uag-local-tsa",
        keypair: KeyPair | None = None,
    ) -> None:
        self._witness_id = witness_id
        self._keypair = keypair or KeyPair()
        self._lock = threading.Lock()
        self._log_index = 0

    @property
    def witness_id(self) -> str:
        return self._witness_id

    @property
    def public_key_pem(self) -> str:
        return self._keypair.public_key_pem()

    def anchor_checkpoint(
        self,
        *,
        record_count: int,
        chain_tip_hash: str,
        checkpoint_signature: str,
        monitor_public_key_pem: str,
    ) -> TransparencyCheckpoint:
        digest = compute_checkpoint_digest(
            record_count=record_count,
            chain_tip_hash=chain_tip_hash,
            checkpoint_signature=checkpoint_signature,
            monitor_public_key_pem=monitor_public_key_pem,
        )
        with self._lock:
            idx = self._log_index
            self._log_index += 1
        cp = TransparencyCheckpoint(
            anchor_type="local-tsa",
            log_id=self._witness_id,
            log_index=idx,
            integrated_time=utc_now().isoformat(),
            chain_tip_hash=chain_tip_hash,
            record_count=record_count,
            checkpoint_digest=digest,
            anchor_public_key_pem=self._keypair.public_key_pem(),
        )
        cp.anchor_signature = self._keypair.sign(cp.signable_payload())
        return cp


class RekorTransparencyAnchor:
    """Sigstore Rekor HTTP transparency log anchor submitting hashedrekord entries."""

    def __init__(
        self,
        rekor_url: str = "https://rekor.sigstore.dev",
        *,
        signer_keypair: KeyPair | None = None,
        log_public_key_pem: str | None = None,
        http_client: httpx.Client | None = None,
        timeout: float = 10.0,
    ) -> None:
        self._rekor_url = rekor_url.rstrip("/")
        self._signer = signer_keypair or KeyPair()
        self._log_public_key_pem = log_public_key_pem
        self._client = http_client or httpx.Client(base_url=self._rekor_url, timeout=timeout)

    def anchor_checkpoint(
        self,
        *,
        record_count: int,
        chain_tip_hash: str,
        checkpoint_signature: str,
        monitor_public_key_pem: str,
    ) -> TransparencyCheckpoint:
        digest = compute_checkpoint_digest(
            record_count=record_count,
            chain_tip_hash=chain_tip_hash,
            checkpoint_signature=checkpoint_signature,
            monitor_public_key_pem=monitor_public_key_pem,
        )
        sig_b64 = self._signer.sign({"checkpoint_digest": digest})
        pub_b64 = base64.b64encode(self._signer.public_key_pem().encode("utf-8")).decode("ascii")
        payload = {
            "apiVersion": "0.0.1",
            "kind": "hashedrekord",
            "spec": {
                "data": {"hash": {"algorithm": "sha256", "value": digest}},
                "signature": {
                    "content": sig_b64,
                    "publicKey": {"content": pub_b64},
                },
            },
        }
        resp = self._client.post(f"{self._rekor_url}/api/v1/log/entries", json=payload)
        resp.raise_for_status()
        body = resp.json()
        if not isinstance(body, dict) or not body:
            raise ValueError("Empty or invalid response from Rekor /api/v1/log/entries.")
        entry_uuid, entry_data = next(iter(body.items()))
        raw_time = entry_data.get("integratedTime")
        integrated_time_unix: int | None = None
        if isinstance(raw_time, (int, float)):
            integrated_time_unix = int(raw_time)
            integrated_time = datetime.fromtimestamp(raw_time, tz=timezone.utc).isoformat()
        elif isinstance(raw_time, str) and raw_time:
            integrated_time = raw_time
            try:
                integrated_time_unix = int(datetime.fromisoformat(raw_time).timestamp())
            except ValueError:
                integrated_time_unix = None
        else:
            now_dt = utc_now()
            integrated_time = now_dt.isoformat()
            integrated_time_unix = int(now_dt.timestamp())
        verification = entry_data.get("verification") or {}
        raw_body = entry_data.get("body")
        return TransparencyCheckpoint(
            anchor_type="rekor",
            log_id=str(entry_data.get("logID", "")),
            log_index=int(entry_data.get("logIndex", -1)),
            integrated_time=integrated_time,
            integrated_time_unix=integrated_time_unix,
            chain_tip_hash=chain_tip_hash,
            record_count=record_count,
            checkpoint_digest=digest,
            entry_uuid=str(entry_uuid),
            entry_body=str(raw_body) if isinstance(raw_body, str) and raw_body else None,
            inclusion_proof=verification.get("inclusionProof"),
            anchor_signature=str(verification.get("signedEntryTimestamp", "")),
            anchor_public_key_pem=self._log_public_key_pem,
        )


@contextmanager
def _exclusive_file_lock(lock_path: Path) -> Iterator[None]:
    """Cross-platform advisory/mandatory file lock on a dedicated lock sidecar."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+b") as lock_fh:
        if os.name == "nt":
            import msvcrt

            lock_fh.seek(0)
            msvcrt.locking(lock_fh.fileno(), msvcrt.LK_LOCK, 1)
            try:
                yield
            finally:
                lock_fh.seek(0)
                msvcrt.locking(lock_fh.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)


@runtime_checkable
class AuditStore(Protocol):
    """Storage backend for append-only AuditRecords."""

    def append(self, record: AuditRecord) -> None:
        ...

    def load_all(self) -> list[AuditRecord]:
        ...

    def count(self) -> int:
        ...


class InMemoryAuditStore:
    """Default ephemeral in-memory AuditStore for tests and lightweight runs."""

    def __init__(self) -> None:
        self._records: list[AuditRecord] = []

    def append(self, record: AuditRecord) -> None:
        self._records.append(record)

    def load_all(self) -> list[AuditRecord]:
        return list(self._records)

    def count(self) -> int:
        return len(self._records)


class AppendOnlyJsonlAuditStore:
    """Durable append-only JSONL AuditStore with fsync for tamper-evident persistence."""

    def __init__(self, path: Path | str) -> None:
        self._path = Path(path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        if not self._path.exists():
            self._path.touch()

    @property
    def path(self) -> Path:
        return self._path

    def append(self, record: AuditRecord) -> None:
        line = canonical_json(record) + "\n"
        with self._path.open("a", encoding="utf-8") as fh:
            fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())

    def load_all(self) -> list[AuditRecord]:
        if not self._path.exists():
            return []
        records: list[AuditRecord] = []
        with self._path.open("r", encoding="utf-8") as fh:
            for raw_line in fh:
                stripped = raw_line.strip()
                if not stripped:
                    continue
                records.append(AuditRecord.model_validate_json(stripped))
        return records

    def count(self) -> int:
        if not self._path.exists():
            return 0
        with self._path.open("r", encoding="utf-8") as fh:
            return sum(1 for line in fh if line.strip())


class AuditLedger:
    """Append-only cryptographic audit log maintained by Layer 5."""

    def __init__(
        self,
        monitor_keypair: KeyPair,
        storage_path: Path | str | None = None,
        store: AuditStore | None = None,
    ) -> None:
        self._keypair = monitor_keypair
        self._lock = threading.Lock()
        if store is not None:
            self._store: AuditStore = store
        elif storage_path is not None:
            self._store = AppendOnlyJsonlAuditStore(storage_path)
        else:
            self._store = InMemoryAuditStore()

        # Preserve direct _records list reference for in-memory mode
        if isinstance(self._store, InMemoryAuditStore):
            self._records: list[AuditRecord] = self._store._records
        else:
            self._records = self._store.load_all()

        self._sequence = len(self._records)
        self._tip_hash = self._records[-1].record_hash if self._records else GENESIS_HASH
        self._lock_path: Path | None = (
            self._store.path.with_name(f"{self._store.path.name}.lock")
            if isinstance(self._store, AppendOnlyJsonlAuditStore)
            else None
        )
        self._synced_file_size: int = (
            self._store.path.stat().st_size
            if isinstance(self._store, AppendOnlyJsonlAuditStore) and self._store.path.exists()
            else 0
        )

    @property
    def monitor_public_key(self) -> Ed25519PublicKey:
        return self._keypair.public_key

    def _sync_external_appends_if_needed(self) -> None:
        if isinstance(self._store, AppendOnlyJsonlAuditStore):
            current_size = self._store.path.stat().st_size if self._store.path.exists() else 0
            if current_size != self._synced_file_size:
                existing = self._store.load_all()
                self._records = existing
                self._sequence = len(existing)
                self._tip_hash = existing[-1].record_hash if existing else GENESIS_HASH
                self._synced_file_size = current_size
        elif not isinstance(self._store, InMemoryAuditStore):
            current_count = self._store.count()
            if current_count != self._sequence:
                existing = self._store.load_all()
                self._records = existing
                self._sequence = len(existing)
                self._tip_hash = existing[-1].record_hash if existing else GENESIS_HASH

    def _append_locked(
        self, event_type: str, actor_id: str, payload: dict[str, Any] | None = None
    ) -> AuditRecord:
        self._sync_external_appends_if_needed()
        sequence = self._sequence
        prev_hash = self._tip_hash
        timestamp = utc_now()
        clean_payload = payload or {}

        hashable = {
            "sequence": sequence,
            "timestamp": timestamp.isoformat(),
            "event_type": event_type,
            "actor_id": actor_id,
            "payload": clean_payload,
            "prev_hash": prev_hash,
        }
        record_hash = sha256_hex(hashable)
        signature = self._keypair.sign({"record_hash": record_hash, "sequence": sequence})

        entry = AuditRecord(
            sequence=sequence,
            timestamp=timestamp,
            event_type=event_type,
            actor_id=actor_id,
            payload=clean_payload,
            prev_hash=prev_hash,
            record_hash=record_hash,
            signature=signature,
        )
        self._store.append(entry)
        self._sequence = sequence + 1
        self._tip_hash = record_hash
        if isinstance(self._store, AppendOnlyJsonlAuditStore):
            self._synced_file_size = self._store.path.stat().st_size
        if not isinstance(self._store, InMemoryAuditStore):
            self._records.append(entry)
        return entry

    def record(
        self, event_type: str, actor_id: str, payload: dict[str, Any] | None = None
    ) -> AuditRecord:
        with self._lock:
            if self._lock_path is not None:
                with _exclusive_file_lock(self._lock_path):
                    return self._append_locked(event_type, actor_id, payload)
            return self._append_locked(event_type, actor_id, payload)

    @staticmethod
    def verify_records(
        records: list[AuditRecord], public_key: Ed25519PublicKey
    ) -> tuple[bool, list[str]]:
        """Verify sequence, SHA-256 chain links, and Ed25519 signatures for a record list."""
        errors: list[str] = []
        expected_prev = GENESIS_HASH

        for idx, rec in enumerate(records):
            if rec.sequence != idx:
                errors.append(f"Sequence mismatch at index {idx}: got {rec.sequence}")
            if rec.prev_hash != expected_prev:
                errors.append(
                    f"Chain break at seq {idx}: expected prev_hash={expected_prev}, got {rec.prev_hash}"
                )

            recomputed_hash = sha256_hex(rec.hashable_body())
            if recomputed_hash != rec.record_hash:
                errors.append(
                    f"Hash mismatch at seq {idx}: expected {recomputed_hash}, got {rec.record_hash}"
                )

            sig_valid = KeyPair.verify_with_public_key(
                public_key,
                {"record_hash": rec.record_hash, "sequence": rec.sequence},
                rec.signature,
            )
            if not sig_valid:
                errors.append(f"Invalid Ed25519 signature at seq {idx}")

            expected_prev = rec.record_hash

        return (len(errors) == 0, errors)

    def _load_all_locked(self) -> list[AuditRecord]:
        with self._lock:
            if self._lock_path is not None:
                with _exclusive_file_lock(self._lock_path):
                    return self._store.load_all()
            return self._store.load_all()

    def verify_integrity(self) -> tuple[bool, list[str]]:
        """Recompute every SHA-256 chain link and verify every Ed25519 signature."""
        records = self._load_all_locked()
        return self.verify_records(records, self._keypair.public_key)

    def list_records(self, limit: int | None = None) -> list[AuditRecord]:
        records = self._load_all_locked()
        if limit is None or limit >= len(records):
            return records
        return records[-limit:]

    def export_jsonl(self) -> str:
        return "\n".join(canonical_json(r) for r in self._load_all_locked())

    def export_compliance_bundle(
        self,
        adapter_name: str,
        frameworks: list[str],
        *,
        transparency_anchor: TransparencyAnchor | None = None,
    ) -> dict[str, Any]:
        """Export a self-contained, externally verifiable regulatory compliance bundle."""
        records = self._load_all_locked()
        tip_hash = records[-1].record_hash if records else GENESIS_HASH
        checkpoint_payload = {
            "record_count": len(records),
            "chain_tip_hash": tip_hash,
        }
        monitor_pub_pem = self._keypair.public_key_pem()
        checkpoint_sig = self._keypair.sign(checkpoint_payload)
        bundle: dict[str, Any] = {
            "schema_version": "uag-audit-bundle/v1",
            "exported_at": utc_now().isoformat(),
            "adapter": adapter_name,
            "frameworks": list(frameworks),
            "monitor_public_key_pem": monitor_pub_pem,
            "record_count": len(records),
            "chain_tip_hash": tip_hash,
            "checkpoint_signature": checkpoint_sig,
            "records": [r.model_dump(mode="json") for r in records],
        }
        if transparency_anchor is not None:
            cp = transparency_anchor.anchor_checkpoint(
                record_count=len(records),
                chain_tip_hash=tip_hash,
                checkpoint_signature=checkpoint_sig,
                monitor_public_key_pem=monitor_pub_pem,
            )
            bundle["transparency_anchor"] = cp.model_dump(mode="json")
        return bundle

    @staticmethod
    def verify_compliance_bundle(
        bundle: dict[str, Any],
        *,
        expected_public_key_pem: str | None = None,
        expected_public_key: Ed25519PublicKey | None = None,
        allow_unpinned_key: bool = False,
        require_transparency_anchor: bool = False,
        trusted_anchor_public_key_pem: str | None = None,
        expected_rekor_origin: str | None = None,
        require_checkpoint_signature: bool = True,
    ) -> tuple[bool, list[str]]:
        """Verify a compliance bundle offline against a pinned ReferenceMonitor trust anchor."""
        errors: list[str] = []
        if bundle.get("schema_version") != "uag-audit-bundle/v1":
            errors.append(f"Unsupported bundle schema_version: {bundle.get('schema_version')}")

        pinned_key: Ed25519PublicKey | None = expected_public_key
        if pinned_key is None and expected_public_key_pem is not None:
            try:
                pinned_key = KeyPair.public_key_from_pem(expected_public_key_pem)
            except Exception as exc:
                return (False, errors + [f"Invalid expected_public_key_pem: {exc}"])

        if pinned_key is None and not allow_unpinned_key:
            return (
                False,
                errors
                + [
                    "Missing pinned monitor public key: pass expected_public_key_pem/"
                    "expected_public_key or explicitly opt in with allow_unpinned_key=True."
                ],
            )

        pem = bundle.get("monitor_public_key_pem")
        if not isinstance(pem, str) or not pem.strip():
            return (False, errors + ["Missing monitor_public_key_pem."])

        try:
            embedded_key = KeyPair.public_key_from_pem(pem)
        except Exception as exc:
            return (False, errors + [f"Invalid monitor_public_key_pem: {exc}"])

        if pinned_key is not None:
            if (
                KeyPair.public_key_to_pem(pinned_key).strip()
                != KeyPair.public_key_to_pem(embedded_key).strip()
            ):
                errors.append(
                    "Pinned monitor public key mismatch: bundle monitor_public_key_pem "
                    "does not match trusted anchor."
                )
            verify_key = pinned_key
        else:
            verify_key = embedded_key

        raw_records = bundle.get("records", [])
        if not isinstance(raw_records, list):
            return (False, errors + ["Bundle records must be a list."])

        records = [AuditRecord.model_validate(item) for item in raw_records]
        if bundle.get("record_count") != len(records):
            errors.append(
                f"record_count mismatch: header={bundle.get('record_count')} actual={len(records)}"
            )

        expected_tip = records[-1].record_hash if records else GENESIS_HASH
        if bundle.get("chain_tip_hash") != expected_tip:
            errors.append(
                f"chain_tip_hash mismatch: header={bundle.get('chain_tip_hash')} actual={expected_tip}"
            )

        checkpoint_payload = {
            "record_count": bundle.get("record_count"),
            "chain_tip_hash": bundle.get("chain_tip_hash"),
        }
        checkpoint_sig = str(bundle.get("checkpoint_signature", ""))
        if not KeyPair.verify_with_public_key(verify_key, checkpoint_payload, checkpoint_sig):
            errors.append("Invalid checkpoint_signature on compliance bundle.")

        chain_ok, chain_errors = AuditLedger.verify_records(records, verify_key)
        if not chain_ok:
            errors.extend(chain_errors)

        raw_anchor = bundle.get("transparency_anchor")
        if raw_anchor is None:
            if require_transparency_anchor:
                errors.append("Missing required transparency_anchor in compliance bundle.")
        else:
            try:
                cp = TransparencyCheckpoint.model_validate(raw_anchor)
                expected_digest = compute_checkpoint_digest(
                    record_count=int(bundle.get("record_count", -1)),
                    chain_tip_hash=str(bundle.get("chain_tip_hash", "")),
                    checkpoint_signature=checkpoint_sig,
                    monitor_public_key_pem=pem,
                )
                if cp.chain_tip_hash != bundle.get("chain_tip_hash"):
                    errors.append("transparency_anchor chain_tip_hash mismatch.")
                if cp.record_count != bundle.get("record_count"):
                    errors.append("transparency_anchor record_count mismatch.")
                if cp.checkpoint_digest != expected_digest:
                    errors.append("transparency_anchor checkpoint_digest mismatch.")

                if cp.anchor_type == "local-tsa":
                    if trusted_anchor_public_key_pem is not None:
                        trusted_anchor_key = KeyPair.public_key_from_pem(
                            trusted_anchor_public_key_pem
                        )
                        if cp.anchor_public_key_pem is not None:
                            embedded_anchor_key = KeyPair.public_key_from_pem(
                                cp.anchor_public_key_pem
                            )
                            if (
                                KeyPair.public_key_to_pem(trusted_anchor_key).strip()
                                != KeyPair.public_key_to_pem(embedded_anchor_key).strip()
                            ):
                                errors.append(
                                    "Pinned transparency anchor public key mismatch."
                                )
                        anchor_verify_key = trusted_anchor_key
                    elif require_transparency_anchor:
                        errors.append(
                            "Missing trusted_anchor_public_key_pem for local-tsa anchor verification."
                        )
                        anchor_verify_key = None
                    elif cp.anchor_public_key_pem:
                        anchor_verify_key = KeyPair.public_key_from_pem(
                            cp.anchor_public_key_pem
                        )
                    else:
                        errors.append("Missing anchor_public_key_pem on local-tsa checkpoint.")
                        anchor_verify_key = None

                    if anchor_verify_key is not None and not KeyPair.verify_with_public_key(
                        anchor_verify_key, cp.signable_payload(), cp.anchor_signature
                    ):
                        errors.append("Invalid local-tsa anchor_signature on transparency_anchor.")
                elif cp.anchor_type == "rekor":
                    if not cp.entry_uuid or not cp.log_id or cp.log_index < 0:
                        errors.append("Invalid Rekor transparency_anchor entry metadata.")
                    if not cp.entry_body:
                        errors.append("Rekor transparency_anchor missing entry_body.")
                    if not cp.anchor_signature:
                        errors.append("Rekor transparency_anchor missing signedEntryTimestamp (SET).")
                    if not isinstance(cp.inclusion_proof, dict):
                        errors.append("Rekor transparency_anchor missing inclusion_proof.")

                    body_bytes: bytes | None = None
                    if cp.entry_body:
                        try:
                            body_bytes = base64.b64decode(cp.entry_body, validate=True)
                            entry_obj = json.loads(body_bytes.decode("utf-8"))
                            hash_obj = (
                                entry_obj.get("spec", {})
                                .get("data", {})
                                .get("hash", {})
                            )
                            if entry_obj.get("kind") != "hashedrekord":
                                errors.append(
                                    f"Unexpected Rekor entry kind '{entry_obj.get('kind')}'."
                                )
                            if hash_obj.get("algorithm") != "sha256" or hash_obj.get("value") != expected_digest:
                                errors.append(
                                    "Rekor entry_body hash does not match checkpoint_digest."
                                )
                        except Exception as exc:
                            errors.append(f"Invalid Rekor entry_body: {exc}")
                            body_bytes = None

                    rekor_pub_pem: str | None = None
                    if trusted_anchor_public_key_pem is not None:
                        if (
                            cp.anchor_public_key_pem is not None
                            and cp.anchor_public_key_pem.strip()
                            != trusted_anchor_public_key_pem.strip()
                        ):
                            errors.append(
                                "Pinned Rekor transparency anchor public key mismatch."
                            )
                        rekor_pub_pem = trusted_anchor_public_key_pem
                    elif require_transparency_anchor:
                        errors.append(
                            "Missing trusted_anchor_public_key_pem for Rekor SET verification."
                        )
                    elif cp.anchor_public_key_pem:
                        rekor_pub_pem = cp.anchor_public_key_pem
                    else:
                        errors.append(
                            "Missing anchor_public_key_pem on Rekor checkpoint."
                        )

                    if rekor_pub_pem is not None and cp.entry_body and cp.anchor_signature:
                        int_time = cp.integrated_time_unix
                        if int_time is None:
                            try:
                                int_time = int(
                                    datetime.fromisoformat(cp.integrated_time).timestamp()
                                )
                            except ValueError:
                                int_time = -1
                        if int_time < 0:
                            errors.append("Invalid Rekor integrated_time for SET verification.")
                        else:
                            set_ok, set_msg = verify_rekor_set_signature(
                                rekor_pub_pem,
                                body_b64=cp.entry_body,
                                integrated_time=int_time,
                                log_id=cp.log_id,
                                log_index=cp.log_index,
                                set_b64=cp.anchor_signature,
                            )
                            if not set_ok:
                                errors.append(set_msg)

                    if isinstance(cp.inclusion_proof, dict) and body_bytes is not None:
                        proof = cp.inclusion_proof
                        proof_idx = proof.get("logIndex", cp.log_index)
                        if int(proof_idx) != cp.log_index:
                            errors.append(
                                f"Rekor inclusion_proof logIndex ({proof_idx}) != checkpoint log_index ({cp.log_index})."
                            )
                        tree_size = proof.get("treeSize")
                        root_hash = proof.get("rootHash")
                        hashes_list = proof.get("hashes")
                        if (
                            not isinstance(tree_size, int)
                            or not isinstance(root_hash, str)
                            or not isinstance(hashes_list, list)
                        ):
                            errors.append(
                                "Rekor inclusion_proof must include integer treeSize, string rootHash, and list hashes."
                            )
                        else:
                            merkle_ok, merkle_msg = verify_rfc6962_inclusion_proof(
                                body_bytes,
                                int(proof_idx),
                                tree_size,
                                [str(h) for h in hashes_list],
                                root_hash,
                            )
                            if not merkle_ok:
                                errors.append(merkle_msg)
                            ckpt_note = proof.get("checkpoint")
                            if isinstance(ckpt_note, str) and ckpt_note.strip():
                                if rekor_pub_pem is not None:
                                    ckpt_ok, ckpt_msg = verify_rekor_checkpoint_note(
                                        ckpt_note,
                                        rekor_pub_pem,
                                        expected_root_hash=root_hash,
                                        expected_tree_size=tree_size,
                                        expected_origin=expected_rekor_origin,
                                        require_signature=require_checkpoint_signature,
                                    )
                                    if not ckpt_ok:
                                        errors.append(ckpt_msg)
                                else:
                                    if require_checkpoint_signature:
                                        errors.append(
                                            "Cannot verify Rekor checkpoint note C2SP signature without a trusted Rekor public key."
                                        )
                                    else:
                                        ckpt_lines = ckpt_note.strip().splitlines()
                                        if len(ckpt_lines) >= 3:
                                            try:
                                                ckpt_root = base64.b64decode(ckpt_lines[2].strip())
                                                if ckpt_root.hex() != root_hash.lower():
                                                    errors.append(
                                                        "Rekor inclusion_proof signed checkpoint root mismatch."
                                                    )
                                            except Exception as exc:
                                                errors.append(
                                                    f"Invalid Rekor inclusion_proof checkpoint note: {exc}"
                                                )
                            elif require_transparency_anchor and require_checkpoint_signature:
                                errors.append(
                                    "Rekor inclusion_proof missing signed checkpoint note."
                                )
                else:
                    errors.append(f"Unsupported transparency_anchor type: {cp.anchor_type}")
            except Exception as exc:
                errors.append(f"Invalid transparency_anchor: {exc}")

        return (len(errors) == 0, errors)
