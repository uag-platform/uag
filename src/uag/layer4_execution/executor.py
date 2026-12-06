"""ControlledExecutor — cryptographic grant verification, execution, and compensating rollback."""

from __future__ import annotations

import sqlite3
import threading
from datetime import datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from uag.core.models import (
    ActionProposal,
    CompensableConnector,
    ExecutionGrant,
    ExecutionResult,
    InfrastructureConnector,
    sha256_hex,
    utc_now,
)
from uag.layer5_governance.identity import KeyPair

if TYPE_CHECKING:
    from uag.adapters.base import IndustryAdapter
    from uag.layer5_governance.reference_monitor import ReferenceMonitor


@runtime_checkable
class ExecutionStateStore(Protocol):
    """Durable anti-replay nonce and idempotency key store for Layer 4."""

    def consume_nonce_and_key(
        self, nonce: str, idempotency_key: str, expires_at: datetime
    ) -> tuple[bool, str]:
        ...

    def prune_expired(self, now: datetime | None = None) -> int:
        ...


class InMemoryExecutionStateStore:
    """Thread-safe in-memory nonce & idempotency store for tests and embedded runs."""

    def __init__(self, retention_grace_seconds: int = 300) -> None:
        self._retention_grace_seconds = max(0, retention_grace_seconds)
        self._lock = threading.Lock()
        self._nonces: dict[str, datetime] = {}
        self._keys: dict[str, datetime] = {}

    def _prune_unlocked(self, now: datetime) -> int:
        expired_nonces = [k for k, exp in self._nonces.items() if exp < now]
        for k in expired_nonces:
            del self._nonces[k]
        expired_keys = [k for k, exp in self._keys.items() if exp < now]
        for k in expired_keys:
            del self._keys[k]
        return len(expired_nonces) + len(expired_keys)

    def prune_expired(self, now: datetime | None = None) -> int:
        current = now or utc_now()
        with self._lock:
            return self._prune_unlocked(current)

    def consume_nonce_and_key(
        self, nonce: str, idempotency_key: str, expires_at: datetime
    ) -> tuple[bool, str]:
        now = utc_now()
        retain_until = max(expires_at, now) + timedelta(seconds=self._retention_grace_seconds)
        with self._lock:
            self._prune_unlocked(now)
            if nonce in self._nonces:
                return (False, "Replay detected: ExecutionGrant nonce already used.")
            if idempotency_key in self._keys:
                return (False, "Duplicate execution blocked by idempotency key.")
            self._nonces[nonce] = retain_until
            self._keys[idempotency_key] = retain_until
            return (True, "ok")


class SqliteExecutionStateStore:
    """SQLite WAL-backed durable nonce & idempotency store surviving executor restarts."""

    def __init__(
        self, db_path: Path | str, retention_grace_seconds: int = 300
    ) -> None:
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._retention_grace_seconds = max(0, retention_grace_seconds)
        self._lock = threading.Lock()
        conn = self._connect()
        try:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS used_nonces (
                    nonce TEXT PRIMARY KEY,
                    retain_until TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS executed_keys (
                    idempotency_key TEXT PRIMARY KEY,
                    retain_until TEXT NOT NULL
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

    def prune_expired(self, now: datetime | None = None) -> int:
        now_iso = (now or utc_now()).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                c1 = conn.execute(
                    "DELETE FROM used_nonces WHERE retain_until < ?", (now_iso,)
                ).rowcount
                c2 = conn.execute(
                    "DELETE FROM executed_keys WHERE retain_until < ?", (now_iso,)
                ).rowcount
                conn.commit()
                return int(c1 + c2)
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def consume_nonce_and_key(
        self, nonce: str, idempotency_key: str, expires_at: datetime
    ) -> tuple[bool, str]:
        now = utc_now()
        now_iso = now.isoformat()
        retain_until = (
            max(expires_at, now) + timedelta(seconds=self._retention_grace_seconds)
        ).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("DELETE FROM used_nonces WHERE retain_until < ?", (now_iso,))
                conn.execute("DELETE FROM executed_keys WHERE retain_until < ?", (now_iso,))

                if conn.execute(
                    "SELECT 1 FROM used_nonces WHERE nonce = ?", (nonce,)
                ).fetchone():
                    conn.rollback()
                    return (False, "Replay detected: ExecutionGrant nonce already used.")

                if conn.execute(
                    "SELECT 1 FROM executed_keys WHERE idempotency_key = ?",
                    (idempotency_key,),
                ).fetchone():
                    conn.rollback()
                    return (False, "Duplicate execution blocked by idempotency key.")

                conn.execute(
                    "INSERT INTO used_nonces (nonce, retain_until) VALUES (?, ?)",
                    (nonce, retain_until),
                )
                conn.execute(
                    "INSERT INTO executed_keys (idempotency_key, retain_until) VALUES (?, ?)",
                    (idempotency_key, retain_until),
                )
                conn.commit()
                return (True, "ok")
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()


class ControlledExecutor:
    """Executes only operations backed by a valid, single-use ReferenceMonitor grant."""

    def __init__(
        self,
        monitor_public_key: Ed25519PublicKey,
        connector: InfrastructureConnector,
        adapter: IndustryAdapter | None = None,
        monitor_audit_sink: ReferenceMonitor | Any | None = None,
        *,
        state_store: ExecutionStateStore | None = None,
        state_db_path: Path | str | None = None,
    ) -> None:
        # Never holds private signing key—only public key to verify ReferenceMonitor grants.
        self._monitor_public_key = monitor_public_key
        self._connector = connector
        self._adapter = adapter
        self._monitor_audit_sink = monitor_audit_sink
        if state_store is not None:
            self._state_store: ExecutionStateStore = state_store
        elif state_db_path is not None:
            self._state_store = SqliteExecutionStateStore(state_db_path)
        else:
            self._state_store = InMemoryExecutionStateStore()

    def execute(
        self, grant: ExecutionGrant, proposal: ActionProposal
    ) -> ExecutionResult:
        """Verify Ed25519 grant, single-use nonce, expiry, params hash; execute & post-verify."""
        # 1. Cryptographic signature verification
        if not KeyPair.verify_with_public_key(
            self._monitor_public_key, grant.signable_payload(), grant.signature
        ):
            return self._reject(grant, proposal, "Invalid ReferenceMonitor grant signature.")

        # 2. Expiration check
        if utc_now() > grant.expires_at:
            return self._reject(grant, proposal, "ExecutionGrant has expired.")

        # 3. Binding checks against ActionProposal
        if (
            grant.proposal_id != proposal.proposal_id
            or grant.action_type != proposal.action_type
            or grant.target_id != proposal.target_id
        ):
            return self._reject(grant, proposal, "ExecutionGrant does not match proposal identity/target.")

        if grant.params_hash != sha256_hex(proposal.parameters):
            return self._reject(grant, proposal, "ExecutionGrant params_hash mismatch (parameter tampering).")

        # 4. Atomic durable single-use nonce & idempotency check
        idempotency_key = f"{grant.grant_id}:{proposal.proposal_id}"
        consumed, err_msg = self._state_store.consume_nonce_and_key(
            grant.nonce, idempotency_key, grant.expires_at
        )
        if not consumed:
            return self._reject(grant, proposal, err_msg)

        # 5. Prepare fine-grained compensation (preferred) and fallback snapshot
        comp_state: dict[str, Any] | None = None
        if isinstance(self._connector, CompensableConnector):
            comp_state = self._connector.prepare_compensation(
                proposal.action_type, proposal.target_id, proposal.parameters
            )
        snapshot = self._connector.snapshot_state()

        # 6. Execute narrowly scoped operation
        op_ok, op_msg = self._connector.execute_operation(
            proposal.action_type, proposal.target_id, proposal.parameters
        )
        if not op_ok:
            strategy, rollback_detail = self._rollback(proposal, comp_state, snapshot)
            result = ExecutionResult(
                grant_id=grant.grant_id,
                proposal_id=proposal.proposal_id,
                action_type=proposal.action_type,
                target_id=proposal.target_id,
                success=False,
                rolled_back=True,
                rollback_strategy=strategy,
                idempotency_key=idempotency_key,
                post_check_passed=False,
                message=f"Operation failed ({op_msg}); {rollback_detail}",
            )
            self._record_outcome(result)
            return result

        # 7. Post-execution health & industry invariant verification
        if self._adapter is not None:
            inv_ok, inv_msg = self._adapter.verify_domain_invariants(self._connector)
        else:
            inv_ok, inv_msg = self._connector.verify_health_and_invariants()

        if not inv_ok:
            strategy, rollback_detail = self._rollback(proposal, comp_state, snapshot)
            result = ExecutionResult(
                grant_id=grant.grant_id,
                proposal_id=proposal.proposal_id,
                action_type=proposal.action_type,
                target_id=proposal.target_id,
                success=False,
                rolled_back=True,
                rollback_strategy=strategy,
                idempotency_key=idempotency_key,
                post_check_passed=False,
                message=f"Post-execution invariant failed ({inv_msg}); {rollback_detail}",
            )
            self._record_outcome(result)
            return result

        result = ExecutionResult(
            grant_id=grant.grant_id,
            proposal_id=proposal.proposal_id,
            action_type=proposal.action_type,
            target_id=proposal.target_id,
            success=True,
            rolled_back=False,
            rollback_strategy="none",
            idempotency_key=idempotency_key,
            post_check_passed=True,
            message=op_msg,
        )
        self._record_outcome(result)
        return result

    def _rollback(
        self,
        proposal: ActionProposal,
        comp_state: dict[str, Any] | None,
        snapshot: dict[str, Any],
    ) -> tuple[str, str]:
        """Prefer targeted compensating transaction; fall back to snapshot restore."""
        if comp_state is not None and isinstance(self._connector, CompensableConnector):
            comp_ok, comp_msg = self._connector.compensate_operation(
                proposal.action_type, proposal.target_id, comp_state
            )
            if comp_ok:
                return ("compensation", f"rolled back via compensating transaction ({comp_msg}).")

        self._connector.restore_snapshot(snapshot)
        return ("snapshot", "rolled back to pre-exec snapshot.")

    def _reject(
        self, grant: ExecutionGrant, proposal: ActionProposal, reason: str
    ) -> ExecutionResult:
        result = ExecutionResult(
            grant_id=grant.grant_id,
            proposal_id=proposal.proposal_id,
            action_type=proposal.action_type,
            target_id=proposal.target_id,
            success=False,
            rolled_back=False,
            rollback_strategy="none",
            post_check_passed=False,
            message=f"REJECTED by ControlledExecutor: {reason}",
        )
        self._record_outcome(result)
        return result

    def _record_outcome(self, result: ExecutionResult) -> None:
        if self._monitor_audit_sink is not None:
            self._monitor_audit_sink.record_execution_outcome(
                "controlled-executor",
                result.model_dump(mode="json"),
            )
