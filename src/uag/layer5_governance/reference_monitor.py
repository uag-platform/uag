"""ReferenceMonitor — non-bypassable Layer 5 authorization & capability issuer."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
import threading
from typing import Any, Protocol, runtime_checkable
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from uag.core.models import (
    ActionProposal,
    ActionType,
    AgentRole,
    AutonomyLevel,
    EscalationRequest,
    ExecutionGrant,
    GovernanceDecision,
    GovernanceDecisionType,
    PrincipalType,
    TrustLevel,
    sha256_hex,
    utc_now,
)
from uag.layer5_governance.audit import AuditLedger, TransparencyAnchor
from uag.layer5_governance.identity import IdentityRegistry, KeyPair, OperatorChallenge
from uag.layer5_governance.policy import PolicyContext, PolicyEngine


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


@runtime_checkable
class MonitorStateStore(Protocol):
    """Durable state store for ReferenceMonitor configuration, challenges, escalations, and receipts."""

    def load_config(self) -> tuple[int, bool, str | None] | None:
        ...

    def save_config(
        self, autonomy_level: int, safe_mode: bool, safe_mode_reason: str | None
    ) -> None:
        ...

    def save_escalation(self, esc: EscalationRequest) -> None:
        ...

    def get_escalation(self, escalation_id: str) -> EscalationRequest | None:
        ...

    def list_escalations(self, status: str | None = None) -> list[EscalationRequest]:
        ...

    def save_challenge(self, challenge: OperatorChallenge) -> None:
        ...

    def pop_challenge(self, nonce: str) -> OperatorChallenge | None:
        ...

    def is_receipt_consumed(self, receipt_id: str, now: datetime | None = None) -> bool:
        ...

    def consume_receipt(
        self,
        receipt_id: str,
        proposal_id: str,
        retain_until: datetime,
        now: datetime | None = None,
    ) -> bool:
        ...

    def consume_receipts(
        self,
        receipts: list[tuple[str, datetime]],
        proposal_id: str,
        now: datetime | None = None,
    ) -> tuple[bool, str | None]:
        ...

    def decide_escalation_cas(
        self,
        escalation_id: str,
        new_status: str,
        decided_by: str,
        decided_at: datetime,
    ) -> EscalationRequest | None:
        ...


class InMemoryMonitorStateStore:
    """Thread-safe in-memory MonitorStateStore for embedded/test runs."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._config: tuple[int, bool, str | None] | None = None
        self._escalations: dict[str, EscalationRequest] = {}
        self._challenges: dict[str, OperatorChallenge] = {}
        self._consumed_receipts: dict[str, datetime] = {}

    def load_config(self) -> tuple[int, bool, str | None] | None:
        with self._lock:
            return self._config

    def save_config(
        self, autonomy_level: int, safe_mode: bool, safe_mode_reason: str | None
    ) -> None:
        with self._lock:
            self._config = (autonomy_level, safe_mode, safe_mode_reason)

    def save_escalation(self, esc: EscalationRequest) -> None:
        with self._lock:
            self._escalations[esc.escalation_id] = esc.model_copy(deep=True)

    def get_escalation(self, escalation_id: str) -> EscalationRequest | None:
        with self._lock:
            esc = self._escalations.get(escalation_id)
            return esc.model_copy(deep=True) if esc is not None else None

    def list_escalations(self, status: str | None = None) -> list[EscalationRequest]:
        with self._lock:
            items = [e.model_copy(deep=True) for e in self._escalations.values()]
            if status is not None:
                items = [e for e in items if e.status == status]
            return items

    def save_challenge(self, challenge: OperatorChallenge) -> None:
        with self._lock:
            self._challenges[challenge.nonce] = challenge.model_copy(deep=True)

    def pop_challenge(self, nonce: str) -> OperatorChallenge | None:
        with self._lock:
            return self._challenges.pop(nonce, None)

    def _prune_receipts_unlocked(self, now: datetime) -> None:
        expired = [rid for rid, exp in self._consumed_receipts.items() if exp < now]
        for rid in expired:
            del self._consumed_receipts[rid]

    def is_receipt_consumed(self, receipt_id: str, now: datetime | None = None) -> bool:
        current = now or utc_now()
        with self._lock:
            self._prune_receipts_unlocked(current)
            return receipt_id in self._consumed_receipts

    def consume_receipt(
        self,
        receipt_id: str,
        proposal_id: str,
        retain_until: datetime,
        now: datetime | None = None,
    ) -> bool:
        ok, _ = self.consume_receipts([(receipt_id, retain_until)], proposal_id, now=now)
        return ok

    def consume_receipts(
        self,
        receipts: list[tuple[str, datetime]],
        proposal_id: str,
        now: datetime | None = None,
    ) -> tuple[bool, str | None]:
        if not receipts:
            return (True, None)
        current = now or utc_now()
        with self._lock:
            self._prune_receipts_unlocked(current)
            seen: set[str] = set()
            for receipt_id, _ in receipts:
                if receipt_id in self._consumed_receipts or receipt_id in seen:
                    return (False, receipt_id)
                seen.add(receipt_id)
            for receipt_id, retain_until in receipts:
                self._consumed_receipts[receipt_id] = retain_until
            return (True, None)

    def decide_escalation_cas(
        self,
        escalation_id: str,
        new_status: str,
        decided_by: str,
        decided_at: datetime,
    ) -> EscalationRequest | None:
        with self._lock:
            esc = self._escalations.get(escalation_id)
            if esc is None or esc.status != "pending":
                return None
            updated = esc.model_copy(deep=True)
            updated.status = new_status
            updated.decided_by = decided_by
            updated.decided_at = decided_at
            self._escalations[escalation_id] = updated
            return updated.model_copy(deep=True)


class SqliteMonitorStateStore:
    """SQLite WAL-backed durable state store for Layer 5 ReferenceMonitor."""

    def __init__(self, db_path: Path | str) -> None:
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        conn = self._connect()
        try:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS monitor_config (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    autonomy_level INTEGER NOT NULL,
                    safe_mode INTEGER NOT NULL,
                    safe_mode_reason TEXT
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS escalations (
                    escalation_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    status TEXT NOT NULL,
                    data_json TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS operator_challenges (
                    nonce TEXT PRIMARY KEY,
                    operator_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    issued_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS consumed_receipts (
                    receipt_id TEXT PRIMARY KEY,
                    proposal_id TEXT NOT NULL,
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

    def load_config(self) -> tuple[int, bool, str | None] | None:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT autonomy_level, safe_mode, safe_mode_reason FROM monitor_config WHERE id = 1"
                ).fetchone()
                if row is None:
                    return None
                return (int(row[0]), bool(row[1]), row[2])
            finally:
                conn.close()

    def save_config(
        self, autonomy_level: int, safe_mode: bool, safe_mode_reason: str | None
    ) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    INSERT INTO monitor_config (id, autonomy_level, safe_mode, safe_mode_reason)
                    VALUES (1, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        autonomy_level = excluded.autonomy_level,
                        safe_mode = excluded.safe_mode,
                        safe_mode_reason = excluded.safe_mode_reason
                    """,
                    (int(autonomy_level), 1 if safe_mode else 0, safe_mode_reason),
                )
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def save_escalation(self, esc: EscalationRequest) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    INSERT INTO escalations (escalation_id, created_at, status, data_json)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(escalation_id) DO UPDATE SET
                        status = excluded.status,
                        data_json = excluded.data_json
                    """,
                    (
                        esc.escalation_id,
                        esc.created_at.isoformat(),
                        esc.status,
                        esc.model_dump_json(),
                    ),
                )
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def get_escalation(self, escalation_id: str) -> EscalationRequest | None:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT data_json FROM escalations WHERE escalation_id = ?",
                    (escalation_id,),
                ).fetchone()
                if row is None:
                    return None
                return EscalationRequest.model_validate_json(row[0])
            finally:
                conn.close()

    def list_escalations(self, status: str | None = None) -> list[EscalationRequest]:
        with self._lock:
            conn = self._connect()
            try:
                if status is not None:
                    rows = conn.execute(
                        "SELECT data_json FROM escalations WHERE status = ? ORDER BY created_at ASC",
                        (status,),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT data_json FROM escalations ORDER BY created_at ASC"
                    ).fetchall()
                return [EscalationRequest.model_validate_json(r[0]) for r in rows]
            finally:
                conn.close()

    def save_challenge(self, challenge: OperatorChallenge) -> None:
        with self._lock:
            conn = self._connect()
            try:
                now_iso = utc_now().isoformat()
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "DELETE FROM operator_challenges WHERE expires_at < ?",
                    (now_iso,),
                )
                conn.execute(
                    """
                    INSERT OR REPLACE INTO operator_challenges
                    (nonce, operator_id, action, issued_at, expires_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        challenge.nonce,
                        challenge.operator_id,
                        challenge.action,
                        challenge.issued_at.isoformat(),
                        challenge.expires_at.isoformat(),
                    ),
                )
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def pop_challenge(self, nonce: str) -> OperatorChallenge | None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    """
                    SELECT nonce, operator_id, action, issued_at, expires_at
                    FROM operator_challenges WHERE nonce = ?
                    """,
                    (nonce,),
                ).fetchone()
                if row is None:
                    conn.rollback()
                    return None
                conn.execute(
                    "DELETE FROM operator_challenges WHERE nonce = ?",
                    (nonce,),
                )
                conn.commit()
                return OperatorChallenge(
                    nonce=row[0],
                    operator_id=row[1],
                    action=row[2],
                    issued_at=datetime.fromisoformat(row[3]),
                    expires_at=datetime.fromisoformat(row[4]),
                )
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def is_receipt_consumed(self, receipt_id: str, now: datetime | None = None) -> bool:
        now_iso = (now or utc_now()).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "DELETE FROM consumed_receipts WHERE retain_until < ?",
                    (now_iso,),
                )
                row = conn.execute(
                    "SELECT 1 FROM consumed_receipts WHERE receipt_id = ?",
                    (receipt_id,),
                ).fetchone()
                conn.commit()
                return row is not None
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def consume_receipt(
        self,
        receipt_id: str,
        proposal_id: str,
        retain_until: datetime,
        now: datetime | None = None,
    ) -> bool:
        ok, _ = self.consume_receipts([(receipt_id, retain_until)], proposal_id, now=now)
        return ok

    def consume_receipts(
        self,
        receipts: list[tuple[str, datetime]],
        proposal_id: str,
        now: datetime | None = None,
    ) -> tuple[bool, str | None]:
        if not receipts:
            return (True, None)
        now_iso = (now or utc_now()).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "DELETE FROM consumed_receipts WHERE retain_until < ?",
                    (now_iso,),
                )
                seen: set[str] = set()
                for receipt_id, _ in receipts:
                    if receipt_id in seen or conn.execute(
                        "SELECT 1 FROM consumed_receipts WHERE receipt_id = ?",
                        (receipt_id,),
                    ).fetchone():
                        conn.rollback()
                        return (False, receipt_id)
                    seen.add(receipt_id)
                for receipt_id, retain_until in receipts:
                    conn.execute(
                        """
                        INSERT INTO consumed_receipts (receipt_id, proposal_id, retain_until)
                        VALUES (?, ?, ?)
                        """,
                        (receipt_id, proposal_id, retain_until.isoformat()),
                    )
                conn.commit()
                return (True, None)
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def decide_escalation_cas(
        self,
        escalation_id: str,
        new_status: str,
        decided_by: str,
        decided_at: datetime,
    ) -> EscalationRequest | None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT data_json FROM escalations WHERE escalation_id = ? AND status = 'pending'",
                    (escalation_id,),
                ).fetchone()
                if row is None:
                    conn.rollback()
                    return None
                esc = EscalationRequest.model_validate_json(row[0])
                esc.status = new_status
                esc.decided_by = decided_by
                esc.decided_at = decided_at
                cursor = conn.execute(
                    """
                    UPDATE escalations
                    SET status = ?, data_json = ?
                    WHERE escalation_id = ? AND status = 'pending'
                    """,
                    (new_status, esc.model_dump_json(), escalation_id),
                )
                if cursor.rowcount != 1:
                    conn.rollback()
                    return None
                conn.commit()
                return esc
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()


class ReferenceMonitor:
    """Independent security monitor mediating all sensitive infrastructure operations."""

    def __init__(
        self,
        identity_registry: IdentityRegistry,
        policy_engine: PolicyEngine,
        initial_autonomy: AutonomyLevel = AutonomyLevel.L4_CONDITIONAL_AUTONOMY,
        grant_ttl_seconds: int = 30,
        monitor_keypair: KeyPair | None = None,
        audit_storage_path: Path | str | None = None,
        require_operator_nonce: bool = False,
        operator_quorum: int = 1,
        require_signed_telemetry: bool = False,
        state_store: MonitorStateStore | None = None,
        state_db_path: Path | str | None = None,
        max_telemetry_age_seconds: int = 300,
    ) -> None:
        self._monitor_keypair = monitor_keypair or KeyPair()
        self._identity_registry = identity_registry
        self._identity_registry.register(
            "reference-monitor",
            PrincipalType.REFERENCE_MONITOR,
            self._monitor_keypair.public_key,
        )
        self._policy_engine = policy_engine
        self._audit_ledger = AuditLedger(
            self._monitor_keypair, storage_path=audit_storage_path
        )
        if state_store is not None:
            self._state_store: MonitorStateStore = state_store
        elif state_db_path is not None:
            self._state_store = SqliteMonitorStateStore(state_db_path)
        else:
            self._state_store = InMemoryMonitorStateStore()

        persisted_cfg = self._state_store.load_config()
        if persisted_cfg is not None:
            self._autonomy_level = AutonomyLevel(persisted_cfg[0])
            self._safe_mode = persisted_cfg[1]
            self._safe_mode_reason = persisted_cfg[2]
        else:
            self._autonomy_level = initial_autonomy
            self._safe_mode = False
            self._safe_mode_reason = None
            self._state_store.save_config(
                int(self._autonomy_level), self._safe_mode, self._safe_mode_reason
            )

        self._grant_ttl_seconds = grant_ttl_seconds
        self._max_telemetry_age_seconds = max(1, int(max_telemetry_age_seconds))
        self._require_operator_nonce = require_operator_nonce
        self._operator_quorum = max(1, operator_quorum)
        self._require_signed_telemetry = require_signed_telemetry

        self._audit_ledger.record(
            event_type="REFERENCE_MONITOR_INITIALIZED",
            actor_id="reference-monitor",
            payload={"autonomy_level": int(self._autonomy_level)},
        )

    @property
    def public_key(self) -> Ed25519PublicKey:
        """Expose ONLY the verification public key to Layer 4 ControlledExecutor."""
        return self._monitor_keypair.public_key

    @property
    def public_key_pem(self) -> str:
        return self._monitor_keypair.public_key_pem()

    @property
    def require_operator_nonce(self) -> bool:
        return self._require_operator_nonce

    @require_operator_nonce.setter
    def require_operator_nonce(self, enabled: bool) -> None:
        self._require_operator_nonce = enabled

    @property
    def require_signed_telemetry(self) -> bool:
        return self._require_signed_telemetry

    @require_signed_telemetry.setter
    def require_signed_telemetry(self, enabled: bool) -> None:
        self._require_signed_telemetry = enabled

    @property
    def operator_quorum(self) -> int:
        return self._operator_quorum

    @property
    def identity_registry(self) -> IdentityRegistry:
        return self._identity_registry

    def export_compliance_bundle(
        self,
        adapter_name: str,
        frameworks: list[str],
        *,
        transparency_anchor: TransparencyAnchor | None = None,
    ) -> dict[str, Any]:
        return self._audit_ledger.export_compliance_bundle(
            adapter_name, frameworks, transparency_anchor=transparency_anchor
        )

    def issue_operator_challenge(
        self, operator_id: str, action: str, ttl_seconds: int = 60
    ) -> OperatorChallenge:
        """Issue a single-use anti-replay challenge nonce for a registered human operator."""
        principal = self._identity_registry.get(operator_id)
        if (
            not principal
            or not principal.active
            or principal.principal_type != PrincipalType.HUMAN_OPERATOR
        ):
            raise PermissionError(
                f"Unknown or inactive human operator '{operator_id}'."
            )
        now = utc_now()
        challenge = OperatorChallenge(
            nonce=uuid4().hex,
            operator_id=operator_id,
            action=action,
            issued_at=now,
            expires_at=now + timedelta(seconds=ttl_seconds),
        )
        self._state_store.save_challenge(challenge)
        return challenge

    def _verify_operator_authorization(
        self,
        payload: dict[str, Any],
        operator_id: str,
        operator_signature: str,
        nonce: str | None = None,
        additional_approvals: list[tuple[str, str]] | None = None,
    ) -> tuple[bool, str]:
        if self._require_operator_nonce and not nonce:
            return (False, "missing_operator_nonce")

        signed_payload = dict(payload)
        if nonce is not None:
            challenge = self._state_store.pop_challenge(nonce)
            if challenge is None:
                return (False, "invalid_or_replayed_nonce")
            if utc_now() > _as_utc(challenge.expires_at):
                return (False, "expired_operator_nonce")
            if challenge.operator_id != operator_id or challenge.action != payload.get("action"):
                return (False, "nonce_binding_mismatch")
            signed_payload["nonce"] = nonce

        candidates: list[tuple[str, str]] = [(operator_id, operator_signature)]
        if additional_approvals:
            candidates.extend(additional_approvals)

        verified_operators: set[str] = set()
        for op_id, sig in candidates:
            principal = self._identity_registry.get(op_id)
            if (
                not principal
                or not principal.active
                or principal.principal_type != PrincipalType.HUMAN_OPERATOR
                or not self._identity_registry.verify_signature(op_id, signed_payload, sig)
            ):
                return (False, f"invalid_operator_signature:{op_id}")
            verified_operators.add(op_id)

        if len(verified_operators) < self._operator_quorum:
            return (
                False,
                f"insufficient_quorum:{len(verified_operators)}<{self._operator_quorum}",
            )

        return (True, "ok")

    @property
    def audit_ledger(self) -> AuditLedger:
        return self._audit_ledger

    @property
    def autonomy_level(self) -> AutonomyLevel:
        return self._autonomy_level

    @property
    def safe_mode(self) -> bool:
        return self._safe_mode

    @property
    def safe_mode_reason(self) -> str | None:
        return self._safe_mode_reason

    def set_autonomy_level(
        self,
        level: AutonomyLevel,
        operator_id: str,
        operator_signature: str,
        nonce: str | None = None,
        additional_approvals: list[tuple[str, str]] | None = None,
    ) -> bool:
        payload = {"action": "set_autonomy_level", "level": int(level), "operator_id": operator_id}
        ok, err = self._verify_operator_authorization(
            payload,
            operator_id,
            operator_signature,
            nonce=nonce,
            additional_approvals=additional_approvals,
        )
        if not ok:
            self._audit_ledger.record(
                "AUTONOMY_CHANGE_REJECTED",
                operator_id,
                {"requested_level": int(level), "reason": err},
            )
            return False

        old = self._autonomy_level
        self._autonomy_level = level
        self._state_store.save_config(
            int(self._autonomy_level), self._safe_mode, self._safe_mode_reason
        )
        self._audit_ledger.record(
            "AUTONOMY_LEVEL_CHANGED",
            operator_id,
            {"from": int(old), "to": int(level)},
        )
        return True

    def engage_safe_mode(
        self,
        reason: str,
        actor_id: str,
        signature: str,
        nonce: str | None = None,
        additional_approvals: list[tuple[str, str]] | None = None,
    ) -> bool:
        payload = {"action": "engage_safe_mode", "reason": reason, "actor_id": actor_id}
        principal = self._identity_registry.get(actor_id)
        if not principal or not principal.active:
            self._audit_ledger.record("SAFE_MODE_ENGAGE_REJECTED", actor_id, {"reason": reason})
            return False

        if principal.principal_type == PrincipalType.FALLBACK_CONTROLLER:
            if not self._identity_registry.verify_signature(actor_id, payload, signature):
                self._audit_ledger.record("SAFE_MODE_ENGAGE_REJECTED", actor_id, {"reason": reason})
                return False
        elif principal.principal_type == PrincipalType.HUMAN_OPERATOR:
            ok, err = self._verify_operator_authorization(
                payload,
                actor_id,
                signature,
                nonce=nonce,
                additional_approvals=additional_approvals,
            )
            if not ok:
                self._audit_ledger.record(
                    "SAFE_MODE_ENGAGE_REJECTED", actor_id, {"reason": reason, "error": err}
                )
                return False
        else:
            self._audit_ledger.record("SAFE_MODE_ENGAGE_REJECTED", actor_id, {"reason": reason})
            return False

        self._safe_mode = True
        self._safe_mode_reason = reason
        self._state_store.save_config(
            int(self._autonomy_level), self._safe_mode, self._safe_mode_reason
        )
        self._audit_ledger.record(
            "SAFE_MODE_ENGAGED", actor_id, {"reason": reason}
        )
        return True

    def disengage_safe_mode(
        self,
        operator_id: str,
        operator_signature: str,
        nonce: str | None = None,
        additional_approvals: list[tuple[str, str]] | None = None,
    ) -> bool:
        payload = {"action": "disengage_safe_mode", "operator_id": operator_id}
        ok, err = self._verify_operator_authorization(
            payload,
            operator_id,
            operator_signature,
            nonce=nonce,
            additional_approvals=additional_approvals,
        )
        if not ok:
            self._audit_ledger.record(
                "SAFE_MODE_DISENGAGE_REJECTED", operator_id, {"reason": err}
            )
            return False

        self._safe_mode = False
        self._safe_mode_reason = None
        self._state_store.save_config(
            int(self._autonomy_level), self._safe_mode, self._safe_mode_reason
        )
        self._audit_ledger.record("SAFE_MODE_DISENGAGED", operator_id, {})
        return True

    def evaluate_and_authorize(
        self,
        proposal: ActionProposal,
        context: PolicyContext | None = None,
    ) -> GovernanceDecision:
        """Verify signatures, enforce policy, log decision, and mint single-use ExecutionGrant."""
        # 1. Verify proposer cryptographic identity
        if not self._identity_registry.verify_signature(
            proposal.agent_id, proposal.signable_payload(), proposal.signature
        ):
            self._audit_ledger.record(
                "PROPOSAL_REJECTED_BAD_SIGNATURE",
                proposal.agent_id,
                {"proposal_id": proposal.proposal_id, "action": proposal.action_type.value},
            )
            return GovernanceDecision(
                decision=GovernanceDecisionType.DENY,
                reason=f"Invalid or missing Ed25519 signature for principal '{proposal.agent_id}'.",
                rule_id="IDENTITY-INVALID-SIG",
            )

        principal = self._identity_registry.get(proposal.agent_id)
        if principal and principal.role is not None and principal.role != proposal.agent_role:
            self._audit_ledger.record(
                "PROPOSAL_REJECTED_ROLE_SPOOF",
                proposal.agent_id,
                {"claimed_role": proposal.agent_role.value, "registered_role": principal.role.value},
            )
            return GovernanceDecision(
                decision=GovernanceDecisionType.DENY,
                reason="Agent role claim does not match IdentityRegistry.",
                rule_id="IDENTITY-ROLE-MISMATCH",
            )

        ctx = context or PolicyContext(autonomy_level=self._autonomy_level)
        ctx.autonomy_level = self._autonomy_level
        ctx.safe_mode = self._safe_mode
        ctx.verified_trusted_telemetry = False
        ctx.verified_telemetry_ids = []
        ctx.corroborated_security_threat = False
        ctx.require_signed_telemetry = self._require_signed_telemetry

        now = utc_now()
        # 2. Verify Layer 1 telemetry collector receipts (non-spoofable, fresh, scoped, anti-replay IFC)
        verified_trusted_ids: set[str] = set()
        verified_security_threat = False
        receipts_to_consume: list[tuple[str, datetime]] = []
        seen_receipt_ids: set[str] = set()
        for rcpt in proposal.telemetry_receipts:
            collector = self._identity_registry.get(rcpt.collector_id)
            if (
                not collector
                or not collector.active
                or collector.principal_type != PrincipalType.TELEMETRY_COLLECTOR
                or not self._identity_registry.verify_signature(
                    rcpt.collector_id, rcpt.signable_payload(), rcpt.signature
                )
            ):
                self._audit_ledger.record(
                    "TELEMETRY_RECEIPT_INVALID_SIG",
                    proposal.agent_id,
                    {
                        "proposal_id": proposal.proposal_id,
                        "receipt_id": rcpt.receipt_id,
                        "collector_id": rcpt.collector_id,
                    },
                )
                return GovernanceDecision(
                    decision=GovernanceDecisionType.DENY,
                    reason=(
                        f"TelemetryReceipt '{rcpt.receipt_id}' failed cryptographic "
                        f"verification for collector '{rcpt.collector_id}'."
                    ),
                    rule_id="TELEMETRY-INVALID-SIG",
                )

            issued_at = _as_utc(rcpt.issued_at)
            expires_at = _as_utc(rcpt.expires_at) if rcpt.expires_at is not None else None
            max_age = timedelta(seconds=self._max_telemetry_age_seconds)
            if (
                (expires_at is not None and now > expires_at)
                or (now - issued_at > max_age)
                or (issued_at - now > timedelta(seconds=30))
            ):
                self._audit_ledger.record(
                    "TELEMETRY_RECEIPT_EXPIRED",
                    proposal.agent_id,
                    {
                        "proposal_id": proposal.proposal_id,
                        "receipt_id": rcpt.receipt_id,
                        "issued_at": issued_at.isoformat(),
                        "expires_at": expires_at.isoformat() if expires_at else None,
                    },
                )
                return GovernanceDecision(
                    decision=GovernanceDecisionType.DENY,
                    reason=f"TelemetryReceipt '{rcpt.receipt_id}' is expired or outside freshness window.",
                    rule_id="TELEMETRY-EXPIRED",
                )

            allowed_targets = {rcpt.component_id, *rcpt.affected_components}
            if proposal.target_id not in allowed_targets:
                self._audit_ledger.record(
                    "TELEMETRY_RECEIPT_TARGET_MISMATCH",
                    proposal.agent_id,
                    {
                        "proposal_id": proposal.proposal_id,
                        "receipt_id": rcpt.receipt_id,
                        "receipt_component": rcpt.component_id,
                        "proposal_target": proposal.target_id,
                    },
                )
                return GovernanceDecision(
                    decision=GovernanceDecisionType.DENY,
                    reason=(
                        f"TelemetryReceipt '{rcpt.receipt_id}' for '{rcpt.component_id}' "
                        f"does not cover proposal target '{proposal.target_id}'."
                    ),
                    rule_id="TELEMETRY-TARGET-MISMATCH",
                )

            if rcpt.receipt_id in seen_receipt_ids or self._state_store.is_receipt_consumed(
                rcpt.receipt_id, now=now
            ):
                self._audit_ledger.record(
                    "TELEMETRY_RECEIPT_REPLAY",
                    proposal.agent_id,
                    {
                        "proposal_id": proposal.proposal_id,
                        "receipt_id": rcpt.receipt_id,
                    },
                )
                return GovernanceDecision(
                    decision=GovernanceDecisionType.DENY,
                    reason=f"TelemetryReceipt '{rcpt.receipt_id}' was already consumed (replay blocked).",
                    rule_id="TELEMETRY-REPLAY-DENY",
                )
            seen_receipt_ids.add(rcpt.receipt_id)
            retain_until = max(expires_at or now, now + max_age)
            receipts_to_consume.append((rcpt.receipt_id, retain_until))

            if rcpt.trust_level == TrustLevel.TRUSTED_TELEMETRY:
                verified_trusted_ids.add(rcpt.event_id)
                if rcpt.security_threat:
                    verified_security_threat = True

        if proposal.corroborated_telemetry_ids:
            missing_ids = [
                tid
                for tid in proposal.corroborated_telemetry_ids
                if tid not in verified_trusted_ids
            ]
            if missing_ids:
                self._audit_ledger.record(
                    "TELEMETRY_CORROBORATION_UNVERIFIED",
                    proposal.agent_id,
                    {
                        "proposal_id": proposal.proposal_id,
                        "unverified_telemetry_ids": missing_ids,
                    },
                )
                return GovernanceDecision(
                    decision=GovernanceDecisionType.DENY,
                    reason=(
                        "Corroborating telemetry IDs lack signed Layer 1 TRUSTED_TELEMETRY "
                        f"receipts: {missing_ids}"
                    ),
                    rule_id="TELEMETRY-UNVERIFIED-ID",
                )

        ctx.verified_telemetry_ids = sorted(verified_trusted_ids)
        ctx.verified_trusted_telemetry = bool(verified_trusted_ids)
        ctx.corroborated_security_threat = verified_security_threat

        # 3. Verify attestation signatures, proposal bindings, registered roles, and SoD
        if ctx.test_attestation is not None:
            t_att = ctx.test_attestation
            if not self._identity_registry.verify_signature(
                t_att.testing_agent_id, t_att.signable_payload(), t_att.signature
            ):
                self._audit_ledger.record(
                    "TEST_ATTESTATION_INVALID_SIG",
                    t_att.testing_agent_id,
                    {"proposal_id": proposal.proposal_id},
                )
                return GovernanceDecision(
                    decision=GovernanceDecisionType.DENY,
                    reason="TestAttestation signature verification failed.",
                    rule_id="ATTESTATION-INVALID-SIG",
                )
            if t_att.proposal_id != proposal.proposal_id:
                self._audit_ledger.record(
                    "TEST_ATTESTATION_PROPOSAL_MISMATCH",
                    t_att.testing_agent_id,
                    {
                        "proposal_id": proposal.proposal_id,
                        "attestation_proposal_id": t_att.proposal_id,
                    },
                )
                return GovernanceDecision(
                    decision=GovernanceDecisionType.DENY,
                    reason="TestAttestation proposal_id does not match proposal.",
                    rule_id="ATTESTATION-PROPOSAL-MISMATCH",
                )
            if t_att.testing_agent_id == proposal.agent_id:
                self._audit_ledger.record(
                    "TEST_ATTESTATION_SELF_ATTEST",
                    t_att.testing_agent_id,
                    {"proposal_id": proposal.proposal_id},
                )
                return GovernanceDecision(
                    decision=GovernanceDecisionType.DENY,
                    reason="Separation of duties violation: proposing agent cannot self-attest tests.",
                    rule_id="SOD-SELF-ATTEST-DENY",
                )
            t_principal = self._identity_registry.get(t_att.testing_agent_id)
            if (
                not t_principal
                or not t_principal.active
                or t_principal.principal_type != PrincipalType.AGENT
                or t_principal.role != AgentRole.TESTING
            ):
                self._audit_ledger.record(
                    "TEST_ATTESTATION_ROLE_DENY",
                    t_att.testing_agent_id,
                    {"proposal_id": proposal.proposal_id},
                )
                return GovernanceDecision(
                    decision=GovernanceDecisionType.DENY,
                    reason="TestAttestation principal is not an active registered TESTING agent.",
                    rule_id="SOD-TEST-ROLE-DENY",
                )

        if ctx.compliance_attestation is not None:
            c_att = ctx.compliance_attestation
            if not self._identity_registry.verify_signature(
                c_att.compliance_agent_id, c_att.signable_payload(), c_att.signature
            ):
                self._audit_ledger.record(
                    "COMPLIANCE_ATTESTATION_INVALID_SIG",
                    c_att.compliance_agent_id,
                    {"proposal_id": proposal.proposal_id},
                )
                return GovernanceDecision(
                    decision=GovernanceDecisionType.DENY,
                    reason="ComplianceAttestation signature verification failed.",
                    rule_id="COMPLIANCE-INVALID-SIG",
                )
            if c_att.proposal_id != proposal.proposal_id:
                self._audit_ledger.record(
                    "COMPLIANCE_ATTESTATION_PROPOSAL_MISMATCH",
                    c_att.compliance_agent_id,
                    {
                        "proposal_id": proposal.proposal_id,
                        "attestation_proposal_id": c_att.proposal_id,
                    },
                )
                return GovernanceDecision(
                    decision=GovernanceDecisionType.DENY,
                    reason="ComplianceAttestation proposal_id does not match proposal.",
                    rule_id="COMPLIANCE-PROPOSAL-MISMATCH",
                )
            if c_att.compliance_agent_id == proposal.agent_id:
                self._audit_ledger.record(
                    "COMPLIANCE_ATTESTATION_SELF_ATTEST",
                    c_att.compliance_agent_id,
                    {"proposal_id": proposal.proposal_id},
                )
                return GovernanceDecision(
                    decision=GovernanceDecisionType.DENY,
                    reason="Separation of duties violation: proposing agent cannot self-attest compliance.",
                    rule_id="SOD-COMPLIANCE-SELF-ATTEST-DENY",
                )
            c_principal = self._identity_registry.get(c_att.compliance_agent_id)
            if (
                not c_principal
                or not c_principal.active
                or c_principal.principal_type != PrincipalType.AGENT
                or c_principal.role != AgentRole.COMPLIANCE
            ):
                self._audit_ledger.record(
                    "COMPLIANCE_ATTESTATION_ROLE_DENY",
                    c_att.compliance_agent_id,
                    {"proposal_id": proposal.proposal_id},
                )
                return GovernanceDecision(
                    decision=GovernanceDecisionType.DENY,
                    reason="ComplianceAttestation principal is not an active registered COMPLIANCE agent.",
                    rule_id="SOD-COMPLIANCE-ROLE-DENY",
                )

        if ctx.simulation_report is not None:
            sim = ctx.simulation_report
            if sim.proposal_id != proposal.proposal_id:
                self._audit_ledger.record(
                    "SIMULATION_REPORT_PROPOSAL_MISMATCH",
                    sim.twin_id,
                    {
                        "proposal_id": proposal.proposal_id,
                        "simulation_proposal_id": sim.proposal_id,
                    },
                )
                return GovernanceDecision(
                    decision=GovernanceDecisionType.DENY,
                    reason="SimulationReport proposal_id does not match proposal.",
                    rule_id="SIMULATION-PROPOSAL-MISMATCH",
                )
            twin_principal = self._identity_registry.get(sim.twin_id)
            if (
                not twin_principal
                or not twin_principal.active
                or twin_principal.principal_type != PrincipalType.DIGITAL_TWIN
                or not self._identity_registry.verify_signature(
                    sim.twin_id, sim.signable_payload(), sim.signature
                )
            ):
                self._audit_ledger.record(
                    "SIMULATION_REPORT_INVALID_SIG",
                    sim.twin_id,
                    {"proposal_id": proposal.proposal_id, "simulation_id": sim.simulation_id},
                )
                return GovernanceDecision(
                    decision=GovernanceDecisionType.DENY,
                    reason=f"SimulationReport signature verification failed for DIGITAL_TWIN '{sim.twin_id}'.",
                    rule_id="SIMULATION-INVALID-SIG",
                )

        consumed_ok, replay_rcpt_id = self._state_store.consume_receipts(
            receipts_to_consume, proposal.proposal_id, now=now
        )
        if not consumed_ok:
            self._audit_ledger.record(
                "TELEMETRY_RECEIPT_REPLAY",
                proposal.agent_id,
                {"proposal_id": proposal.proposal_id, "receipt_id": replay_rcpt_id},
            )
            return GovernanceDecision(
                decision=GovernanceDecisionType.DENY,
                reason=f"TelemetryReceipt '{replay_rcpt_id}' was already consumed (replay blocked).",
                rule_id="TELEMETRY-REPLAY-DENY",
            )

        # 4. Evaluate deterministic PolicyEngine
        decision = self._policy_engine.evaluate(proposal, ctx)

        if decision.decision == GovernanceDecisionType.ALLOW:
            if proposal.action_type == ActionType.OBSERVE:
                self._audit_ledger.record(
                    "OBSERVE_AUTHORIZED",
                    proposal.agent_id,
                    {"proposal_id": proposal.proposal_id, "target": proposal.target_id},
                )
                return decision

            grant = self._mint_grant(proposal)
            decision.grant = grant
            self._audit_ledger.record(
                "EXECUTION_GRANT_ISSUED",
                proposal.agent_id,
                {
                    "proposal_id": proposal.proposal_id,
                    "grant_id": grant.grant_id,
                    "action": proposal.action_type.value,
                    "target": proposal.target_id,
                    "rule_id": decision.rule_id,
                },
            )
            return decision

        if decision.decision == GovernanceDecisionType.ESCALATE_HUMAN:
            esc = EscalationRequest(
                proposal=proposal,
                reason=decision.reason,
                rule_id=decision.rule_id,
            )
            self._state_store.save_escalation(esc)
            decision.escalation_id = esc.escalation_id
            self._audit_ledger.record(
                "PROPOSAL_ESCALATED",
                proposal.agent_id,
                {
                    "escalation_id": esc.escalation_id,
                    "proposal_id": proposal.proposal_id,
                    "action": proposal.action_type.value,
                    "target": proposal.target_id,
                    "rule_id": decision.rule_id,
                },
            )
            return decision

        self._audit_ledger.record(
            "PROPOSAL_DENIED",
            proposal.agent_id,
            {
                "proposal_id": proposal.proposal_id,
                "action": proposal.action_type.value,
                "target": proposal.target_id,
                "rule_id": decision.rule_id,
                "reason": decision.reason,
            },
        )
        return decision

    def decide_escalation(
        self,
        escalation_id: str,
        approve: bool,
        operator_id: str,
        operator_signature: str,
        nonce: str | None = None,
        additional_approvals: list[tuple[str, str]] | None = None,
    ) -> tuple[EscalationRequest | None, ExecutionGrant | None]:
        esc = self._state_store.get_escalation(escalation_id)
        if esc is None or esc.status != "pending":
            return (esc, None)

        payload = {
            "action": "decide_escalation",
            "escalation_id": escalation_id,
            "approve": approve,
            "operator_id": operator_id,
        }
        ok, err = self._verify_operator_authorization(
            payload,
            operator_id,
            operator_signature,
            nonce=nonce,
            additional_approvals=additional_approvals,
        )
        if not ok:
            self._audit_ledger.record(
                "ESCALATION_DECISION_REJECTED",
                operator_id,
                {"escalation_id": escalation_id, "reason": err},
            )
            return (esc, None)

        new_status = "approved" if approve else "rejected"
        decided = self._state_store.decide_escalation_cas(
            escalation_id, new_status, operator_id, utc_now()
        )
        if decided is None:
            return (self._state_store.get_escalation(escalation_id), None)

        if approve:
            grant = self._mint_grant(decided.proposal)
            self._audit_ledger.record(
                "ESCALATION_APPROVED",
                operator_id,
                {
                    "escalation_id": escalation_id,
                    "proposal_id": decided.proposal.proposal_id,
                    "grant_id": grant.grant_id,
                },
            )
            return (decided, grant)

        self._audit_ledger.record(
            "ESCALATION_REJECTED",
            operator_id,
            {"escalation_id": escalation_id, "proposal_id": decided.proposal.proposal_id},
        )
        return (decided, None)

    def list_escalations(self, status: str | None = None) -> list[EscalationRequest]:
        return self._state_store.list_escalations(status=status)

    def record_execution_outcome(self, actor_id: str, details: dict[str, Any]) -> None:
        self._audit_ledger.record("EXECUTION_OUTCOME", actor_id, details)

    def _mint_grant(self, proposal: ActionProposal) -> ExecutionGrant:
        now = utc_now()
        grant = ExecutionGrant(
            proposal_id=proposal.proposal_id,
            action_type=proposal.action_type,
            target_id=proposal.target_id,
            params_hash=sha256_hex(proposal.parameters),
            issued_at=now,
            expires_at=now + timedelta(seconds=self._grant_ttl_seconds),
        )
        grant.signature = self._monitor_keypair.sign(grant.signable_payload())
        return grant
