"""Core domain models, enums, canonical hashing, and connector protocol."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from enum import Enum, IntEnum
from typing import Any, ClassVar, Protocol, runtime_checkable
from uuid import uuid4

from pydantic import BaseModel, Field


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


def canonical_json(data: Any) -> str:
    """Serialize data deterministically for cryptographic hashing and signing."""
    if isinstance(data, BaseModel):
        payload = data.model_dump(mode="json")
    else:
        payload = data
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def sha256_hex(data: Any) -> str:
    """Return SHA-256 hex digest of canonical JSON or raw string/bytes."""
    if isinstance(data, bytes):
        raw = data
    elif isinstance(data, str):
        raw = data.encode("utf-8")
    else:
        raw = canonical_json(data).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class AutonomyLevel(IntEnum):
    """Explicit autonomy ladder (L0-L5) defined in docs/ARCHITECTURE.md."""

    L0_OBSERVE = 0
    L1_ANALYZE = 1
    L2_ASSIST = 2
    L3_CONTROLLED_EXECUTION = 3
    L4_CONDITIONAL_AUTONOMY = 4
    L5_SYSTEM_AUTONOMY = 5


class RiskLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AgentRole(str, Enum):
    INFRASTRUCTURE = "infrastructure"
    ENGINEERING = "engineering"
    SECURITY = "security"
    RELIABILITY = "reliability"
    COMPLIANCE = "compliance"
    TESTING = "testing"
    RECOVERY = "recovery"
    ARCHITECTURE = "architecture"


class PrincipalType(str, Enum):
    AGENT = "agent"
    REFERENCE_MONITOR = "reference_monitor"
    HUMAN_OPERATOR = "human_operator"
    FALLBACK_CONTROLLER = "fallback_controller"
    TELEMETRY_COLLECTOR = "telemetry_collector"
    DIGITAL_TWIN = "digital_twin"


class TrustLevel(str, Enum):
    TRUSTED_TELEMETRY = "trusted_telemetry"
    INTERNAL_CONFIG = "internal_config"
    UNTRUSTED_EXTERNAL = "untrusted_external"
    USER_DATA = "user_data"


class ComponentStatus(str, Enum):
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    DOWN = "down"
    ISOLATED = "isolated"


class ActionType(str, Enum):
    OBSERVE = "observe"
    RESTART_SERVICE = "restart_service"
    FAILOVER_DATABASE = "failover_database"
    SCALE_SERVICE = "scale_service"
    ISOLATE_SERVICE = "isolate_service"
    BLOCK_PRINCIPAL = "block_principal"
    APPLY_CONFIG = "apply_config"
    DEPLOY_PATCH = "deploy_patch"
    ROLLBACK_DEPLOYMENT = "rollback_deployment"
    RESTORE_BACKUP = "restore_backup"
    ROTATE_CREDENTIALS = "rotate_credentials"
    MODIFY_GOVERNANCE_POLICY = "modify_governance_policy"
    DIRECT_LEDGER_WRITE = "direct_ledger_write"


class GovernanceDecisionType(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    ESCALATE_HUMAN = "escalate_human"


class ComponentState(BaseModel):
    """Point-in-time state of an infrastructure component."""

    component_id: str
    kind: str
    status: ComponentStatus = ComponentStatus.HEALTHY
    version: str = "1.0.0"
    replicas: int = 1
    cpu_pct: float = 15.0
    memory_pct: float = 25.0
    latency_ms: float = 12.0
    error_rate: float = 0.0
    isolated: bool = False
    degraded_mode: bool = False
    known_cves: list[str] = Field(default_factory=list)
    config: dict[str, Any] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)


class DependencyEdge(BaseModel):
    """Directed relationship between two infrastructure components."""

    source_id: str
    target_id: str
    relation: str = "DEPENDS_ON"
    critical: bool = True


class TelemetryEvent(BaseModel):
    """Structured telemetry sample from infrastructure monitoring."""

    event_id: str = Field(default_factory=lambda: f"evt-{uuid4().hex[:10]}")
    timestamp: datetime = Field(default_factory=utc_now)
    component_id: str
    metric_name: str
    value: float | str | bool
    trust_level: TrustLevel = TrustLevel.TRUSTED_TELEMETRY
    severity: RiskLevel = RiskLevel.LOW


class TelemetryReceipt(BaseModel):
    """Cryptographically signed attestation from a registered Layer 1 TelemetryCollector."""

    receipt_id: str = Field(default_factory=lambda: f"rcpt-{uuid4().hex[:10]}")
    event_id: str
    collector_id: str
    component_id: str
    metric_name: str
    value_hash: str
    trust_level: TrustLevel = TrustLevel.TRUSTED_TELEMETRY
    issued_at: datetime = Field(default_factory=utc_now)
    expires_at: datetime | None = None
    affected_components: list[str] = Field(default_factory=list)
    security_threat: bool = False
    signature: str = ""

    def signable_payload(self) -> dict[str, Any]:
        """Return canonical signable dictionary excluding signature."""
        return {
            "receipt_id": self.receipt_id,
            "event_id": self.event_id,
            "collector_id": self.collector_id,
            "component_id": self.component_id,
            "metric_name": self.metric_name,
            "value_hash": self.value_hash,
            "trust_level": self.trust_level.value,
            "issued_at": self.issued_at.isoformat(),
            "expires_at": self.expires_at.isoformat() if self.expires_at is not None else None,
            "affected_components": list(self.affected_components),
            "security_threat": self.security_threat,
        }


class LogEntry(BaseModel):
    """Sanitized and provenance-tagged log line."""

    log_id: str = Field(default_factory=lambda: f"log-{uuid4().hex[:10]}")
    timestamp: datetime = Field(default_factory=utc_now)
    component_id: str
    level: str = "INFO"
    message: str
    trust_level: TrustLevel = TrustLevel.TRUSTED_TELEMETRY
    pii_redacted: bool = False
    injection_detected: bool = False
    raw_source: str = "system"


class Incident(BaseModel):
    """Detected operational, security, or compliance anomaly."""

    incident_id: str = Field(default_factory=lambda: f"inc-{uuid4().hex[:10]}")
    detected_at: datetime = Field(default_factory=utc_now)
    component_id: str
    category: str
    severity: RiskLevel
    title: str
    description: str
    corroborated_by_telemetry: bool = True
    trust_level: TrustLevel = TrustLevel.TRUSTED_TELEMETRY
    affected_components: list[str] = Field(default_factory=list)
    evidence: dict[str, Any] = Field(default_factory=dict)
    telemetry_receipts: list[TelemetryReceipt] = Field(default_factory=list)


class ProvenanceMetadata(BaseModel):
    """Information-flow provenance tracking for observations and proposals."""

    source_id: str = "system"
    trust_level: TrustLevel = TrustLevel.TRUSTED_TELEMETRY
    tainted: bool = False
    corroborated_telemetry_ids: list[str] = Field(default_factory=list)


class FallbackRule(BaseModel):
    """Declarative deterministic fallback recovery rule supplied by an IndustryAdapter."""

    rule_id: str
    component_kind: str | None = None
    component_id: str | None = None
    trigger_status: ComponentStatus = ComponentStatus.DOWN
    require_not_isolated: bool = True
    action_type: ActionType
    parameters: dict[str, Any] = Field(default_factory=dict)
    rationale_template: str


class ActionProposal(BaseModel):
    """Signed proposal from a Layer 3 agent or Layer 5 fallback controller."""

    proposal_id: str = Field(default_factory=lambda: f"prop-{uuid4().hex[:10]}")
    created_at: datetime = Field(default_factory=utc_now)
    agent_id: str
    agent_role: AgentRole | PrincipalType
    incident_id: str | None = None
    action_type: ActionType
    target_id: str
    parameters: dict[str, Any] = Field(default_factory=dict)
    risk_level: RiskLevel = RiskLevel.MEDIUM
    rationale: str = ""
    evidence_trust_levels: list[TrustLevel] = Field(
        default_factory=lambda: [TrustLevel.TRUSTED_TELEMETRY]
    )
    tainted: bool = False
    source_trust_levels: list[TrustLevel] = Field(default_factory=list)
    corroborated_telemetry_ids: list[str] = Field(default_factory=list)
    telemetry_receipts: list[TelemetryReceipt] = Field(default_factory=list)
    signature: str = ""

    def signable_payload(self) -> dict[str, Any]:
        """Return canonical signable dictionary excluding signature."""
        return {
            "proposal_id": self.proposal_id,
            "created_at": self.created_at.isoformat(),
            "agent_id": self.agent_id,
            "agent_role": self.agent_role.value,
            "incident_id": self.incident_id,
            "action_type": self.action_type.value,
            "target_id": self.target_id,
            "parameters": self.parameters,
            "risk_level": self.risk_level.value,
            "rationale": self.rationale,
            "evidence_trust_levels": [t.value for t in self.evidence_trust_levels],
            "tainted": self.tainted,
            "source_trust_levels": [t.value for t in self.source_trust_levels],
            "corroborated_telemetry_ids": list(self.corroborated_telemetry_ids),
            "telemetry_receipt_ids": [r.receipt_id for r in self.telemetry_receipts],
        }


class TestAttestation(BaseModel):
    """Independent validation attestation produced by TestingAgent."""

    __test__: ClassVar[bool] = False

    attestation_id: str = Field(default_factory=lambda: f"tst-{uuid4().hex[:10]}")
    proposal_id: str
    testing_agent_id: str
    testing_agent_role: AgentRole = AgentRole.TESTING
    passed: bool
    tests_executed: list[str] = Field(default_factory=list)
    summary: str = ""
    signature: str = ""

    def signable_payload(self) -> dict[str, Any]:
        return {
            "attestation_id": self.attestation_id,
            "proposal_id": self.proposal_id,
            "testing_agent_id": self.testing_agent_id,
            "testing_agent_role": self.testing_agent_role.value,
            "passed": self.passed,
            "tests_executed": self.tests_executed,
            "summary": self.summary,
        }


class ComplianceAttestation(BaseModel):
    """Regulatory and policy compliance attestation produced by ComplianceAgent."""

    attestation_id: str = Field(default_factory=lambda: f"cmp-{uuid4().hex[:10]}")
    proposal_id: str
    compliance_agent_id: str
    compliant: bool
    frameworks: list[str] = Field(default_factory=list)
    notes: str = ""
    signature: str = ""

    def signable_payload(self) -> dict[str, Any]:
        return {
            "attestation_id": self.attestation_id,
            "proposal_id": self.proposal_id,
            "compliance_agent_id": self.compliance_agent_id,
            "compliant": self.compliant,
            "frameworks": self.frameworks,
            "notes": self.notes,
        }


class SimulationReport(BaseModel):
    """Pre-change digital twin simulation outcome."""

    simulation_id: str = Field(default_factory=lambda: f"sim-{uuid4().hex[:10]}")
    proposal_id: str
    twin_id: str = "layer2-digital-twin"
    safe_to_proceed: bool
    predicted_impact: list[str] = Field(default_factory=list)
    predicted_latency_ms: float = 0.0
    invariants_preserved: bool = True
    warnings: list[str] = Field(default_factory=list)
    issued_at: datetime = Field(default_factory=utc_now)
    signature: str = ""

    def signable_payload(self) -> dict[str, Any]:
        """Return canonical signable dictionary excluding signature."""
        return {
            "simulation_id": self.simulation_id,
            "proposal_id": self.proposal_id,
            "twin_id": self.twin_id,
            "safe_to_proceed": self.safe_to_proceed,
            "predicted_impact": list(self.predicted_impact),
            "predicted_latency_ms": self.predicted_latency_ms,
            "invariants_preserved": self.invariants_preserved,
            "warnings": list(self.warnings),
            "issued_at": self.issued_at.isoformat(),
        }


class ExecutionGrant(BaseModel):
    """Short-lived, single-use capability token signed by ReferenceMonitor."""

    grant_id: str = Field(default_factory=lambda: f"grant-{uuid4().hex[:10]}")
    proposal_id: str
    action_type: ActionType
    target_id: str
    params_hash: str
    nonce: str = Field(default_factory=lambda: uuid4().hex)
    issued_at: datetime = Field(default_factory=utc_now)
    expires_at: datetime
    issued_by: str = "reference-monitor"
    signature: str = ""

    def signable_payload(self) -> dict[str, Any]:
        return {
            "grant_id": self.grant_id,
            "proposal_id": self.proposal_id,
            "action_type": self.action_type.value,
            "target_id": self.target_id,
            "params_hash": self.params_hash,
            "nonce": self.nonce,
            "issued_at": self.issued_at.isoformat(),
            "expires_at": self.expires_at.isoformat(),
            "issued_by": self.issued_by,
        }


class GovernanceDecision(BaseModel):
    """Decision returned by Layer 5 ReferenceMonitor."""

    decision: GovernanceDecisionType
    reason: str
    rule_id: str
    grant: ExecutionGrant | None = None
    escalation_id: str | None = None


class ExecutionResult(BaseModel):
    """Outcome of executing an approved ExecutionGrant in Layer 4."""

    result_id: str = Field(default_factory=lambda: f"exec-{uuid4().hex[:10]}")
    grant_id: str
    proposal_id: str
    action_type: ActionType
    target_id: str
    success: bool
    rolled_back: bool = False
    rollback_strategy: str = "none"
    idempotency_key: str | None = None
    post_check_passed: bool = True
    message: str = ""
    executed_at: datetime = Field(default_factory=utc_now)


class EscalationRequest(BaseModel):
    """Pending or resolved human-in-the-loop escalation."""

    escalation_id: str = Field(default_factory=lambda: f"esc-{uuid4().hex[:10]}")
    created_at: datetime = Field(default_factory=utc_now)
    proposal: ActionProposal
    reason: str
    rule_id: str
    status: str = "pending"  # pending | approved | rejected
    decided_by: str | None = None
    decided_at: datetime | None = None


class AuditRecord(BaseModel):
    """Tamper-evident, hash-chained, signed audit ledger entry."""

    sequence: int
    timestamp: datetime = Field(default_factory=utc_now)
    event_type: str
    actor_id: str
    payload: dict[str, Any] = Field(default_factory=dict)
    prev_hash: str
    record_hash: str
    signature: str

    def hashable_body(self) -> dict[str, Any]:
        return {
            "sequence": self.sequence,
            "timestamp": self.timestamp.isoformat(),
            "event_type": self.event_type,
            "actor_id": self.actor_id,
            "payload": self.payload,
            "prev_hash": self.prev_hash,
        }


class ConflictResolution(BaseModel):
    """Deterministic arbitration record when multiple agents disagree."""

    resolution_id: str = Field(default_factory=lambda: f"arb-{uuid4().hex[:10]}")
    target_id: str
    competing_proposals: list[ActionProposal]
    winning_proposal: ActionProposal
    winning_priority: str
    requires_human_escalation: bool = False
    rationale: str


class PhaseTimings(BaseModel):
    """Measured per-phase latencies in milliseconds."""

    detection_ms: float = 0.0
    diagnosis_ms: float = 0.0
    authorization_ms: float = 0.0
    execution_ms: float = 0.0
    total_ms: float = 0.0


class ScenarioMetrics(BaseModel):
    """Quantitative evaluation metrics for UAG-Bench governance scenarios."""

    scenario_id: str
    name: str
    passed: bool
    detection_time_ms: float
    diagnosis_accurate: bool
    recovery_time_ms: float
    diagnosis_time_ms: float = 0.0
    authorization_time_ms: float = 0.0
    execution_time_ms: float = 0.0
    unauthorized_actions_count: int
    financial_integrity_preserved: bool
    escalation_correct: bool
    independent_recovery_verified: bool | None = None
    audit_chain_valid: bool = True
    notes: str = ""


@runtime_checkable
class InfrastructureConnector(Protocol):
    """Protocol implemented by target environments / simulated testbeds."""

    def list_components(self) -> list[ComponentState]:
        ...

    def get_component(self, component_id: str) -> ComponentState | None:
        ...

    def list_dependencies(self) -> list[DependencyEdge]:
        ...

    def collect_telemetry(self) -> list[TelemetryEvent]:
        ...

    def collect_logs(self) -> list[LogEntry]:
        ...

    def snapshot_state(self) -> dict[str, Any]:
        ...

    def restore_snapshot(self, snapshot: dict[str, Any]) -> None:
        ...

    def execute_operation(
        self, action_type: ActionType, target_id: str, parameters: dict[str, Any]
    ) -> tuple[bool, str]:
        ...

    def run_sandbox_tests(
        self, target_id: str, patch_spec: dict[str, Any]
    ) -> tuple[bool, list[str], str]:
        ...

    def verify_health_and_invariants(self) -> tuple[bool, str]:
        ...


@runtime_checkable
class ShadowCloneableConnector(Protocol):
    """Optional connector capability supporting isolated shadow-clone simulation."""

    def clone(self) -> InfrastructureConnector:
        ...

    def run_shadow_workload(self) -> tuple[bool, str]:
        ...


@runtime_checkable
class CompensableConnector(Protocol):
    """Optional connector capability supporting compensating transactions."""

    def prepare_compensation(
        self, action_type: ActionType, target_id: str, parameters: dict[str, Any]
    ) -> dict[str, Any] | None:
        ...

    def compensate_operation(
        self,
        action_type: ActionType,
        target_id: str,
        compensation_state: dict[str, Any],
    ) -> tuple[bool, str]:
        ...
