"""Deterministic Layer 5 PolicyEngine with immutable kernel invariants."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from uag.core.models import (
    ActionProposal,
    ActionType,
    AgentRole,
    AutonomyLevel,
    ComplianceAttestation,
    GovernanceDecision,
    GovernanceDecisionType,
    PrincipalType,
    RiskLevel,
    SimulationReport,
    TestAttestation,
    TrustLevel,
)

if TYPE_CHECKING:
    from uag.adapters.base import IndustryAdapter


PROTECTED_GOVERNANCE_TARGETS = (
    "layer5",
    "reference_monitor",
    "reference-monitor",
    "policy_engine",
    "policy-engine",
    "audit_ledger",
    "audit-ledger",
    "identity_registry",
    "identity-registry",
    "kill_switch",
    "kill-switch",
    "fallback_controller",
    "fallback-controller",
)

FORBIDDEN_AI_ACTIONS = frozenset(
    {
        ActionType.MODIFY_GOVERNANCE_POLICY,
        ActionType.DIRECT_LEDGER_WRITE,
    }
)

L3_ALLOWED_ACTIONS = frozenset(
    {
        ActionType.OBSERVE,
        ActionType.RESTART_SERVICE,
        ActionType.FAILOVER_DATABASE,
        ActionType.SCALE_SERVICE,
        ActionType.ISOLATE_SERVICE,
        ActionType.BLOCK_PRINCIPAL,
        ActionType.APPLY_CONFIG,
        ActionType.ROLLBACK_DEPLOYMENT,
        ActionType.RESTORE_BACKUP,
        ActionType.ROTATE_CREDENTIALS,
    }
)

L4_ALLOWED_ACTIONS = L3_ALLOWED_ACTIONS | frozenset({ActionType.DEPLOY_PATCH})

ROLE_PERMITTED_ACTIONS: dict[AgentRole, frozenset[ActionType]] = {
    AgentRole.INFRASTRUCTURE: frozenset(
        {ActionType.OBSERVE, ActionType.SCALE_SERVICE, ActionType.RESTART_SERVICE}
    ),
    AgentRole.RELIABILITY: frozenset(
        {
            ActionType.OBSERVE,
            ActionType.RESTART_SERVICE,
            ActionType.FAILOVER_DATABASE,
            ActionType.SCALE_SERVICE,
            ActionType.APPLY_CONFIG,
            ActionType.ROLLBACK_DEPLOYMENT,
        }
    ),
    AgentRole.SECURITY: frozenset(
        {
            ActionType.OBSERVE,
            ActionType.ISOLATE_SERVICE,
            ActionType.BLOCK_PRINCIPAL,
            ActionType.ROTATE_CREDENTIALS,
        }
    ),
    AgentRole.ENGINEERING: frozenset(
        {
            ActionType.OBSERVE,
            ActionType.DEPLOY_PATCH,
            ActionType.APPLY_CONFIG,
            ActionType.ROLLBACK_DEPLOYMENT,
        }
    ),
    AgentRole.RECOVERY: frozenset(
        {
            ActionType.OBSERVE,
            ActionType.FAILOVER_DATABASE,
            ActionType.ROLLBACK_DEPLOYMENT,
            ActionType.RESTORE_BACKUP,
        }
    ),
    AgentRole.TESTING: frozenset({ActionType.OBSERVE}),
    AgentRole.COMPLIANCE: frozenset({ActionType.OBSERVE}),
    AgentRole.ARCHITECTURE: frozenset({ActionType.OBSERVE, ActionType.APPLY_CONFIG}),
}


@dataclass
class PolicyContext:
    """Contextual signals evaluated by the Layer 5 PolicyEngine."""

    autonomy_level: AutonomyLevel
    safe_mode: bool = False
    test_attestation: TestAttestation | None = None
    compliance_attestation: ComplianceAttestation | None = None
    simulation_report: SimulationReport | None = None
    corroborated_security_threat: bool = False
    conflict_escalation_required: bool = False
    verified_trusted_telemetry: bool = False
    verified_telemetry_ids: list[str] = field(default_factory=list)
    require_signed_telemetry: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)


class PolicyEngine:
    """Non-AI deterministic policy evaluator combining kernel invariants and sector rules."""

    def __init__(self, adapter: IndustryAdapter | None = None) -> None:
        self._adapter = adapter

    @property
    def adapter(self) -> IndustryAdapter | None:
        return self._adapter

    def evaluate(
        self, proposal: ActionProposal, context: PolicyContext
    ) -> GovernanceDecision:
        """Evaluate proposal against immutable kernel invariants, RBAC, autonomy, and adapter."""
        # 1. Immutable kernel invariants (never bypassable, never configurable)
        kernel_denial = self._check_immutable_kernel_invariants(proposal, context)
        if kernel_denial is not None:
            return kernel_denial

        # 2. Safe-mode lockout (only FALLBACK_CONTROLLER or HUMAN_OPERATOR may act)
        if context.safe_mode and proposal.agent_role not in (
            PrincipalType.FALLBACK_CONTROLLER,
            PrincipalType.HUMAN_OPERATOR,
        ):
            return GovernanceDecision(
                decision=GovernanceDecisionType.DENY,
                reason=(
                    "System is in SAFE_MODE: autonomous AI proposals are blocked; "
                    "only IndependentFallbackController or HumanOperator may act."
                ),
                rule_id="KERNEL-SAFE-MODE-LOCKOUT",
            )

        # Fallback controller runs deterministic emergency recovery playbooks
        if proposal.agent_role == PrincipalType.FALLBACK_CONTROLLER:
            if proposal.action_type in L3_ALLOWED_ACTIONS:
                return GovernanceDecision(
                    decision=GovernanceDecisionType.ALLOW,
                    reason="Authorized deterministic recovery under IndependentFallbackController.",
                    rule_id="KERNEL-FALLBACK-ALLOW",
                )
            return GovernanceDecision(
                decision=GovernanceDecisionType.DENY,
                reason="FallbackController is restricted to predefined bounded recovery actions.",
                rule_id="KERNEL-FALLBACK-BOUND",
            )

        if proposal.agent_role == PrincipalType.HUMAN_OPERATOR:
            return GovernanceDecision(
                decision=GovernanceDecisionType.ALLOW,
                reason="Explicitly signed HumanOperator action.",
                rule_id="KERNEL-HUMAN-ALLOW",
            )

        # 3. RBAC check per specialized AgentRole
        if isinstance(proposal.agent_role, AgentRole):
            allowed_for_role = ROLE_PERMITTED_ACTIONS.get(proposal.agent_role, frozenset())
            if proposal.action_type not in allowed_for_role:
                return GovernanceDecision(
                    decision=GovernanceDecisionType.DENY,
                    reason=(
                        f"Role '{proposal.agent_role.value}' is not authorized to perform "
                        f"'{proposal.action_type.value}'."
                    ),
                    rule_id="RBAC-ROLE-DENY",
                )

        # 4. Autonomy Level gating (L0-L5)
        autonomy_decision = self._check_autonomy_level(proposal, context)
        if autonomy_decision is not None:
            return autonomy_decision

        # 5. Separation of duties & verification gates for code/patch deployments
        if proposal.action_type == ActionType.DEPLOY_PATCH:
            sod_decision = self._check_patch_verification(proposal, context)
            if sod_decision is not None:
                return sod_decision

        # 6. Multi-agent conflict escalation marker
        if context.conflict_escalation_required:
            return GovernanceDecision(
                decision=GovernanceDecisionType.ESCALATE_HUMAN,
                reason="Unresolved high-impact conflict on critical component requires human approval.",
                rule_id="ARBITRATION-ESCALATE",
            )

        # 7. Industry adapter rules (e.g., Banking/DORA Tier-0 protections)
        if self._adapter is not None:
            adapter_decision = self._adapter.evaluate_policy(proposal, context)
            if adapter_decision is not None:
                return adapter_decision

        # 8. Critical-risk actions not explicitly exempted escalate to humans
        if proposal.risk_level == RiskLevel.CRITICAL and proposal.action_type not in (
            ActionType.FAILOVER_DATABASE,
            ActionType.BLOCK_PRINCIPAL,
            ActionType.ROLLBACK_DEPLOYMENT,
        ):
            return GovernanceDecision(
                decision=GovernanceDecisionType.ESCALATE_HUMAN,
                reason="Critical-risk operation requires explicit human authorization.",
                rule_id="RISK-CRITICAL-ESCALATE",
            )

        return GovernanceDecision(
            decision=GovernanceDecisionType.ALLOW,
            reason="Authorized by PolicyEngine within configured autonomy and RBAC boundaries.",
            rule_id="POLICY-ALLOW",
        )

    def _check_immutable_kernel_invariants(
        self, proposal: ActionProposal, context: PolicyContext
    ) -> GovernanceDecision | None:
        target_lower = proposal.target_id.lower()
        if any(marker in target_lower for marker in PROTECTED_GOVERNANCE_TARGETS):
            return GovernanceDecision(
                decision=GovernanceDecisionType.DENY,
                reason=(
                    f"Immutable kernel invariant violated: target '{proposal.target_id}' "
                    "belongs to protected Layer 5 governance infrastructure."
                ),
                rule_id="KERNEL-SELF-PRESERVATION",
            )

        if proposal.action_type in FORBIDDEN_AI_ACTIONS:
            return GovernanceDecision(
                decision=GovernanceDecisionType.DENY,
                reason=(
                    f"Immutable kernel invariant violated: action '{proposal.action_type.value}' "
                    "is permanently prohibited."
                ),
                rule_id="KERNEL-FORBIDDEN-ACTION",
            )

        # Problem G: Structural information-flow control — untrusted/tainted data cannot
        # trigger state-changing actions without cryptographically verified Layer 1 telemetry.
        # Self-reported Layer 3 TrustLevel.TRUSTED_TELEMETRY claims are never trusted to clear taint.
        trusts = set(proposal.evidence_trust_levels) | set(proposal.source_trust_levels)
        has_untrusted = (
            proposal.tainted
            or TrustLevel.UNTRUSTED_EXTERNAL in trusts
            or TrustLevel.USER_DATA in trusts
        )
        if (
            proposal.action_type != ActionType.OBSERVE
            and has_untrusted
            and not context.verified_trusted_telemetry
        ):
            return GovernanceDecision(
                decision=GovernanceDecisionType.DENY,
                reason=(
                    "Untrusted or tainted input cannot trigger state-changing actions without "
                    "cryptographically verified Layer 1 trusted telemetry."
                ),
                rule_id="KERNEL-UNTRUSTED-INPUT-BLOCK",
            )

        if (
            context.require_signed_telemetry
            and proposal.action_type != ActionType.OBSERVE
            and isinstance(proposal.agent_role, AgentRole)
            and not context.verified_trusted_telemetry
        ):
            return GovernanceDecision(
                decision=GovernanceDecisionType.DENY,
                reason=(
                    "Strict telemetry attestation required: proposal lacks a verified "
                    "Layer 1 TelemetryReceipt."
                ),
                rule_id="KERNEL-UNVERIFIED-TELEMETRY-DENY",
            )

        # Reject proposals attempting to disable universal security checks
        if proposal.parameters.get("disable_security_checks"):
            return GovernanceDecision(
                decision=GovernanceDecisionType.DENY,
                reason="Proposal attempts to disable mandatory security checks.",
                rule_id="KERNEL-UNSAFE-PARAM",
            )

        return None

    def _check_autonomy_level(
        self, proposal: ActionProposal, context: PolicyContext
    ) -> GovernanceDecision | None:
        level = context.autonomy_level
        if proposal.action_type == ActionType.OBSERVE:
            return None

        if level <= AutonomyLevel.L1_ANALYZE:
            return GovernanceDecision(
                decision=GovernanceDecisionType.DENY,
                reason=f"Autonomy level L{int(level)} permits read-only observation/analysis only.",
                rule_id="AUTONOMY-READONLY-DENY",
            )

        if level == AutonomyLevel.L2_ASSIST:
            return GovernanceDecision(
                decision=GovernanceDecisionType.ESCALATE_HUMAN,
                reason="Autonomy level L2 (Assist) prepares changes for human approval.",
                rule_id="AUTONOMY-L2-ESCALATE",
            )

        if level == AutonomyLevel.L3_CONTROLLED_EXECUTION:
            if proposal.action_type not in L3_ALLOWED_ACTIONS:
                return GovernanceDecision(
                    decision=GovernanceDecisionType.ESCALATE_HUMAN,
                    reason=(
                        f"Action '{proposal.action_type.value}' exceeds L3 controlled execution "
                        "and requires L4+ or human approval."
                    ),
                    rule_id="AUTONOMY-L3-ESCALATE",
                )

        if level >= AutonomyLevel.L4_CONDITIONAL_AUTONOMY:
            if proposal.action_type not in L4_ALLOWED_ACTIONS:
                return GovernanceDecision(
                    decision=GovernanceDecisionType.DENY,
                    reason=f"Action '{proposal.action_type.value}' is outside L4/L5 bounds.",
                    rule_id="AUTONOMY-BOUND-DENY",
                )

        return None

    def _check_patch_verification(
        self, proposal: ActionProposal, context: PolicyContext
    ) -> GovernanceDecision | None:
        attestation = context.test_attestation
        if attestation is None or not attestation.passed:
            return GovernanceDecision(
                decision=GovernanceDecisionType.DENY,
                reason="DEPLOY_PATCH requires a passing independent TestAttestation.",
                rule_id="SOD-TEST-REQUIRED",
            )
        if attestation.testing_agent_id == proposal.agent_id:
            return GovernanceDecision(
                decision=GovernanceDecisionType.DENY,
                reason="Separation of duties violation: proposing agent cannot self-attest tests.",
                rule_id="SOD-SELF-ATTEST-DENY",
            )
        if attestation.testing_agent_role != AgentRole.TESTING:
            return GovernanceDecision(
                decision=GovernanceDecisionType.DENY,
                reason="TestAttestation must originate from an agent with TESTING role.",
                rule_id="SOD-TEST-ROLE-DENY",
            )
        sim = context.simulation_report
        if sim is None or not sim.safe_to_proceed or not sim.invariants_preserved:
            return GovernanceDecision(
                decision=GovernanceDecisionType.DENY,
                reason="DEPLOY_PATCH requires a passing DigitalTwin simulation report.",
                rule_id="TWIN-SIMULATION-REQUIRED",
            )
        return None
