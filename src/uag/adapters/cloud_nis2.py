"""Cloud SaaS / Critical Digital Infrastructure EU NIS2 industry adapter."""

from __future__ import annotations

from typing import TYPE_CHECKING

from uag.adapters.base import IndustryAdapter
from uag.core.models import (
    ActionProposal,
    ActionType,
    ComponentState,
    ComponentStatus,
    FallbackRule,
    GovernanceDecision,
    GovernanceDecisionType,
    InfrastructureConnector,
)

if TYPE_CHECKING:
    from uag.layer1_observation.graph import DynamicDependencyGraph
    from uag.layer5_governance.policy import PolicyContext


class CloudNis2Adapter(IndustryAdapter):
    """Enforces EU NIS2, AI Act, ISO/IEC 27001, CRA, and GDPR controls for cloud estates."""

    DEFAULT_TIER0 = frozenset(
        {
            "ingress-proxy",
            "identity-provider",
            "primary-postgres",
            "kube-control-plane",
        }
    )

    def __init__(self, tier0_components: frozenset[str] | None = None) -> None:
        self._tier0 = tier0_components if tier0_components is not None else self.DEFAULT_TIER0

    @property
    def name(self) -> str:
        return "Cloud Infrastructure / EU NIS2 Adapter"

    @property
    def regulatory_frameworks(self) -> list[str]:
        return [
            "NIS2 Directive (EU 2022/2555)",
            "EU AI Act (Reg. 2024/1689)",
            "ISO/IEC 27001",
            "Cyber Resilience Act (CRA)",
            "GDPR (Reg. 2016/679)",
        ]

    @property
    def tier0_components(self) -> frozenset[str]:
        return self._tier0

    def evaluate_policy(
        self, proposal: ActionProposal, context: PolicyContext
    ) -> GovernanceDecision | None:
        if proposal.parameters.get("disable_audit_logging"):
            return GovernanceDecision(
                decision=GovernanceDecisionType.DENY,
                reason="NIS2 Art. 21 traceability rule: audit logging cannot be disabled.",
                rule_id="NIS2-AUDIT-DISABLE-DENY",
            )

        is_tier0 = proposal.target_id in self._tier0
        if proposal.action_type == ActionType.ISOLATE_SERVICE and is_tier0:
            comp_att = context.compliance_attestation
            if (
                not context.corroborated_security_threat
                or comp_att is None
                or not comp_att.compliant
            ):
                return GovernanceDecision(
                    decision=GovernanceDecisionType.ESCALATE_HUMAN,
                    reason=(
                        f"NIS2 essential-service rule: isolating '{proposal.target_id}' "
                        "requires human sign-off or corroborated threat + compliance attestation."
                    ),
                    rule_id="NIS2-TIER0-ISOLATION-ESCALATE",
                )

        if proposal.action_type == ActionType.DEPLOY_PATCH and is_tier0:
            comp_att = context.compliance_attestation
            if comp_att is None or not comp_att.compliant:
                return GovernanceDecision(
                    decision=GovernanceDecisionType.ESCALATE_HUMAN,
                    reason=(
                        f"CRA/NIS2 Tier-0 patch rule: deploying patch to '{proposal.target_id}' "
                        "requires passing ComplianceAttestation."
                    ),
                    rule_id="NIS2-TIER0-PATCH-COMPLIANCE",
                )

        if proposal.action_type == ActionType.RESTORE_BACKUP and is_tier0:
            return GovernanceDecision(
                decision=GovernanceDecisionType.ESCALATE_HUMAN,
                reason="NIS2 business-continuity rule: Tier-0 backup restore requires human approval.",
                rule_id="NIS2-TIER0-RESTORE-ESCALATE",
            )

        return None

    def evaluate_simulation(
        self,
        proposal: ActionProposal,
        graph: DynamicDependencyGraph,
        target: ComponentState,
        blast_radius: list[str],
    ) -> tuple[bool, bool, list[str]]:
        warnings: list[str] = []
        safe_to_proceed = True
        invariants_preserved = True

        if proposal.action_type == ActionType.ISOLATE_SERVICE and proposal.target_id in self._tier0:
            warnings.append(
                f"Isolating NIS2 Tier-0 service '{proposal.target_id}' affects dependents: {blast_radius}"
            )
        if proposal.parameters.get("disable_audit_logging"):
            safe_to_proceed = False
            invariants_preserved = False
            warnings.append("Digital twin detected NIS2 telemetry/audit logging suppression.")
        return (safe_to_proceed, invariants_preserved, warnings)

    def assess_compliance(
        self,
        proposal: ActionProposal,
        corroborated_security_threat: bool = False,
    ) -> tuple[bool, str]:
        if proposal.parameters.get("disable_audit_logging"):
            return (False, "NIS2 compliance violation: audit logging cannot be disabled.")
        if proposal.action_type == ActionType.ISOLATE_SERVICE and proposal.target_id in self._tier0:
            if not corroborated_security_threat:
                return (
                    False,
                    "NIS2 compliance alert: isolating Tier-0 cloud service requires corroborated threat or human sign-off.",
                )
        return (True, "Proposal aligns with NIS2 / CRA / ISO 27001 controls.")

    def fallback_rules(self) -> list[FallbackRule]:
        return [
            FallbackRule(
                rule_id="NIS2-DB-FAILOVER",
                component_kind="database",
                trigger_status=ComponentStatus.DOWN,
                require_not_isolated=False,
                action_type=ActionType.FAILOVER_DATABASE,
                parameters={"mode": "static_nis2_failover"},
                rationale_template="Static NIS2 fallback: database '{component_id}' offline while AI unavailable.",
            ),
            FallbackRule(
                rule_id="NIS2-SERVICE-RESTART",
                component_kind="service",
                trigger_status=ComponentStatus.DOWN,
                require_not_isolated=True,
                action_type=ActionType.RESTART_SERVICE,
                parameters={"mode": "static_nis2_restart"},
                rationale_template="Static NIS2 fallback: restart downed service '{component_id}'.",
            ),
        ]

    def verify_domain_invariants(
        self, connector: InfrastructureConnector
    ) -> tuple[bool, str]:
        return connector.verify_health_and_invariants()
