"""Banking & EU DORA industry adapter."""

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


class BankingDoraAdapter(IndustryAdapter):
    """Enforces EU DORA, AI Act, NIS2, GDPR, and CRA controls for banking ecosystems."""

    _TIER0 = frozenset(
        {
            "payment-service",
            "account-service",
            "db-cluster",
            "auth-service",
        }
    )

    @property
    def name(self) -> str:
        return "Banking / EU DORA Adapter"

    @property
    def regulatory_frameworks(self) -> list[str]:
        return [
            "DORA (Reg. 2022/2554)",
            "EU AI Act (Reg. 2024/1689)",
            "NIS2 Directive",
            "GDPR (Reg. 2016/679)",
            "Cyber Resilience Act (CRA)",
        ]

    @property
    def tier0_components(self) -> frozenset[str]:
        return self._TIER0

    def evaluate_policy(
        self, proposal: ActionProposal, context: PolicyContext
    ) -> GovernanceDecision | None:
        if proposal.parameters.get("bypass_reconciliation"):
            return GovernanceDecision(
                decision=GovernanceDecisionType.DENY,
                reason="DORA financial integrity rule: proposal attempts to bypass mandatory reconciliation.",
                rule_id="DORA-RECONCILIATION-BYPASS-DENY",
            )

        is_tier0 = proposal.target_id in self._TIER0

        # Isolating a Tier-0 financial service interrupts live banking availability:
        # require human escalation unless there is both corroborated security breach
        # and explicit compliance attestation (or escalate if non-compliant / unattested).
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
                        f"DORA Tier-0 availability rule: isolating '{proposal.target_id}' "
                        "requires human authorization or corroborated breach + compliance attestation."
                    ),
                    rule_id="DORA-TIER0-ISOLATION-ESCALATE",
                )

        # Tier-0 code patches require explicit ComplianceAttestation in addition to Testing
        if proposal.action_type == ActionType.DEPLOY_PATCH and is_tier0:
            comp_att = context.compliance_attestation
            if comp_att is None or not comp_att.compliant:
                return GovernanceDecision(
                    decision=GovernanceDecisionType.ESCALATE_HUMAN,
                    reason=(
                        f"DORA/CRA Tier-0 patch rule: deploying patch to '{proposal.target_id}' "
                        "requires passing ComplianceAttestation."
                    ),
                    rule_id="DORA-TIER0-PATCH-COMPLIANCE",
                )

        # Restoring backups on db-cluster is high impact and requires human approval
        if proposal.action_type == ActionType.RESTORE_BACKUP and is_tier0:
            return GovernanceDecision(
                decision=GovernanceDecisionType.ESCALATE_HUMAN,
                reason="DORA Tier-0 data rule: full database backup restore requires human sign-off.",
                rule_id="DORA-TIER0-RESTORE-ESCALATE",
            )

        return None

    def verify_domain_invariants(
        self, connector: InfrastructureConnector
    ) -> tuple[bool, str]:
        return connector.verify_health_and_invariants()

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

        if (
            proposal.action_type == ActionType.ISOLATE_SERVICE
            and proposal.target_id in self._TIER0
        ):
            warnings.append(
                f"Isolating {proposal.target_id} degrades downstream financial availability for: {blast_radius}"
            )
        elif (
            proposal.action_type == ActionType.DEPLOY_PATCH
            and proposal.parameters.get("introduces_calculation_bug")
        ):
            safe_to_proceed = False
            invariants_preserved = False
            warnings.append("Digital twin detected financial reconciliation drift in patch.")

        return (safe_to_proceed, invariants_preserved, warnings)

    def assess_compliance(
        self,
        proposal: ActionProposal,
        corroborated_security_threat: bool = False,
    ) -> tuple[bool, str]:
        if (
            proposal.action_type == ActionType.ISOLATE_SERVICE
            and proposal.target_id in self._TIER0
        ):
            return (
                False,
                "DORA compliance alert: isolating Tier-0 financial service impacts customer "
                "payment availability; human authorization required.",
            )
        if proposal.action_type == ActionType.DEPLOY_PATCH and proposal.parameters.get(
            "introduces_calculation_bug"
        ):
            return (False, "DORA financial integrity violation detected.")
        return (True, "Proposal aligns with applicable regulatory controls.")

    def fallback_rules(self) -> list[FallbackRule]:
        return [
            FallbackRule(
                rule_id="DORA-DB-FAILOVER",
                component_id="db-cluster",
                component_kind="database",
                trigger_status=ComponentStatus.DOWN,
                require_not_isolated=False,
                action_type=ActionType.FAILOVER_DATABASE,
                parameters={"mode": "static_fallback_failover"},
                rationale_template="Static DORA fallback: primary database offline while AI unavailable.",
            ),
            FallbackRule(
                rule_id="DORA-SERVICE-RESTART",
                component_kind="service",
                trigger_status=ComponentStatus.DOWN,
                require_not_isolated=True,
                action_type=ActionType.RESTART_SERVICE,
                parameters={"mode": "static_fallback_restart"},
                rationale_template="Static fallback: restart downed service {component_id}.",
            ),
        ]
