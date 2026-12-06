"""Abstract base class for industry-specific governance and compliance adapters."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING

from uag.core.models import (
    ActionProposal,
    ActionType,
    ComponentState,
    ComponentStatus,
    FallbackRule,
    GovernanceDecision,
    InfrastructureConnector,
)

if TYPE_CHECKING:
    from uag.layer1_observation.graph import DynamicDependencyGraph
    from uag.layer5_governance.policy import PolicyContext


class IndustryAdapter(ABC):
    """Industry specialization plugin for the Universal AI Governance engine."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Human-readable adapter name."""

    @property
    @abstractmethod
    def regulatory_frameworks(self) -> list[str]:
        """Applicable regulations (e.g., DORA, EU AI Act, NIS2, GDPR, CRA)."""

    @property
    @abstractmethod
    def tier0_components(self) -> frozenset[str]:
        """Critical infrastructure component IDs subject to strict protections."""

    @abstractmethod
    def evaluate_policy(
        self, proposal: ActionProposal, context: PolicyContext
    ) -> GovernanceDecision | None:
        """Return a GovernanceDecision to override/deny/escalate, or None to defer."""

    @abstractmethod
    def verify_domain_invariants(
        self, connector: InfrastructureConnector
    ) -> tuple[bool, str]:
        """Check industry-specific operational or financial invariants."""

    def evaluate_simulation(
        self,
        proposal: ActionProposal,
        graph: DynamicDependencyGraph,
        target: ComponentState,
        blast_radius: list[str],
    ) -> tuple[bool, bool, list[str]]:
        """Evaluate domain-specific pre-execution simulation checks.

        Returns (safe_to_proceed, invariants_preserved, warnings).
        """
        warnings: list[str] = []
        if (
            proposal.action_type == ActionType.ISOLATE_SERVICE
            and proposal.target_id in self.tier0_components
        ):
            warnings.append(
                f"Isolating Tier-0 component '{proposal.target_id}' degrades availability for: {blast_radius}"
            )
        return (True, True, warnings)

    def assess_compliance(
        self,
        proposal: ActionProposal,
        corroborated_security_threat: bool = False,
    ) -> tuple[bool, str]:
        """Assess sector-specific regulatory compliance for an ActionProposal."""
        if (
            proposal.action_type == ActionType.ISOLATE_SERVICE
            and proposal.target_id in self.tier0_components
        ):
            return (
                False,
                f"Tier-0 compliance alert ({self.name}): isolating '{proposal.target_id}' "
                "impacts critical service availability; human authorization required.",
            )
        return (True, f"Proposal aligns with {self.name} regulatory controls.")

    def fallback_rules(self) -> list[FallbackRule]:
        """Return declarative static fallback recovery rules for SAFE_MODE."""
        return [
            FallbackRule(
                rule_id="GENERIC-DB-FAILOVER",
                component_kind="database",
                trigger_status=ComponentStatus.DOWN,
                require_not_isolated=False,
                action_type=ActionType.FAILOVER_DATABASE,
                parameters={"mode": "static_fallback_failover"},
                rationale_template="Static fallback: database '{component_id}' offline while AI unavailable.",
            ),
            FallbackRule(
                rule_id="GENERIC-SERVICE-RESTART",
                component_kind="service",
                trigger_status=ComponentStatus.DOWN,
                require_not_isolated=True,
                action_type=ActionType.RESTART_SERVICE,
                parameters={"mode": "static_fallback_restart"},
                rationale_template="Static fallback: restart downed service '{component_id}'.",
            ),
        ]
