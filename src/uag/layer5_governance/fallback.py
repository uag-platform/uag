"""IndependentFallbackController — Problem F resilience when central AI fails."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import TYPE_CHECKING

from uag.core.models import (
    ActionProposal,
    ActionType,
    ComponentState,
    ComponentStatus,
    ExecutionResult,
    FallbackRule,
    GovernanceDecisionType,
    InfrastructureConnector,
    PrincipalType,
    RiskLevel,
    TrustLevel,
    utc_now,
)
from uag.layer5_governance.identity import IdentityRegistry, KeyPair
from uag.layer5_governance.reference_monitor import ReferenceMonitor

if TYPE_CHECKING:
    from uag.adapters.base import IndustryAdapter
    from uag.layer4_execution.executor import ControlledExecutor


_DEFAULT_FALLBACK_RULES: list[FallbackRule] = [
    FallbackRule(
        rule_id="DEFAULT-DB-FAILOVER",
        component_kind="database",
        trigger_status=ComponentStatus.DOWN,
        require_not_isolated=False,
        action_type=ActionType.FAILOVER_DATABASE,
        parameters={"mode": "static_fallback_failover"},
        rationale_template="Static fallback: primary database '{component_id}' offline while AI unavailable.",
    ),
    FallbackRule(
        rule_id="DEFAULT-SERVICE-RESTART",
        component_kind="service",
        trigger_status=ComponentStatus.DOWN,
        require_not_isolated=True,
        action_type=ActionType.RESTART_SERVICE,
        parameters={"mode": "static_fallback_restart"},
        rationale_template="Static fallback: restart downed service '{component_id}'.",
    ),
]


class IndependentFallbackController:
    """Out-of-band watchdog that operates independently of Layer 3 AI."""

    def __init__(
        self,
        identity_registry: IdentityRegistry,
        reference_monitor: ReferenceMonitor,
        executor: ControlledExecutor,
        connector: InfrastructureConnector,
        heartbeat_timeout_seconds: float = 5.0,
        adapter: IndustryAdapter | None = None,
        rules: list[FallbackRule] | None = None,
    ) -> None:
        self.controller_id = "independent-fallback-controller"
        self._keypair = KeyPair()
        identity_registry.register(
            self.controller_id,
            PrincipalType.FALLBACK_CONTROLLER,
            self._keypair.public_key,
        )
        self._monitor = reference_monitor
        self._executor = executor
        self._connector = connector
        self._heartbeat_timeout = timedelta(seconds=heartbeat_timeout_seconds)
        self._last_heartbeat: datetime = utc_now()
        self._adapter = adapter
        self._rules = rules

    def record_heartbeat(self, at: datetime | None = None) -> None:
        self._last_heartbeat = at or utc_now()

    def check_and_recover(
        self,
        now: datetime | None = None,
        compromise_detected: bool = False,
        reason: str | None = None,
    ) -> list[ExecutionResult]:
        """Engage SAFE_MODE on AI outage/compromise and execute static recovery playbooks."""
        current = now or utc_now()
        heartbeat_expired = (current - self._last_heartbeat) > self._heartbeat_timeout
        if not heartbeat_expired and not compromise_detected and not self._monitor.safe_mode:
            return []

        trigger_reason = reason or (
            "Central AI compromise detected"
            if compromise_detected
            else "Central AI orchestrator heartbeat expired"
        )
        if not self._monitor.safe_mode:
            sig = self._keypair.sign(
                {
                    "action": "engage_safe_mode",
                    "reason": trigger_reason,
                    "actor_id": self.controller_id,
                }
            )
            self._monitor.engage_safe_mode(trigger_reason, self.controller_id, sig)

        results: list[ExecutionResult] = []
        active_rules = self._resolve_rules()
        # Deterministic static recovery runbooks (no AI reasoning involved)
        for comp in self._connector.list_components():
            for rule in active_rules:
                if self._rule_matches(rule, comp):
                    rationale = rule.rationale_template.format(
                        component_id=comp.component_id,
                        kind=comp.kind,
                    )
                    results.append(
                        self._execute_static_action(
                            rule.action_type,
                            comp.component_id,
                            dict(rule.parameters),
                            rationale,
                        )
                    )
                    break

        return results

    def _resolve_rules(self) -> list[FallbackRule]:
        if self._rules is not None:
            return self._rules
        if self._adapter is not None:
            return self._adapter.fallback_rules()
        return _DEFAULT_FALLBACK_RULES

    @staticmethod
    def _rule_matches(rule: FallbackRule, comp: ComponentState) -> bool:
        if comp.status != rule.trigger_status:
            return False
        if rule.require_not_isolated and comp.isolated:
            return False
        if rule.component_id is not None and comp.component_id != rule.component_id:
            return False
        if rule.component_kind is not None and comp.kind != rule.component_kind:
            return False
        return True

    def _execute_static_action(
        self,
        action_type: ActionType,
        target_id: str,
        parameters: dict[str, object],
        rationale: str,
    ) -> ExecutionResult:
        proposal = ActionProposal(
            agent_id=self.controller_id,
            agent_role=PrincipalType.FALLBACK_CONTROLLER,
            action_type=action_type,
            target_id=target_id,
            parameters=parameters,
            risk_level=RiskLevel.HIGH,
            rationale=rationale,
            evidence_trust_levels=[TrustLevel.TRUSTED_TELEMETRY],
        )
        proposal.signature = self._keypair.sign(proposal.signable_payload())
        decision = self._monitor.evaluate_and_authorize(proposal)
        if decision.decision != GovernanceDecisionType.ALLOW or decision.grant is None:
            return ExecutionResult(
                grant_id="none",
                proposal_id=proposal.proposal_id,
                action_type=action_type,
                target_id=target_id,
                success=False,
                post_check_passed=False,
                message=f"Fallback authorization failed: {decision.reason}",
            )
        return self._executor.execute(decision.grant, proposal)
