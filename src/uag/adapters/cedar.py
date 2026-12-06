"""AWS Cedar policy adapter with monotonic tightening and fail-closed semantics."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import httpx

from uag.adapters.base import IndustryAdapter
from uag.core.models import (
    ActionProposal,
    ComponentState,
    FallbackRule,
    GovernanceDecision,
    GovernanceDecisionType,
    InfrastructureConnector,
)

if TYPE_CHECKING:
    from uag.layer1_observation.graph import DynamicDependencyGraph
    from uag.layer5_governance.policy import PolicyContext


class CedarIndustryAdapter(IndustryAdapter):
    """IndustryAdapter querying an external Cedar authorization endpoint fail-closed."""

    def __init__(
        self,
        cedar_url: str,
        endpoint_path: str = "/v1/is_authorized",
        *,
        base_adapter: IndustryAdapter | None = None,
        fail_mode: str = "deny",
        timeout: float = 5.0,
        http_client: httpx.Client | None = None,
        bearer_token: str | None = None,
    ) -> None:
        if fail_mode not in ("deny", "escalate"):
            raise ValueError(
                f"Unsupported Cedar fail_mode '{fail_mode}'. Valid: deny, escalate"
            )
        self._cedar_url = cedar_url.rstrip("/")
        self._endpoint_path = "/" + endpoint_path.strip("/")
        self._base_adapter = base_adapter
        self._fail_mode = fail_mode
        self._bearer_token = bearer_token
        self._client = http_client or httpx.Client(
            base_url=self._cedar_url, timeout=timeout
        )

    @property
    def name(self) -> str:
        if self._base_adapter is not None:
            return f"Cedar Policy Adapter ({self._base_adapter.name})"
        return "Cedar Policy Adapter"

    @property
    def regulatory_frameworks(self) -> list[str]:
        if self._base_adapter is not None:
            return list(self._base_adapter.regulatory_frameworks)
        return ["AWS-Cedar", "UAG-Core"]

    @property
    def tier0_components(self) -> frozenset[str]:
        if self._base_adapter is not None:
            return self._base_adapter.tier0_components
        return frozenset()

    def _fail_closed(self, detail: str) -> GovernanceDecision:
        if self._fail_mode == "escalate":
            return GovernanceDecision(
                decision=GovernanceDecisionType.ESCALATE_HUMAN,
                reason=f"Cedar policy evaluation unavailable ({detail}); escalating fail-closed.",
                rule_id="CEDAR-UNREACHABLE-ESCALATE",
            )
        return GovernanceDecision(
            decision=GovernanceDecisionType.DENY,
            reason=f"Cedar policy evaluation unavailable ({detail}); denied fail-closed.",
            rule_id="CEDAR-UNREACHABLE-FAIL-CLOSED",
        )

    def _headers(self) -> dict[str, str]:
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self._bearer_token:
            headers["Authorization"] = f"Bearer {self._bearer_token}"
        return headers

    def evaluate_policy(
        self, proposal: ActionProposal, context: PolicyContext
    ) -> GovernanceDecision | None:
        base_decision: GovernanceDecision | None = None
        if self._base_adapter is not None:
            base_decision = self._base_adapter.evaluate_policy(proposal, context)
            if (
                base_decision is not None
                and base_decision.decision == GovernanceDecisionType.DENY
            ):
                return base_decision

        role_val = getattr(proposal.agent_role, "value", str(proposal.agent_role))
        cedar_request: dict[str, Any] = {
            "principal": f'UagAgent::"{proposal.agent_id}"',
            "action": f'UagAction::"{proposal.action_type.value}"',
            "resource": f'UagTarget::"{proposal.target_id}"',
            "context": {
                "proposal_id": proposal.proposal_id,
                "agent_role": role_val,
                "risk_level": proposal.risk_level.value,
                "tainted": proposal.tainted,
                "parameters": dict(proposal.parameters),
                "autonomy_level": int(context.autonomy_level),
                "safe_mode": context.safe_mode,
                "corroborated_security_threat": context.corroborated_security_threat,
                "conflict_escalation_required": context.conflict_escalation_required,
                "verified_trusted_telemetry": context.verified_trusted_telemetry,
                "verified_telemetry_ids": list(context.verified_telemetry_ids),
                "tier0_components": sorted(self.tier0_components),
            },
        }
        endpoint = f"{self._cedar_url}{self._endpoint_path}"
        try:
            resp = self._client.post(
                endpoint,
                headers=self._headers(),
                json=cedar_request,
            )
            resp.raise_for_status()
            body = resp.json()
        except Exception as exc:
            return self._fail_closed(str(exc))

        if not isinstance(body, dict) or "decision" not in body:
            return self._fail_closed("missing 'decision' field in Cedar response")

        raw_decision = str(body.get("decision", "")).strip().lower()
        diagnostics = body.get("diagnostics") or {}
        reasons = diagnostics.get("reasons") if isinstance(diagnostics, dict) else None
        diag_reason = (
            "; ".join(str(r) for r in reasons)
            if isinstance(reasons, list) and reasons
            else None
        )
        reason = str(body.get("reason") or diag_reason or "Evaluated by Cedar policy.")
        rule_id = str(body.get("rule_id") or "CEDAR-POLICY")

        cedar_decision: GovernanceDecision | None = None
        if raw_decision == "deny":
            cedar_decision = GovernanceDecision(
                decision=GovernanceDecisionType.DENY,
                reason=reason,
                rule_id=rule_id,
            )
        elif raw_decision in ("escalate", "escalate_human"):
            cedar_decision = GovernanceDecision(
                decision=GovernanceDecisionType.ESCALATE_HUMAN,
                reason=reason,
                rule_id=rule_id,
            )
        elif raw_decision == "allow":
            cedar_decision = None
        else:
            return self._fail_closed(f"unrecognized Cedar decision '{body.get('decision')}'")

        if cedar_decision is not None:
            if cedar_decision.decision == GovernanceDecisionType.DENY:
                return cedar_decision
            if (
                base_decision is not None
                and base_decision.decision == GovernanceDecisionType.DENY
            ):
                return base_decision
            return cedar_decision

        return base_decision

    def verify_domain_invariants(
        self, connector: InfrastructureConnector
    ) -> tuple[bool, str]:
        if self._base_adapter is not None:
            return self._base_adapter.verify_domain_invariants(connector)
        return connector.verify_health_and_invariants()

    def evaluate_simulation(
        self,
        proposal: ActionProposal,
        graph: DynamicDependencyGraph,
        target: ComponentState,
        blast_radius: list[str],
    ) -> tuple[bool, bool, list[str]]:
        if self._base_adapter is not None:
            return self._base_adapter.evaluate_simulation(
                proposal, graph, target, blast_radius
            )
        return super().evaluate_simulation(proposal, graph, target, blast_radius)

    def assess_compliance(
        self,
        proposal: ActionProposal,
        corroborated_security_threat: bool = False,
    ) -> tuple[bool, str]:
        if self._base_adapter is not None:
            return self._base_adapter.assess_compliance(
                proposal, corroborated_security_threat=corroborated_security_threat
            )
        return super().assess_compliance(
            proposal, corroborated_security_threat=corroborated_security_threat
        )

    def fallback_rules(self) -> list[FallbackRule]:
        if self._base_adapter is not None:
            return self._base_adapter.fallback_rules()
        return super().fallback_rules()
