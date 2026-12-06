"""Open Policy Agent (OPA) Rego policy adapter with monotonic tightening and fail-closed semantics."""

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


class OpaIndustryAdapter(IndustryAdapter):
    """IndustryAdapter querying an external OPA Rego endpoint with fail-closed enforcement."""

    def __init__(
        self,
        opa_url: str,
        policy_path: str = "uag/authz",
        *,
        base_adapter: IndustryAdapter | None = None,
        fail_mode: str = "deny",
        timeout: float = 5.0,
        http_client: httpx.Client | None = None,
        bearer_token: str | None = None,
    ) -> None:
        if fail_mode not in ("deny", "escalate"):
            raise ValueError(f"Unsupported OPA fail_mode '{fail_mode}'. Valid: deny, escalate")
        self._opa_url = opa_url.rstrip("/")
        self._policy_path = policy_path.strip("/")
        self._base_adapter = base_adapter
        self._fail_mode = fail_mode
        self._bearer_token = bearer_token
        self._client = http_client or httpx.Client(base_url=self._opa_url, timeout=timeout)

    @property
    def name(self) -> str:
        if self._base_adapter is not None:
            return f"OPA Policy Adapter ({self._base_adapter.name})"
        return "OPA Policy Adapter"

    @property
    def regulatory_frameworks(self) -> list[str]:
        if self._base_adapter is not None:
            return list(self._base_adapter.regulatory_frameworks)
        return ["OPA-Rego", "UAG-Core"]

    @property
    def tier0_components(self) -> frozenset[str]:
        if self._base_adapter is not None:
            return self._base_adapter.tier0_components
        return frozenset()

    def _fail_closed(self, detail: str) -> GovernanceDecision:
        if self._fail_mode == "escalate":
            return GovernanceDecision(
                decision=GovernanceDecisionType.ESCALATE_HUMAN,
                reason=f"OPA policy evaluation unavailable ({detail}); escalating fail-closed.",
                rule_id="OPA-UNREACHABLE-ESCALATE",
            )
        return GovernanceDecision(
            decision=GovernanceDecisionType.DENY,
            reason=f"OPA policy evaluation unavailable ({detail}); denied fail-closed.",
            rule_id="OPA-UNREACHABLE-FAIL-CLOSED",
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

        opa_input = {
            "proposal": proposal.model_dump(mode="json", exclude={"telemetry_receipts"}),
            "context": {
                "autonomy_level": int(context.autonomy_level),
                "safe_mode": context.safe_mode,
                "corroborated_security_threat": context.corroborated_security_threat,
                "conflict_escalation_required": context.conflict_escalation_required,
                "verified_trusted_telemetry": context.verified_trusted_telemetry,
                "verified_telemetry_ids": list(context.verified_telemetry_ids),
                "tier0_components": sorted(self.tier0_components),
            },
        }
        endpoint = f"{self._opa_url}/v1/data/{self._policy_path}"
        try:
            resp = self._client.post(
                endpoint,
                headers=self._headers(),
                json={"input": opa_input},
            )
            resp.raise_for_status()
            body = resp.json()
        except Exception as exc:
            return self._fail_closed(str(exc))

        if not isinstance(body, dict) or "result" not in body:
            return self._fail_closed("missing 'result' field in OPA response")

        result = body["result"]
        opa_decision: GovernanceDecision | None = None
        if isinstance(result, bool):
            if not result:
                opa_decision = GovernanceDecision(
                    decision=GovernanceDecisionType.DENY,
                    reason="Denied by OPA Rego policy.",
                    rule_id="OPA-POLICY-DENY",
                )
        elif isinstance(result, dict):
            raw_dec = str(result.get("decision", "")).strip().lower()
            reason = str(result.get("reason") or "Evaluated by OPA Rego policy.")
            rule_id = str(result.get("rule_id") or "OPA-POLICY")

            if raw_dec == "deny" or (not raw_dec and result.get("allow") is False):
                opa_decision = GovernanceDecision(
                    decision=GovernanceDecisionType.DENY,
                    reason=reason,
                    rule_id=rule_id,
                )
            elif raw_dec in ("escalate", "escalate_human"):
                opa_decision = GovernanceDecision(
                    decision=GovernanceDecisionType.ESCALATE_HUMAN,
                    reason=reason,
                    rule_id=rule_id,
                )
            elif raw_dec == "allow" or result.get("allow") is True:
                opa_decision = None
            else:
                return self._fail_closed("unrecognized OPA policy result structure")
        else:
            return self._fail_closed("invalid OPA result type")

        if opa_decision is not None:
            if opa_decision.decision == GovernanceDecisionType.DENY:
                return opa_decision
            if base_decision is not None and base_decision.decision == GovernanceDecisionType.DENY:
                return base_decision
            return opa_decision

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
