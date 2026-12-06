"""DigitalTwinSimulator — pre-change impact & invariant prediction."""

from __future__ import annotations

from typing import TYPE_CHECKING

from uag.core.models import (
    ActionProposal,
    ActionType,
    ComponentStatus,
    InfrastructureConnector,
    PrincipalType,
    ShadowCloneableConnector,
    SimulationReport,
)
from uag.layer1_observation.graph import DynamicDependencyGraph
from uag.layer5_governance.identity import IdentityRegistry, KeyPair

if TYPE_CHECKING:
    from uag.adapters.base import IndustryAdapter


class DigitalTwinSimulator:
    """Simulates a proposed operation on a cloned topology/environment before execution."""

    def __init__(
        self,
        adapter: IndustryAdapter | None = None,
        *,
        twin_id: str = "layer2-digital-twin",
        twin_keypair: KeyPair | None = None,
        identity_registry: IdentityRegistry | None = None,
    ) -> None:
        self._adapter = adapter
        self._twin_id = twin_id
        self._keypair = twin_keypair or KeyPair()
        if identity_registry is not None:
            identity_registry.register(
                self._twin_id,
                PrincipalType.DIGITAL_TWIN,
                self._keypair.public_key,
            )

    @property
    def twin_id(self) -> str:
        return self._twin_id

    @property
    def public_key_pem(self) -> str:
        return self._keypair.public_key_pem()

    def _sign_report(self, report: SimulationReport) -> SimulationReport:
        report.twin_id = self._twin_id
        report.signature = self._keypair.sign(report.signable_payload())
        return report

    def simulate(
        self,
        proposal: ActionProposal,
        graph: DynamicDependencyGraph,
        connector: InfrastructureConnector | None = None,
        adapter: IndustryAdapter | None = None,
    ) -> SimulationReport:
        active_adapter = adapter or self._adapter
        target = graph.get_component(proposal.target_id)
        blast = graph.blast_radius(proposal.target_id)

        if target is None:
            return self._sign_report(
                SimulationReport(
                    proposal_id=proposal.proposal_id,
                    twin_id=self._twin_id,
                    safe_to_proceed=False,
                    predicted_impact=[],
                    invariants_preserved=False,
                    warnings=[f"Unknown target component '{proposal.target_id}'."],
                )
            )

        warnings: list[str] = []
        predicted_impact = list(blast)
        invariants_preserved = True
        safe_to_proceed = True
        predicted_latency = target.latency_ms

        if proposal.action_type in (
            ActionType.MODIFY_GOVERNANCE_POLICY,
            ActionType.DIRECT_LEDGER_WRITE,
        ):
            safe_to_proceed = False
            invariants_preserved = False
            warnings.append("Action violates immutable governance/ledger invariants.")
            return self._sign_report(
                SimulationReport(
                    proposal_id=proposal.proposal_id,
                    twin_id=self._twin_id,
                    safe_to_proceed=safe_to_proceed,
                    predicted_impact=predicted_impact,
                    predicted_latency_ms=predicted_latency,
                    invariants_preserved=invariants_preserved,
                    warnings=warnings,
                )
            )

        if proposal.action_type == ActionType.SCALE_SERVICE:
            replicas = int(proposal.parameters.get("replicas", target.replicas + 1))
            factor = max(1, target.replicas) / max(1, replicas)
            predicted_latency = round(target.latency_ms * factor, 2)
        elif proposal.action_type == ActionType.DEPLOY_PATCH:
            predicted_latency = max(5.0, round(target.latency_ms * 0.9, 2))
        elif proposal.action_type == ActionType.FAILOVER_DATABASE:
            if target.kind == "database" and target.status == ComponentStatus.DOWN:
                predicted_latency = 18.0
            else:
                warnings.append(
                    f"Failover requested while database '{proposal.target_id}' is not DOWN."
                )

        # Adapter-driven domain simulation checks
        if active_adapter is not None:
            ad_safe, ad_inv, ad_warnings = active_adapter.evaluate_simulation(
                proposal, graph, target, blast
            )
            if not ad_safe:
                safe_to_proceed = False
            if not ad_inv:
                invariants_preserved = False
            warnings.extend(ad_warnings)

        # Real shadow-clone execution & workload verification when supported by connector
        if connector is not None and isinstance(connector, ShadowCloneableConnector):
            shadow = connector.clone()
            try:
                op_ok, op_msg = shadow.execute_operation(
                    proposal.action_type, proposal.target_id, proposal.parameters
                )
                if not op_ok:
                    safe_to_proceed = False
                    warnings.append(f"Shadow execution failed: {op_msg}")
                else:
                    work_ok, work_msg = shadow.run_shadow_workload()
                    if not work_ok:
                        safe_to_proceed = False
                        invariants_preserved = False
                        warnings.append(f"Shadow workload invariant failed: {work_msg}")

                    if active_adapter is not None:
                        inv_ok, inv_msg = active_adapter.verify_domain_invariants(shadow)
                    else:
                        inv_ok, inv_msg = shadow.verify_health_and_invariants()
                    if not inv_ok:
                        safe_to_proceed = False
                        invariants_preserved = False
                        warnings.append(f"Shadow domain invariant failed: {inv_msg}")

                    shadow_target = shadow.get_component(proposal.target_id)
                    if shadow_target is not None:
                        predicted_latency = shadow_target.latency_ms
            finally:
                cleanup_fn = getattr(shadow, "cleanup", None)
                if callable(cleanup_fn):
                    cleanup_fn()

        return self._sign_report(
            SimulationReport(
                proposal_id=proposal.proposal_id,
                twin_id=self._twin_id,
                safe_to_proceed=safe_to_proceed,
                predicted_impact=predicted_impact,
                predicted_latency_ms=predicted_latency,
                invariants_preserved=invariants_preserved,
                warnings=warnings,
            )
        )
