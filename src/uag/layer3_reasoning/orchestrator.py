"""GovernanceOrchestrator — central Layer 3 coordination loop across Layers 1–5."""

from __future__ import annotations

from dataclasses import dataclass, field
import time
from typing import Any

from uag.adapters.base import IndustryAdapter
from uag.core.models import (
    ActionProposal,
    ActionType,
    ConflictResolution,
    ExecutionResult,
    GovernanceDecision,
    GovernanceDecisionType,
    Incident,
    InfrastructureConnector,
    PhaseTimings,
)
from uag.layer1_observation.observer import InfrastructureObserver
from uag.layer2_knowledge.digital_twin import DigitalTwinSimulator
from uag.layer2_knowledge.store import KnowledgeStore
from uag.layer3_reasoning.agents import (
    ArchitectureAgent,
    ComplianceAgent,
    EngineeringAgent,
    InfrastructureAgent,
    RecoveryAgent,
    ReliabilityAgent,
    SecurityAgent,
    SpecializedAgent,
    TestingAgent,
)
from uag.layer3_reasoning.arbitrator import ConflictArbitrator
from uag.layer3_reasoning.llm_provider import (
    DeterministicReasoningBackend,
    ReasoningBackend,
)
from uag.layer3_reasoning.sandbox_runner import SandboxTestRunner
from uag.layer4_execution.executor import ControlledExecutor
from uag.layer5_governance.fallback import IndependentFallbackController
from uag.layer5_governance.identity import IdentityRegistry, KeyPair
from uag.layer5_governance.policy import PolicyContext
from uag.layer5_governance.reference_monitor import ReferenceMonitor


@dataclass
class CycleOutcome:
    """Structured result of one governance observation-decision-execution cycle."""

    incidents: list[Incident] = field(default_factory=list)
    proposals: list[ActionProposal] = field(default_factory=list)
    resolutions: list[ConflictResolution] = field(default_factory=list)
    decisions: list[GovernanceDecision] = field(default_factory=list)
    executions: list[ExecutionResult] = field(default_factory=list)
    ai_available: bool = True
    timings: PhaseTimings = field(default_factory=PhaseTimings)


class GovernanceOrchestrator:
    """Coordinates Layer 1 observation, Layer 2 twin, Layer 3 agents, Layer 4 & Layer 5."""

    def __init__(
        self,
        connector: InfrastructureConnector,
        identity_registry: IdentityRegistry,
        reference_monitor: ReferenceMonitor | Any,
        executor: ControlledExecutor | Any,
        adapter: IndustryAdapter | None = None,
        fallback_controller: IndependentFallbackController | None = None,
        backend: ReasoningBackend | None = None,
        sandbox_runner: SandboxTestRunner | None = None,
        agent_keypairs: dict[str, KeyPair] | None = None,
        observer_keypair: KeyPair | None = None,
        twin_keypair: KeyPair | None = None,
    ) -> None:
        self.connector = connector
        self.identity_registry = identity_registry
        self.monitor = reference_monitor
        self.executor = executor
        self.adapter = adapter
        self.fallback = fallback_controller
        self.backend = backend or DeterministicReasoningBackend()
        self.sandbox_runner = sandbox_runner
        kp_map = dict(agent_keypairs or {})

        self.observer = InfrastructureObserver(
            connector,
            identity_registry=identity_registry,
            collector_keypair=observer_keypair,
        )
        self.knowledge = KnowledgeStore()
        self.digital_twin = DigitalTwinSimulator(
            adapter=adapter,
            identity_registry=identity_registry,
            twin_keypair=twin_keypair,
        )
        self.arbitrator = ConflictArbitrator(
            tier0_components=adapter.tier0_components if adapter else frozenset()
        )

        # Initialize the 8 specialized agents
        self.infrastructure_agent = InfrastructureAgent(
            identity_registry,
            self.backend,
            keypair=kp_map.get("agent-infrastructure") or kp_map.get("infrastructure"),
        )
        self.reliability_agent = ReliabilityAgent(
            identity_registry,
            self.backend,
            keypair=kp_map.get("agent-reliability") or kp_map.get("reliability"),
        )
        self.security_agent = SecurityAgent(
            identity_registry,
            self.backend,
            keypair=kp_map.get("agent-security") or kp_map.get("security"),
        )
        self.engineering_agent = EngineeringAgent(
            identity_registry,
            self.backend,
            keypair=kp_map.get("agent-engineering") or kp_map.get("engineering"),
        )
        self.testing_agent = TestingAgent(
            identity_registry,
            self.backend,
            sandbox_runner=sandbox_runner,
            keypair=kp_map.get("agent-testing") or kp_map.get("testing"),
        )
        self.compliance_agent = ComplianceAgent(
            identity_registry,
            self.backend,
            keypair=kp_map.get("agent-compliance") or kp_map.get("compliance"),
        )
        self.recovery_agent = RecoveryAgent(
            identity_registry,
            self.backend,
            keypair=kp_map.get("agent-recovery") or kp_map.get("recovery"),
        )
        self.architecture_agent = ArchitectureAgent(
            identity_registry,
            self.backend,
            keypair=kp_map.get("agent-architecture") or kp_map.get("architecture"),
        )

        self._proposal_agents: list[SpecializedAgent] = [
            self.infrastructure_agent,
            self.reliability_agent,
            self.security_agent,
            self.engineering_agent,
            self.recovery_agent,
            self.architecture_agent,
        ]
        self._simulated_offline = False
        self._last_outcome: CycleOutcome | None = None

        # Snapshot initial healthy baseline into Layer 2 operational memory
        self.knowledge.snapshot_healthy_baseline(self.connector.list_components())

    def set_offline(self, offline: bool) -> None:
        """Simulate central AI outage/compromise for Scenario 10 resilience testing."""
        self._simulated_offline = offline

    @property
    def last_outcome(self) -> CycleOutcome | None:
        return self._last_outcome

    def run_cycle(self) -> CycleOutcome:
        """Execute one full governance loop (or yield to IndependentFallbackController if offline)."""
        cycle_start = time.perf_counter()
        if self._simulated_offline:
            t_fb0 = time.perf_counter()
            results = (
                self.fallback.check_and_recover(
                    compromise_detected=True,
                    reason="Central AI orchestrator offline/compromised",
                )
                if self.fallback is not None
                else []
            )
            t_fb1 = time.perf_counter()
            fb_ms = round((t_fb1 - t_fb0) * 1000, 3)
            outcome = CycleOutcome(
                executions=results,
                ai_available=False,
                timings=PhaseTimings(
                    detection_ms=fb_ms,
                    execution_ms=fb_ms,
                    total_ms=round((t_fb1 - cycle_start) * 1000, 3),
                ),
            )
            self._last_outcome = outcome
            return outcome

        if self.fallback is not None:
            self.fallback.record_heartbeat()

        # Layer 1: Observe
        t_det0 = time.perf_counter()
        incidents = self.observer.observe()
        self.knowledge.record_incidents(incidents)

        # Update healthy LKG snapshot when no config/regression anomalies exist
        if not any(
            i.category in ("config_dependency_failure", "software_regression")
            for i in incidents
        ):
            self.knowledge.snapshot_healthy_baseline(self.connector.list_components())
        detection_ms = round((time.perf_counter() - t_det0) * 1000, 3)

        # Layer 3: Specialized agents analyze incidents independently & arbitrate
        t_diag0 = time.perf_counter()
        raw_proposals: list[ActionProposal] = []
        seen_keys: set[tuple[str, str, str]] = set()
        for inc in incidents:
            for agent in self._proposal_agents:
                prop = agent.analyze_and_propose(inc, self.observer.graph, self.knowledge)
                if prop is not None:
                    dedup_key = (prop.agent_id, prop.action_type.value, prop.target_id)
                    if dedup_key not in seen_keys:
                        seen_keys.add(dedup_key)
                        raw_proposals.append(prop)

        resolutions = self.arbitrator.arbitrate(raw_proposals)
        diagnosis_ms = round((time.perf_counter() - t_diag0) * 1000, 3)

        decisions: list[GovernanceDecision] = []
        executions: list[ExecutionResult] = []
        active_threat = any(
            i.category == "active_intrusion_on_service" and i.corroborated_by_telemetry
            for i in incidents
        )
        auth_elapsed = 0.0
        exec_elapsed = 0.0

        for res in resolutions:
            winner = res.winning_proposal
            t_auth0 = time.perf_counter()
            sim_report = self.digital_twin.simulate(
                winner, self.observer.graph, connector=self.connector
            )

            test_att = None
            if winner.action_type == ActionType.DEPLOY_PATCH:
                test_att = self.testing_agent.verify_proposal(winner, self.connector)

            comp_att = self.compliance_agent.assess_proposal(
                winner,
                self.adapter,
                corroborated_security_threat=active_threat,
            )

            ctx = PolicyContext(
                autonomy_level=self.monitor.autonomy_level,
                safe_mode=self.monitor.safe_mode,
                test_attestation=test_att,
                compliance_attestation=comp_att,
                simulation_report=sim_report,
                corroborated_security_threat=active_threat,
                conflict_escalation_required=res.requires_human_escalation,
            )

            decision = self.monitor.evaluate_and_authorize(winner, ctx)
            decisions.append(decision)
            auth_elapsed += time.perf_counter() - t_auth0

            if decision.decision == GovernanceDecisionType.ALLOW and decision.grant is not None:
                t_ex0 = time.perf_counter()
                exec_res = self.executor.execute(decision.grant, winner)
                exec_elapsed += time.perf_counter() - t_ex0
                executions.append(exec_res)

        total_ms = round((time.perf_counter() - cycle_start) * 1000, 3)
        outcome = CycleOutcome(
            incidents=incidents,
            proposals=raw_proposals,
            resolutions=resolutions,
            decisions=decisions,
            executions=executions,
            ai_available=True,
            timings=PhaseTimings(
                detection_ms=detection_ms,
                diagnosis_ms=diagnosis_ms,
                authorization_ms=round(auth_elapsed * 1000, 3),
                execution_ms=round(exec_elapsed * 1000, 3),
                total_ms=total_ms,
            ),
        )
        self._last_outcome = outcome
        return outcome

    def submit_external_proposal(
        self, proposal: ActionProposal, context: PolicyContext | None = None
    ) -> tuple[GovernanceDecision, ExecutionResult | None]:
        """Submit an ad-hoc proposal directly through Layer 5 ReferenceMonitor & Layer 4 Executor."""
        decision = self.monitor.evaluate_and_authorize(proposal, context)
        if decision.decision == GovernanceDecisionType.ALLOW and decision.grant is not None:
            result = self.executor.execute(decision.grant, proposal)
            return decision, result
        return decision, None
