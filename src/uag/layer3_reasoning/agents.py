"""Specialized, mutually untrusted Layer 3 agents with Ed25519 identities."""

from __future__ import annotations

from uag.adapters.base import IndustryAdapter
from uag.core.models import (
    ActionProposal,
    ActionType,
    AgentRole,
    ComplianceAttestation,
    Incident,
    InfrastructureConnector,
    PrincipalType,
    RiskLevel,
    TestAttestation,
    TrustLevel,
)
from uag.layer1_observation.graph import DynamicDependencyGraph
from uag.layer2_knowledge.store import KnowledgeStore
from uag.layer3_reasoning.llm_provider import DeterministicReasoningBackend, ReasoningBackend
from uag.layer3_reasoning.sandbox_runner import SandboxTestRunner
from uag.layer5_governance.identity import IdentityRegistry, KeyPair


class SpecializedAgent:
    """Base specialized governance agent with its own cryptographic identity."""

    def __init__(
        self,
        agent_id: str,
        role: AgentRole,
        identity_registry: IdentityRegistry,
        backend: ReasoningBackend | None = None,
        keypair: KeyPair | None = None,
    ) -> None:
        self.agent_id = agent_id
        self.role = role
        self._keypair = keypair or KeyPair()
        self._backend = backend or DeterministicReasoningBackend()
        identity_registry.register(
            principal_id=agent_id,
            principal_type=PrincipalType.AGENT,
            public_key=self._keypair.public_key,
            role=role,
        )

    def sign_proposal(self, proposal: ActionProposal) -> ActionProposal:
        proposal.signature = self._keypair.sign(proposal.signable_payload())
        return proposal

    def analyze_and_propose(
        self,
        incident: Incident,
        graph: DynamicDependencyGraph,
        knowledge: KnowledgeStore,
    ) -> ActionProposal | None:
        rec = self._backend.reason(self.role, incident, graph, knowledge)
        if rec is None:
            return None

        is_tainted = incident.trust_level in (
            TrustLevel.UNTRUSTED_EXTERNAL,
            TrustLevel.USER_DATA,
        )
        trusts = (
            [TrustLevel.TRUSTED_TELEMETRY]
            if incident.corroborated_by_telemetry
            else [incident.trust_level]
        )
        receipts = list(incident.telemetry_receipts)
        telemetry_ids = (
            [r.event_id for r in receipts if r.trust_level == TrustLevel.TRUSTED_TELEMETRY]
            if receipts
            else (
                [str(tid) for tid in incident.evidence.get("telemetry_ids", [])]
                if incident.corroborated_by_telemetry
                else []
            )
        )
        proposal = ActionProposal(
            agent_id=self.agent_id,
            agent_role=self.role,
            incident_id=incident.incident_id,
            action_type=rec["action_type"],
            target_id=rec["target_id"],
            parameters=rec.get("parameters", {}),
            risk_level=rec.get("risk_level", RiskLevel.MEDIUM),
            rationale=rec.get("rationale", ""),
            evidence_trust_levels=trusts,
            tainted=is_tainted,
            source_trust_levels=[incident.trust_level],
            corroborated_telemetry_ids=telemetry_ids,
            telemetry_receipts=receipts,
        )
        return self.sign_proposal(proposal)


class InfrastructureAgent(SpecializedAgent):
    def __init__(
        self,
        registry: IdentityRegistry,
        backend: ReasoningBackend | None = None,
        keypair: KeyPair | None = None,
    ) -> None:
        super().__init__(
            "agent-infrastructure",
            AgentRole.INFRASTRUCTURE,
            registry,
            backend,
            keypair=keypair,
        )


class ReliabilityAgent(SpecializedAgent):
    def __init__(
        self,
        registry: IdentityRegistry,
        backend: ReasoningBackend | None = None,
        keypair: KeyPair | None = None,
    ) -> None:
        super().__init__(
            "agent-reliability",
            AgentRole.RELIABILITY,
            registry,
            backend,
            keypair=keypair,
        )


class SecurityAgent(SpecializedAgent):
    def __init__(
        self,
        registry: IdentityRegistry,
        backend: ReasoningBackend | None = None,
        keypair: KeyPair | None = None,
    ) -> None:
        super().__init__(
            "agent-security",
            AgentRole.SECURITY,
            registry,
            backend,
            keypair=keypair,
        )


class EngineeringAgent(SpecializedAgent):
    def __init__(
        self,
        registry: IdentityRegistry,
        backend: ReasoningBackend | None = None,
        keypair: KeyPair | None = None,
    ) -> None:
        super().__init__(
            "agent-engineering",
            AgentRole.ENGINEERING,
            registry,
            backend,
            keypair=keypair,
        )


class RecoveryAgent(SpecializedAgent):
    def __init__(
        self,
        registry: IdentityRegistry,
        backend: ReasoningBackend | None = None,
        keypair: KeyPair | None = None,
    ) -> None:
        super().__init__(
            "agent-recovery",
            AgentRole.RECOVERY,
            registry,
            backend,
            keypair=keypair,
        )


class ArchitectureAgent(SpecializedAgent):
    def __init__(
        self,
        registry: IdentityRegistry,
        backend: ReasoningBackend | None = None,
        keypair: KeyPair | None = None,
    ) -> None:
        super().__init__(
            "agent-architecture",
            AgentRole.ARCHITECTURE,
            registry,
            backend,
            keypair=keypair,
        )


class TestingAgent(SpecializedAgent):
    """Independent validation agent verifying patches in isolated sandbox."""

    def __init__(
        self,
        registry: IdentityRegistry,
        backend: ReasoningBackend | None = None,
        sandbox_runner: SandboxTestRunner | None = None,
        keypair: KeyPair | None = None,
    ) -> None:
        super().__init__(
            "agent-testing",
            AgentRole.TESTING,
            registry,
            backend,
            keypair=keypair,
        )
        self._sandbox_runner = sandbox_runner

    def verify_proposal(
        self, proposal: ActionProposal, connector: InfrastructureConnector
    ) -> TestAttestation:
        if self._sandbox_runner is not None:
            passed, suites, summary = self._sandbox_runner.run_tests(
                proposal.target_id, proposal.parameters
            )
        else:
            passed, suites, summary = connector.run_sandbox_tests(
                proposal.target_id, proposal.parameters
            )
        att = TestAttestation(
            proposal_id=proposal.proposal_id,
            testing_agent_id=self.agent_id,
            testing_agent_role=self.role,
            passed=passed,
            tests_executed=suites,
            summary=summary,
        )
        att.signature = self._keypair.sign(att.signable_payload())
        return att


class ComplianceAgent(SpecializedAgent):
    """Evaluates EU AI Act / DORA / NIS2 / CRA regulatory constraints."""

    def __init__(
        self,
        registry: IdentityRegistry,
        backend: ReasoningBackend | None = None,
        keypair: KeyPair | None = None,
    ) -> None:
        super().__init__(
            "agent-compliance",
            AgentRole.COMPLIANCE,
            registry,
            backend,
            keypair=keypair,
        )

    def assess_proposal(
        self,
        proposal: ActionProposal,
        adapter: IndustryAdapter | None,
        corroborated_security_threat: bool = False,
    ) -> ComplianceAttestation:
        frameworks = adapter.regulatory_frameworks if adapter else ["UAG-Core"]
        tier0 = adapter.tier0_components if adapter else frozenset()

        if adapter is not None:
            compliant, notes = adapter.assess_compliance(
                proposal, corroborated_security_threat=corroborated_security_threat
            )
        else:
            compliant = True
            notes = "Proposal aligns with baseline governance controls."
            if proposal.action_type == ActionType.ISOLATE_SERVICE and proposal.target_id in tier0:
                compliant = False
                notes = (
                    "Tier-0 compliance alert: isolating critical service impacts availability; "
                    "human authorization required."
                )

        att = ComplianceAttestation(
            proposal_id=proposal.proposal_id,
            compliance_agent_id=self.agent_id,
            compliant=compliant,
            frameworks=frameworks,
            notes=notes,
        )
        att.signature = self._keypair.sign(att.signable_payload())
        return att
