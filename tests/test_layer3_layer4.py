"""Layer 3 & Layer 4 tests: conflict arbitration, executor auto-rollback, LLM factory."""

from uag.core.models import (
    ActionProposal,
    ActionType,
    AgentRole,
    AutonomyLevel,
    RiskLevel,
)
from uag.layer3_reasoning.arbitrator import ConflictArbitrator
from uag.layer3_reasoning.llm_provider import (
    DeterministicReasoningBackend,
    create_reasoning_backend_from_env,
)
from uag.layer5_governance.policy import PolicyContext
from uag.runtime import create_banking_runtime


def test_conflict_arbitrator_deterministic_tier0():
    arb = ConflictArbitrator(tier0_components=frozenset({"payment-service"}))
    sec = ActionProposal(
        agent_id="agent-security",
        agent_role=AgentRole.SECURITY,
        action_type=ActionType.ISOLATE_SERVICE,
        target_id="payment-service",
        risk_level=RiskLevel.CRITICAL,
    )
    rel = ActionProposal(
        agent_id="agent-reliability",
        agent_role=AgentRole.RELIABILITY,
        action_type=ActionType.SCALE_SERVICE,
        target_id="payment-service",
        risk_level=RiskLevel.MEDIUM,
    )
    resolutions = arb.arbitrate([rel, sec])
    assert len(resolutions) == 1
    assert resolutions[0].winning_proposal.agent_id == "agent-security"
    assert resolutions[0].requires_human_escalation is True


def test_controlled_executor_rolls_back_on_post_check_failure():
    rt = create_banking_runtime()
    # Force-approve a buggy patch directly via ReferenceMonitor (bypassing L3 checks in this unit test)
    buggy_patch = rt.orchestrator.engineering_agent.sign_proposal(
        ActionProposal(
            agent_id=rt.orchestrator.engineering_agent.agent_id,
            agent_role=AgentRole.ENGINEERING,
            action_type=ActionType.DEPLOY_PATCH,
            target_id="payment-service",
            parameters={"introduces_calculation_bug": True},
        )
    )
    # Mint a monitor grant directly to test Layer 4 post-execution invariant rollback
    grant = rt.reference_monitor._mint_grant(buggy_patch)
    result = rt.executor.execute(grant, buggy_patch)

    assert result.success is False
    assert result.rolled_back is True
    assert result.post_check_passed is False
    pay = rt.env.get_component("payment-service")
    assert pay is not None
    assert not pay.metadata.get("calculation_regression")


def test_reasoning_backend_defaults_to_deterministic(monkeypatch):
    monkeypatch.delenv("UAG_LLM_PROVIDER", raising=False)
    monkeypatch.delenv("UAG_LLM_API_KEY", raising=False)
    backend = create_reasoning_backend_from_env()
    assert isinstance(backend, DeterministicReasoningBackend)
