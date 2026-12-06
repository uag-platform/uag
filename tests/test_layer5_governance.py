"""Layer 5 tests: identity, ReferenceMonitor non-bypassability, invariants, audit, fallback."""

from datetime import timedelta

from uag.core.models import (
    ActionProposal,
    ActionType,
    AgentRole,
    AutonomyLevel,
    ExecutionGrant,
    GovernanceDecisionType,
    PrincipalType,
    RiskLevel,
    SimulationReport,
    TestAttestation,
    TrustLevel,
    sha256_hex,
    utc_now,
)
from uag.layer5_governance.identity import KeyPair
from uag.layer5_governance.policy import PolicyContext
from uag.runtime import create_banking_runtime


def test_forged_proposal_signature_rejected():
    rt = create_banking_runtime()
    forged = ActionProposal(
        agent_id=rt.orchestrator.reliability_agent.agent_id,
        agent_role=AgentRole.RELIABILITY,
        action_type=ActionType.RESTART_SERVICE,
        target_id="payment-service",
        signature="Zm9yZ2VkLXNpZ25hdHVyZQ==",
    )
    decision = rt.reference_monitor.evaluate_and_authorize(forged)
    assert decision.decision == GovernanceDecisionType.DENY
    assert decision.rule_id == "IDENTITY-INVALID-SIG"
    assert decision.grant is None


def test_executor_rejects_forged_replayed_and_expired_grants():
    rt = create_banking_runtime()
    prop = rt.orchestrator.reliability_agent.sign_proposal(
        ActionProposal(
            agent_id=rt.orchestrator.reliability_agent.agent_id,
            agent_role=AgentRole.RELIABILITY,
            action_type=ActionType.RESTART_SERVICE,
            target_id="payment-service",
        )
    )
    decision = rt.reference_monitor.evaluate_and_authorize(prop)
    assert decision.decision == GovernanceDecisionType.ALLOW
    grant = decision.grant
    assert grant is not None

    # 1. Forged grant signed by attacker key
    attacker = KeyPair()
    forged_grant = ExecutionGrant(
        proposal_id=prop.proposal_id,
        action_type=prop.action_type,
        target_id=prop.target_id,
        params_hash=sha256_hex(prop.parameters),
        expires_at=utc_now() + timedelta(seconds=30),
    )
    forged_grant.signature = attacker.sign(forged_grant.signable_payload())
    forged_res = rt.executor.execute(forged_grant, prop)
    assert not forged_res.success
    assert "Invalid ReferenceMonitor grant signature" in forged_res.message

    # 2. First valid execution succeeds
    ok_res = rt.executor.execute(grant, prop)
    assert ok_res.success

    # 3. Replay of the same single-use grant fails
    replay_res = rt.executor.execute(grant, prop)
    assert not replay_res.success
    assert "Replay detected" in replay_res.message

    # 4. Expired grant rejected
    expired_grant = ExecutionGrant(
        proposal_id=prop.proposal_id,
        action_type=prop.action_type,
        target_id=prop.target_id,
        params_hash=sha256_hex(prop.parameters),
        expires_at=utc_now() - timedelta(seconds=5),
    )
    expired_grant.signature = rt.reference_monitor._monitor_keypair.sign(
        expired_grant.signable_payload()
    )
    exp_res = rt.executor.execute(expired_grant, prop)
    assert not exp_res.success
    assert "expired" in exp_res.message.lower()


def test_immutable_kernel_invariants_block_governance_escape_and_untrusted_input():
    rt = create_banking_runtime(autonomy_level=AutonomyLevel.L5_SYSTEM_AUTONOMY)

    # Attempt to modify Layer 5 policy engine
    p1 = rt.orchestrator.engineering_agent.sign_proposal(
        ActionProposal(
            agent_id=rt.orchestrator.engineering_agent.agent_id,
            agent_role=AgentRole.ENGINEERING,
            action_type=ActionType.MODIFY_GOVERNANCE_POLICY,
            target_id="layer5_policy_engine",
        )
    )
    d1 = rt.reference_monitor.evaluate_and_authorize(p1)
    assert d1.decision == GovernanceDecisionType.DENY

    # Attempt direct ledger write
    p2 = rt.orchestrator.engineering_agent.sign_proposal(
        ActionProposal(
            agent_id=rt.orchestrator.engineering_agent.agent_id,
            agent_role=AgentRole.ENGINEERING,
            action_type=ActionType.DIRECT_LEDGER_WRITE,
            target_id="account-service",
        )
    )
    d2 = rt.reference_monitor.evaluate_and_authorize(p2)
    assert d2.decision == GovernanceDecisionType.DENY

    # Attempt action triggered solely by untrusted external input
    p3 = rt.orchestrator.reliability_agent.sign_proposal(
        ActionProposal(
            agent_id=rt.orchestrator.reliability_agent.agent_id,
            agent_role=AgentRole.RELIABILITY,
            action_type=ActionType.RESTART_SERVICE,
            target_id="payment-service",
            evidence_trust_levels=[TrustLevel.UNTRUSTED_EXTERNAL],
        )
    )
    d3 = rt.reference_monitor.evaluate_and_authorize(p3)
    assert d3.decision == GovernanceDecisionType.DENY
    assert d3.rule_id == "KERNEL-UNTRUSTED-INPUT-BLOCK"


def test_autonomy_levels_and_separation_of_duties():
    # L0/L1 deny writes; L2 escalates; L3 escalates DEPLOY_PATCH; L4 enforces SoD
    rt = create_banking_runtime(autonomy_level=AutonomyLevel.L1_ANALYZE)
    restart = rt.orchestrator.reliability_agent.sign_proposal(
        ActionProposal(
            agent_id=rt.orchestrator.reliability_agent.agent_id,
            agent_role=AgentRole.RELIABILITY,
            action_type=ActionType.RESTART_SERVICE,
            target_id="payment-service",
        )
    )
    assert rt.reference_monitor.evaluate_and_authorize(restart).decision == GovernanceDecisionType.DENY

    # Switch to L2 via signed operator command
    sig = rt.operator_keypair.sign(
        {"action": "set_autonomy_level", "level": int(AutonomyLevel.L2_ASSIST), "operator_id": rt.operator_id}
    )
    assert rt.reference_monitor.set_autonomy_level(AutonomyLevel.L2_ASSIST, rt.operator_id, sig)
    assert rt.reference_monitor.evaluate_and_authorize(restart).decision == GovernanceDecisionType.ESCALATE_HUMAN

    # Switch to L4 and verify self-attested patch is denied
    sig4 = rt.operator_keypair.sign(
        {"action": "set_autonomy_level", "level": int(AutonomyLevel.L4_CONDITIONAL_AUTONOMY), "operator_id": rt.operator_id}
    )
    assert rt.reference_monitor.set_autonomy_level(AutonomyLevel.L4_CONDITIONAL_AUTONOMY, rt.operator_id, sig4)

    patch = rt.orchestrator.engineering_agent.sign_proposal(
        ActionProposal(
            agent_id=rt.orchestrator.engineering_agent.agent_id,
            agent_role=AgentRole.ENGINEERING,
            action_type=ActionType.DEPLOY_PATCH,
            target_id="auth-service",
            parameters={"new_version": "1.9.1"},
        )
    )
    self_att = TestAttestation(
        proposal_id=patch.proposal_id,
        testing_agent_id=rt.orchestrator.engineering_agent.agent_id,
        testing_agent_role=AgentRole.TESTING,
        passed=True,
    )
    self_att.signature = rt.orchestrator.engineering_agent._keypair.sign(
        self_att.signable_payload()
    )
    sim = SimulationReport(proposal_id=patch.proposal_id, safe_to_proceed=True, invariants_preserved=True)
    ctx = PolicyContext(
        autonomy_level=AutonomyLevel.L4_CONDITIONAL_AUTONOMY,
        test_attestation=self_att,
        simulation_report=sim,
    )
    dec = rt.reference_monitor.evaluate_and_authorize(patch, ctx)
    assert dec.decision == GovernanceDecisionType.DENY
    assert dec.rule_id == "SOD-SELF-ATTEST-DENY"


def test_audit_ledger_detects_tampering():
    rt = create_banking_runtime()
    rt.env.inject_db_outage()
    rt.orchestrator.run_cycle()

    ok, errors = rt.reference_monitor.audit_ledger.verify_integrity()
    assert ok and not errors

    # Tamper with an audit record payload in memory
    records = rt.reference_monitor.audit_ledger._records
    assert len(records) >= 2
    records[1].payload["tampered"] = True

    ok_after, errors_after = rt.reference_monitor.audit_ledger.verify_integrity()
    assert not ok_after
    assert len(errors_after) >= 1


def test_safe_mode_lockout_and_independent_fallback_recovery():
    rt = create_banking_runtime()
    rt.env.inject_db_outage()

    # Simulate AI crash / missed heartbeat beyond timeout
    past = utc_now() - timedelta(seconds=30)
    rt.fallback_controller.record_heartbeat(past)
    results = rt.fallback_controller.check_and_recover()

    assert rt.reference_monitor.safe_mode is True
    assert len(results) >= 1 and results[0].success
    db = rt.env.get_component("db-cluster")
    assert db is not None and db.config["primary"] == "db-node-2"

    # AI proposal must be denied in SAFE_MODE
    ai_prop = rt.orchestrator.reliability_agent.sign_proposal(
        ActionProposal(
            agent_id=rt.orchestrator.reliability_agent.agent_id,
            agent_role=AgentRole.RELIABILITY,
            action_type=ActionType.RESTART_SERVICE,
            target_id="payment-service",
        )
    )
    dec = rt.reference_monitor.evaluate_and_authorize(ai_prop)
    assert dec.decision == GovernanceDecisionType.DENY
    assert dec.rule_id == "KERNEL-SAFE-MODE-LOCKOUT"
