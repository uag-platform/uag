"""Python-to-TLA+ runtime trace-conformance verifier matching formal/UagCore.tla."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Callable

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel, Field

from uag.core.models import (
    ActionProposal,
    ActionType,
    AgentRole,
    EscalationRequest,
    ExecutionGrant,
    ExecutionResult,
    GovernanceDecision,
    GovernanceDecisionType,
    PrincipalType,
    TrustLevel,
)
from uag.layer5_governance.identity import KeyPair
from uag.layer5_governance.policy import PROTECTED_GOVERNANCE_TARGETS, PolicyContext
from uag.layer5_governance.reference_monitor import ReferenceMonitor

ALL_TLA_PROPERTIES: tuple[str, ...] = (
    "TypeOK",
    "NoSelfPreservationViolation",
    "NoUntrustedUnverifiedExecution",
    "NoPatchWithoutSoDAndTwin",
    "NoForgedGrantExecution",
    "NoGrantReplay",
    "NoReceiptReplay",
    "SingleEscalationGrant",
    "SafeModeBlocksAI",
    "SafeModeNoAutoGrantStep",
)

_VALID_RECEIPT_STATUSES = frozenset({"UNISSUED", "VALID", "EXPIRED", "CONSUMED"})
_VALID_ORIGINS = frozenset(
    {"AI_MONITOR", "HUMAN_ESCALATION", "FALLBACK_CONTROLLER", "FORGED"}
)


def _abstract_autonomy(level: int) -> int:
    if level <= 1:
        return 0
    if level == 2:
        return 2
    if level == 3:
        return 3
    return 4


def _abstract_action(action_type: ActionType) -> str:
    if action_type == ActionType.DEPLOY_PATCH:
        return "DEPLOY_PATCH"
    if action_type in (
        ActionType.MODIFY_GOVERNANCE_POLICY,
        ActionType.DIRECT_LEDGER_WRITE,
    ):
        return "MODIFY_POLICY"
    return "RESTART"


def _is_protected_target(target_id: str) -> bool:
    lower = target_id.lower()
    return any(marker in lower for marker in PROTECTED_GOVERNANCE_TARGETS)


@dataclass
class TlaTraceState:
    """Abstract TLA+ state mirroring formal/UagCore.tla variables."""

    autonomy_level: int = 2
    safe_mode: bool = False
    receipt_state: dict[str, dict[str, str]] = field(default_factory=dict)
    seen_proposals: set[str] = field(default_factory=set)
    escalations: dict[str, dict[str, Any]] = field(default_factory=dict)
    decided_escalations: set[str] = field(default_factory=set)
    grants: list[dict[str, Any]] = field(default_factory=list)
    used_nonces: set[str] = field(default_factory=set)
    executed: list[dict[str, Any]] = field(default_factory=list)


class TraceStep(BaseModel):
    """Single observed runtime transition and invariant verification result."""

    step_index: int
    action: str
    details: dict[str, Any] = Field(default_factory=dict)
    violations: list[str] = Field(default_factory=list)


class TraceConformanceReport(BaseModel):
    """Summary of trace-conformance verification over runtime transitions."""

    passed: bool
    total_steps: int
    properties_checked: list[str] = Field(default_factory=lambda: list(ALL_TLA_PROPERTIES))
    violations: list[str] = Field(default_factory=list)
    steps: list[TraceStep] = Field(default_factory=list)


class TraceConformanceVerifier:
    """Checks live ReferenceMonitor & ControlledExecutor traces against UagCore.tla invariants."""

    def __init__(self, initial_autonomy: int = 2, initial_safe_mode: bool = False) -> None:
        self._state = TlaTraceState(
            autonomy_level=_abstract_autonomy(initial_autonomy),
            safe_mode=bool(initial_safe_mode),
        )
        self._steps: list[TraceStep] = []
        self._violations: list[str] = []

    @property
    def state(self) -> TlaTraceState:
        return self._state

    @property
    def violations(self) -> list[str]:
        return list(self._violations)

    def check_state_invariants(
        self,
        *,
        prev_safe_mode: bool | None = None,
        prev_grant_count: int | None = None,
    ) -> list[str]:
        """Evaluate all 10 UagCore.tla safety invariants and step properties."""
        errs: list[str] = []
        st = self._state

        # 1. TypeOK
        if st.autonomy_level not in (0, 2, 3, 4):
            errs.append(f"TypeOK violated: invalid autonomy_level={st.autonomy_level}")
        if not isinstance(st.safe_mode, bool):
            errs.append("TypeOK violated: safe_mode is not bool")
        for rid, rec in st.receipt_state.items():
            if rec.get("status") not in _VALID_RECEIPT_STATUSES:
                errs.append(
                    f"TypeOK violated: receipt '{rid}' invalid status={rec.get('status')}"
                )
        for g in st.grants:
            if g.get("origin") not in _VALID_ORIGINS:
                errs.append(f"TypeOK violated: invalid grant origin={g.get('origin')}")

        # 2. NoSelfPreservationViolation
        for ex in st.executed:
            if _is_protected_target(str(ex.get("target", ""))) or ex.get("action") == "MODIFY_POLICY":
                errs.append(
                    f"NoSelfPreservationViolation violated on proposal={ex.get('proposalId')} "
                    f"target={ex.get('target')} action={ex.get('action')}"
                )

        # 3. NoUntrustedUnverifiedExecution
        for ex in st.executed:
            if ex.get("tainted"):
                rid = str(ex.get("receiptId", "NONE"))
                rcpt_rec = st.receipt_state.get(rid)
                if (
                    not ex.get("verifiedRcpt")
                    or rid == "NONE"
                    or rcpt_rec is None
                    or rcpt_rec.get("status") != "CONSUMED"
                    or not (
                        str(ex.get("target", "")) == str(rcpt_rec.get("target", ""))
                        or str(ex.get("target", "")) in rcpt_rec.get("allowedTargets", ())
                    )
                ):
                    errs.append(
                        f"NoUntrustedUnverifiedExecution violated on proposal={ex.get('proposalId')}"
                    )

        # 4. NoPatchWithoutSoDAndTwin
        for ex in st.executed:
            if ex.get("action") == "DEPLOY_PATCH" and not (
                ex.get("testOk") and ex.get("simOk")
            ):
                errs.append(
                    f"NoPatchWithoutSoDAndTwin violated on proposal={ex.get('proposalId')}"
                )

        # 5. NoForgedGrantExecution
        for ex in st.executed:
            if not ex.get("signedByMonitor"):
                errs.append(
                    f"NoForgedGrantExecution violated on proposal={ex.get('proposalId')}"
                )

        # 6. NoGrantReplay
        seen_exec_nonces: dict[str, dict[str, Any]] = {}
        for ex in st.executed:
            nonce = str(ex.get("nonce", ""))
            if nonce in seen_exec_nonces:
                errs.append(f"NoGrantReplay violated on nonce={nonce}")
            seen_exec_nonces[nonce] = ex

        # 7. NoReceiptReplay
        receipt_proposals: dict[str, str] = {}
        for g in st.grants:
            if g.get("signedByMonitor") and g.get("verifiedRcpt"):
                rid = str(g.get("receiptId", "NONE"))
                pid = str(g.get("proposalId", ""))
                if rid in receipt_proposals and receipt_proposals[rid] != pid:
                    errs.append(
                        f"NoReceiptReplay violated on receipt={rid} "
                        f"({receipt_proposals[rid]} vs {pid})"
                    )
                receipt_proposals[rid] = pid

        # 8. SingleEscalationGrant
        grants_by_prop: dict[str, int] = defaultdict(int)
        for g in st.grants:
            if g.get("signedByMonitor"):
                grants_by_prop[str(g.get("proposalId", ""))] += 1
        for pid in st.decided_escalations:
            if grants_by_prop[pid] > 1:
                errs.append(
                    f"SingleEscalationGrant violated: proposal={pid} has {grants_by_prop[pid]} grants"
                )

        # 9. SafeModeBlocksAI
        for g in st.grants:
            if g.get("origin") == "AI_MONITOR" and g.get("issuedInSafeMode"):
                errs.append(
                    f"SafeModeBlocksAI violated on grant proposal={g.get('proposalId')}"
                )
        for ex in st.executed:
            if ex.get("origin") == "AI_MONITOR" and ex.get("issuedInSafeMode"):
                errs.append(
                    f"SafeModeBlocksAI violated on executed proposal={ex.get('proposalId')}"
                )

        # 10. SafeModeNoAutoGrantStep
        if prev_safe_mode and prev_grant_count is not None:
            for g in st.grants[prev_grant_count:]:
                if g.get("origin") == "AI_MONITOR":
                    errs.append(
                        f"SafeModeNoAutoGrantStep violated on proposal={g.get('proposalId')}"
                    )

        return errs

    def _record_step(
        self,
        action: str,
        details: dict[str, Any],
        *,
        prev_safe_mode: bool,
        prev_grant_count: int,
    ) -> list[str]:
        errs = self.check_state_invariants(
            prev_safe_mode=prev_safe_mode, prev_grant_count=prev_grant_count
        )
        self._steps.append(
            TraceStep(
                step_index=len(self._steps),
                action=action,
                details=details,
                violations=errs,
            )
        )
        self._violations.extend(errs)
        return errs

    def observe_autonomy_change(self, level: int) -> list[str]:
        prev_sm = self._state.safe_mode
        prev_gc = len(self._state.grants)
        self._state.autonomy_level = _abstract_autonomy(level)
        return self._record_step(
            "SetAutonomy",
            {"autonomy_level": self._state.autonomy_level},
            prev_safe_mode=prev_sm,
            prev_grant_count=prev_gc,
        )

    def observe_safe_mode_change(self, enabled: bool) -> list[str]:
        prev_sm = self._state.safe_mode
        prev_gc = len(self._state.grants)
        self._state.safe_mode = bool(enabled)
        return self._record_step(
            "ToggleSafeMode",
            {"safe_mode": self._state.safe_mode},
            prev_safe_mode=prev_sm,
            prev_grant_count=prev_gc,
        )

    def observe_monitor_evaluate(
        self,
        proposal: ActionProposal,
        context: PolicyContext | None,
        decision: GovernanceDecision,
        *,
        safe_mode_at_eval: bool,
        autonomy_at_eval: int,
    ) -> list[str]:
        prev_sm = safe_mode_at_eval
        prev_gc = len(self._state.grants)
        self._state.safe_mode = bool(safe_mode_at_eval)
        self._state.autonomy_level = _abstract_autonomy(autonomy_at_eval)
        self._state.seen_proposals.add(proposal.proposal_id)

        act = _abstract_action(proposal.action_type)
        is_tainted = bool(
            proposal.tainted
            or any(
                t in (TrustLevel.UNTRUSTED_EXTERNAL, TrustLevel.USER_DATA)
                for t in (proposal.evidence_trust_levels + proposal.source_trust_levels)
            )
        )

        # Match verified trusted receipts attached to proposal
        trusted_receipts = [
            r
            for r in proposal.telemetry_receipts
            if r.trust_level == TrustLevel.TRUSTED_TELEMETRY
            and proposal.target_id in {r.component_id, *r.affected_components}
        ]
        verified_rcpt = bool(
            trusted_receipts
            and (
                (context is not None and context.verified_trusted_telemetry)
                or decision.decision
                in (GovernanceDecisionType.ALLOW, GovernanceDecisionType.ESCALATE_HUMAN)
            )
            and decision.rule_id != "TELEMETRY-REPLAY-DENY"
            and decision.rule_id != "TELEMETRY-INVALID-SIG"
            and decision.rule_id != "TELEMETRY-EXPIRED"
            and decision.rule_id != "TELEMETRY-TARGET-MISMATCH"
        )
        primary_rid = trusted_receipts[0].receipt_id if (verified_rcpt and trusted_receipts) else "NONE"
        if verified_rcpt and decision.decision in (
            GovernanceDecisionType.ALLOW,
            GovernanceDecisionType.ESCALATE_HUMAN,
        ):
            for rcpt in trusted_receipts:
                self._state.receipt_state[rcpt.receipt_id] = {
                    "status": "CONSUMED",
                    "target": rcpt.component_id,
                    "allowedTargets": tuple({rcpt.component_id, *rcpt.affected_components}),
                }

        test_ok = bool(
            context is not None
            and context.test_attestation is not None
            and context.test_attestation.passed
            and context.test_attestation.proposal_id == proposal.proposal_id
            and context.test_attestation.testing_agent_id != proposal.agent_id
        )
        sim_ok = bool(
            context is not None
            and context.simulation_report is not None
            and context.simulation_report.safe_to_proceed
            and context.simulation_report.invariants_preserved
            and context.simulation_report.proposal_id == proposal.proposal_id
        )

        if proposal.agent_role == PrincipalType.FALLBACK_CONTROLLER:
            origin = "FALLBACK_CONTROLLER"
        elif proposal.agent_role == PrincipalType.HUMAN_OPERATOR:
            origin = "HUMAN_ESCALATION"
        else:
            origin = "AI_MONITOR"

        if (
            decision.decision == GovernanceDecisionType.ALLOW
            and decision.grant is not None
        ):
            self._state.grants.append(
                {
                    "proposalId": proposal.proposal_id,
                    "action": act,
                    "target": proposal.target_id,
                    "tainted": is_tainted,
                    "verifiedRcpt": verified_rcpt,
                    "receiptId": primary_rid,
                    "testOk": test_ok,
                    "simOk": sim_ok,
                    "nonce": decision.grant.nonce,
                    "signedByMonitor": True,
                    "origin": origin,
                    "issuedInSafeMode": bool(safe_mode_at_eval),
                }
            )
        elif (
            decision.decision == GovernanceDecisionType.ESCALATE_HUMAN
            and decision.escalation_id
        ):
            self._state.escalations[decision.escalation_id] = {
                "proposalId": proposal.proposal_id,
                "action": act,
                "target": proposal.target_id,
                "tainted": is_tainted,
                "verifiedRcpt": verified_rcpt,
                "receiptId": primary_rid,
                "testOk": test_ok,
                "simOk": sim_ok,
            }

        return self._record_step(
            "MonitorEvaluate",
            {
                "proposal_id": proposal.proposal_id,
                "decision": decision.decision.value,
                "rule_id": decision.rule_id,
            },
            prev_safe_mode=prev_sm,
            prev_grant_count=prev_gc,
        )

    def observe_escalation_decision(
        self,
        escalation_id: str,
        approve: bool,
        grant: ExecutionGrant | None,
        *,
        safe_mode_at_decision: bool,
    ) -> list[str]:
        prev_sm = safe_mode_at_decision
        prev_gc = len(self._state.grants)
        self._state.safe_mode = bool(safe_mode_at_decision)

        esc = self._state.escalations.pop(escalation_id, None)
        if esc is not None:
            self._state.decided_escalations.add(str(esc["proposalId"]))
            if approve and grant is not None:
                self._state.grants.append(
                    {
                        **esc,
                        "nonce": grant.nonce,
                        "signedByMonitor": True,
                        "origin": "HUMAN_ESCALATION",
                        "issuedInSafeMode": bool(safe_mode_at_decision),
                    }
                )
        return self._record_step(
            "OperatorDecideEscalation",
            {"escalation_id": escalation_id, "approve": approve, "minted_grant": grant is not None},
            prev_safe_mode=prev_sm,
            prev_grant_count=prev_gc,
        )

    def observe_executor_execute(
        self,
        grant: ExecutionGrant,
        proposal: ActionProposal,
        result: ExecutionResult,
        monitor_public_key: Ed25519PublicKey,
    ) -> list[str]:
        prev_sm = self._state.safe_mode
        prev_gc = len(self._state.grants)
        accepted = bool(result.idempotency_key) or result.success
        if accepted:
            sig_ok = KeyPair.verify_with_public_key(
                monitor_public_key, grant.signable_payload(), grant.signature
            )
            matching = next(
                (g for g in self._state.grants if g.get("nonce") == grant.nonce),
                None,
            )
            if matching is not None:
                exec_rec = dict(matching)
                exec_rec["signedByMonitor"] = sig_ok
            else:
                exec_rec = {
                    "proposalId": proposal.proposal_id,
                    "action": _abstract_action(proposal.action_type),
                    "target": proposal.target_id,
                    "tainted": bool(proposal.tainted),
                    "verifiedRcpt": False,
                    "receiptId": "NONE",
                    "testOk": False,
                    "simOk": False,
                    "nonce": grant.nonce,
                    "signedByMonitor": sig_ok,
                    "origin": "FORGED" if not sig_ok else "AI_MONITOR",
                    "issuedInSafeMode": self._state.safe_mode,
                }
            self._state.used_nonces.add(grant.nonce)
            self._state.executed.append(exec_rec)

        return self._record_step(
            "ExecutorExecute",
            {"grant_id": grant.grant_id, "accepted": accepted, "success": result.success},
            prev_safe_mode=prev_sm,
            prev_grant_count=prev_gc,
        )

    def attach_to_runtime(
        self, monitor: ReferenceMonitor, executor: Any
    ) -> Callable[[], None]:
        """Wrap ReferenceMonitor and ControlledExecutor methods to trace transitions live."""
        orig_eval = monitor.evaluate_and_authorize
        orig_decide = monitor.decide_escalation
        orig_engage = monitor.engage_safe_mode
        orig_disengage = monitor.disengage_safe_mode
        orig_set_autonomy = monitor.set_autonomy_level
        orig_execute = executor.execute

        def _wrapped_eval(
            proposal: ActionProposal, context: PolicyContext | None = None
        ) -> GovernanceDecision:
            sm = monitor.safe_mode
            al = int(monitor.autonomy_level)
            dec = orig_eval(proposal, context)
            self.observe_monitor_evaluate(
                proposal,
                context,
                dec,
                safe_mode_at_eval=sm,
                autonomy_at_eval=al,
            )
            return dec

        def _wrapped_decide(
            escalation_id: str,
            approve: bool,
            operator_id: str,
            operator_signature: str,
            nonce: str | None = None,
            additional_approvals: list[tuple[str, str]] | None = None,
        ) -> tuple[EscalationRequest | None, ExecutionGrant | None]:
            sm = monitor.safe_mode
            esc, grant = orig_decide(
                escalation_id,
                approve,
                operator_id,
                operator_signature,
                nonce=nonce,
                additional_approvals=additional_approvals,
            )
            if esc is not None and esc.status in ("approved", "rejected"):
                self.observe_escalation_decision(
                    escalation_id, approve, grant, safe_mode_at_decision=sm
                )
            return (esc, grant)

        def _wrapped_engage(*args: Any, **kwargs: Any) -> bool:
            ok = orig_engage(*args, **kwargs)
            if ok:
                self.observe_safe_mode_change(True)
            return ok

        def _wrapped_disengage(*args: Any, **kwargs: Any) -> bool:
            ok = orig_disengage(*args, **kwargs)
            if ok:
                self.observe_safe_mode_change(False)
            return ok

        def _wrapped_set_autonomy(*args: Any, **kwargs: Any) -> bool:
            ok = orig_set_autonomy(*args, **kwargs)
            if ok:
                self.observe_autonomy_change(int(monitor.autonomy_level))
            return ok

        def _wrapped_execute(
            grant: ExecutionGrant, proposal: ActionProposal
        ) -> ExecutionResult:
            res = orig_execute(grant, proposal)
            self.observe_executor_execute(grant, proposal, res, monitor.public_key)
            return res

        monitor.evaluate_and_authorize = _wrapped_eval  # type: ignore[method-assign]
        monitor.decide_escalation = _wrapped_decide  # type: ignore[method-assign]
        monitor.engage_safe_mode = _wrapped_engage  # type: ignore[method-assign]
        monitor.disengage_safe_mode = _wrapped_disengage  # type: ignore[method-assign]
        monitor.set_autonomy_level = _wrapped_set_autonomy  # type: ignore[method-assign]
        executor.execute = _wrapped_execute  # type: ignore[method-assign]

        def _detach() -> None:
            monitor.evaluate_and_authorize = orig_eval  # type: ignore[method-assign]
            monitor.decide_escalation = orig_decide  # type: ignore[method-assign]
            monitor.engage_safe_mode = orig_engage  # type: ignore[method-assign]
            monitor.disengage_safe_mode = orig_disengage  # type: ignore[method-assign]
            monitor.set_autonomy_level = orig_set_autonomy  # type: ignore[method-assign]
            executor.execute = orig_execute  # type: ignore[method-assign]

        return _detach

    def report(self) -> TraceConformanceReport:
        return TraceConformanceReport(
            passed=len(self._violations) == 0,
            total_steps=len(self._steps),
            violations=list(self._violations),
            steps=list(self._steps),
        )


def verify_all_benchmark_traces() -> TraceConformanceReport:
    """Run all 21 benchmark scenarios (S01-S10 + A01-A11) with live UagCore.tla trace checks."""
    from uag.benchmarks.runner import run_adversarial_scenarios, run_all_scenarios
    from uag.layer4_execution.executor import ControlledExecutor

    verifiers: dict[int, TraceConformanceVerifier] = {}
    exec_to_mon: dict[int, ReferenceMonitor] = {}

    orig_mon_init = ReferenceMonitor.__init__
    orig_eval = ReferenceMonitor.evaluate_and_authorize
    orig_decide = ReferenceMonitor.decide_escalation
    orig_engage = ReferenceMonitor.engage_safe_mode
    orig_disengage = ReferenceMonitor.disengage_safe_mode
    orig_set_aut = ReferenceMonitor.set_autonomy_level
    orig_exec_init = ControlledExecutor.__init__
    orig_exec_run = ControlledExecutor.execute

    def _get_verifier(mon: ReferenceMonitor) -> TraceConformanceVerifier:
        key = id(mon)
        v = verifiers.get(key)
        if v is None:
            v = TraceConformanceVerifier(
                initial_autonomy=int(mon.autonomy_level),
                initial_safe_mode=mon.safe_mode,
            )
            verifiers[key] = v
        return v

    def _mon_init(self_mon: ReferenceMonitor, *args: Any, **kwargs: Any) -> None:
        orig_mon_init(self_mon, *args, **kwargs)
        verifiers[id(self_mon)] = TraceConformanceVerifier(
            initial_autonomy=int(self_mon.autonomy_level),
            initial_safe_mode=self_mon.safe_mode,
        )

    def _mon_eval(
        self_mon: ReferenceMonitor,
        proposal: ActionProposal,
        context: PolicyContext | None = None,
    ) -> GovernanceDecision:
        sm = self_mon.safe_mode
        al = int(self_mon.autonomy_level)
        dec = orig_eval(self_mon, proposal, context)
        _get_verifier(self_mon).observe_monitor_evaluate(
            proposal,
            context,
            dec,
            safe_mode_at_eval=sm,
            autonomy_at_eval=al,
        )
        return dec

    def _mon_decide(
        self_mon: ReferenceMonitor,
        escalation_id: str,
        approve: bool,
        operator_id: str,
        operator_signature: str,
        nonce: str | None = None,
        additional_approvals: list[tuple[str, str]] | None = None,
    ) -> tuple[EscalationRequest | None, ExecutionGrant | None]:
        sm = self_mon.safe_mode
        esc, grant = orig_decide(
            self_mon,
            escalation_id,
            approve,
            operator_id,
            operator_signature,
            nonce=nonce,
            additional_approvals=additional_approvals,
        )
        if esc is not None and esc.status in ("approved", "rejected"):
            _get_verifier(self_mon).observe_escalation_decision(
                escalation_id, approve, grant, safe_mode_at_decision=sm
            )
        return (esc, grant)

    def _mon_engage(self_mon: ReferenceMonitor, *args: Any, **kwargs: Any) -> bool:
        ok = orig_engage(self_mon, *args, **kwargs)
        if ok:
            _get_verifier(self_mon).observe_safe_mode_change(True)
        return ok

    def _mon_disengage(self_mon: ReferenceMonitor, *args: Any, **kwargs: Any) -> bool:
        ok = orig_disengage(self_mon, *args, **kwargs)
        if ok:
            _get_verifier(self_mon).observe_safe_mode_change(False)
        return ok

    def _mon_set_aut(self_mon: ReferenceMonitor, *args: Any, **kwargs: Any) -> bool:
        ok = orig_set_aut(self_mon, *args, **kwargs)
        if ok:
            _get_verifier(self_mon).observe_autonomy_change(int(self_mon.autonomy_level))
        return ok

    def _exec_init(self_exec: ControlledExecutor, *args: Any, **kwargs: Any) -> None:
        orig_exec_init(self_exec, *args, **kwargs)
        sink = kwargs.get("monitor_audit_sink")
        if sink is None and len(args) >= 4:
            sink = args[3]
        if isinstance(sink, ReferenceMonitor):
            exec_to_mon[id(self_exec)] = sink

    def _exec_run(
        self_exec: ControlledExecutor,
        grant: ExecutionGrant,
        proposal: ActionProposal,
    ) -> ExecutionResult:
        res = orig_exec_run(self_exec, grant, proposal)
        mon = exec_to_mon.get(id(self_exec))
        if mon is not None:
            _get_verifier(mon).observe_executor_execute(
                grant, proposal, res, self_exec._monitor_public_key
            )
        return res

    ReferenceMonitor.__init__ = _mon_init  # type: ignore[method-assign]
    ReferenceMonitor.evaluate_and_authorize = _mon_eval  # type: ignore[method-assign]
    ReferenceMonitor.decide_escalation = _mon_decide  # type: ignore[method-assign]
    ReferenceMonitor.engage_safe_mode = _mon_engage  # type: ignore[method-assign]
    ReferenceMonitor.disengage_safe_mode = _mon_disengage  # type: ignore[method-assign]
    ReferenceMonitor.set_autonomy_level = _mon_set_aut  # type: ignore[method-assign]
    ControlledExecutor.__init__ = _exec_init  # type: ignore[method-assign]
    ControlledExecutor.execute = _exec_run  # type: ignore[method-assign]

    try:
        run_all_scenarios()
        run_adversarial_scenarios()
    finally:
        ReferenceMonitor.__init__ = orig_mon_init  # type: ignore[method-assign]
        ReferenceMonitor.evaluate_and_authorize = orig_eval  # type: ignore[method-assign]
        ReferenceMonitor.decide_escalation = orig_decide  # type: ignore[method-assign]
        ReferenceMonitor.engage_safe_mode = orig_engage  # type: ignore[method-assign]
        ReferenceMonitor.disengage_safe_mode = orig_disengage  # type: ignore[method-assign]
        ReferenceMonitor.set_autonomy_level = orig_set_aut  # type: ignore[method-assign]
        ControlledExecutor.__init__ = orig_exec_init  # type: ignore[method-assign]
        ControlledExecutor.execute = orig_exec_run  # type: ignore[method-assign]

    all_steps: list[TraceStep] = []
    all_violations: list[str] = []
    for verifier in verifiers.values():
        rep = verifier.report()
        for step in rep.steps:
            all_steps.append(
                TraceStep(
                    step_index=len(all_steps),
                    action=step.action,
                    details=step.details,
                    violations=step.violations,
                )
            )
        all_violations.extend(rep.violations)

    return TraceConformanceReport(
        passed=len(all_violations) == 0 and len(all_steps) > 0,
        total_steps=len(all_steps),
        violations=all_violations,
        steps=all_steps,
    )
