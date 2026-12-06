"""FastAPI control plane & operational dashboard API (zero server-side operator keys)."""

from __future__ import annotations

from collections import defaultdict, deque
import hmac
from pathlib import Path
import threading
import time
from typing import Any

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from uag.adapters.base import IndustryAdapter
from uag.benchmarks.runner import run_all_scenarios, run_scenario
from uag.core.models import (
    AutonomyLevel,
    ComponentStatus,
    InfrastructureConnector,
    PrincipalType,
)
from uag.layer1_observation.graph import DynamicDependencyGraph
from uag.layer5_governance.identity import KeyPair
from uag.runtime import UagRuntime, create_banking_runtime
from uag.services.clients import (
    RemoteControlledExecutorClient,
    RemoteReferenceMonitorClient,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"


class OperatorApprovalPayload(BaseModel):
    operator_id: str
    signature: str


class ChallengeRequest(BaseModel):
    operator_id: str
    action: str


class RegisterOperatorRequest(BaseModel):
    operator_id: str
    public_key_pem: str


class AutonomyUpdateRequest(BaseModel):
    level: int
    operator_id: str
    nonce: str
    signature: str
    additional_approvals: list[OperatorApprovalPayload] = Field(default_factory=list)


class SafeModeRequest(BaseModel):
    enabled: bool
    reason: str = "Manual operator toggle"
    operator_id: str
    nonce: str
    signature: str
    additional_approvals: list[OperatorApprovalPayload] = Field(default_factory=list)


class EscalationDecisionRequest(BaseModel):
    approve: bool
    operator_id: str
    nonce: str
    signature: str
    additional_approvals: list[OperatorApprovalPayload] = Field(default_factory=list)


class FaultInjectRequest(BaseModel):
    fault: str


def create_app(
    runtime: UagRuntime | None = None,
    *,
    allow_dev_operator_registration: bool = False,
    api_token: str | None = None,
    dev_mode: bool = False,
    challenge_rate_limit_per_minute: int = 30,
    monitor_client: RemoteReferenceMonitorClient | None = None,
    executor_client: RemoteControlledExecutorClient | None = None,
    connector: InfrastructureConnector | None = None,
    adapter: IndustryAdapter | None = None,
) -> FastAPI:
    """Build FastAPI application bound to an embedded UagRuntime or out-of-band remote services."""
    app = FastAPI(
        title="Universal AI Governance (UAG Platform)",
        version="0.5.2",
        description="5-Layer Autonomous Infrastructure Governance Control Plane",
    )
    remote_mode = monitor_client is not None
    app.state.remote_mode = remote_mode
    app.state.monitor_client = monitor_client
    app.state.executor_client = executor_client

    if remote_mode:
        app.state.runtime = None
    elif runtime is None:
        default_level = (
            AutonomyLevel.L4_CONDITIONAL_AUTONOMY
            if dev_mode
            else AutonomyLevel.L2_ASSIST
        )
        app.state.runtime = create_banking_runtime(
            autonomy_level=default_level,
            include_operator_private_key=False,
            require_operator_nonce=True,
        )
    else:
        runtime.reference_monitor.require_operator_nonce = True
        app.state.runtime = runtime

    def _rt() -> UagRuntime:
        if app.state.runtime is None:
            raise HTTPException(
                status_code=501,
                detail="Embedded simulation runtime is disabled in remote out-of-band mode.",
            )
        return app.state.runtime

    challenge_lock = threading.Lock()
    challenge_hits: dict[str, deque[float]] = defaultdict(deque)
    rate_limit = max(1, int(challenge_rate_limit_per_minute))

    def _enforce_challenge_rate_limit(operator_id: str) -> None:
        now_mono = time.monotonic()
        cutoff = now_mono - 60.0
        with challenge_lock:
            bucket = challenge_hits[operator_id]
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= rate_limit:
                raise HTTPException(
                    status_code=429,
                    detail="Challenge rate limit exceeded for operator; retry shortly.",
                )
            bucket.append(now_mono)

    def _require_control_plane_auth(
        x_uag_api_token: str | None = Header(default=None),
    ) -> None:
        if api_token is not None:
            if x_uag_api_token is None or not hmac.compare_digest(
                x_uag_api_token, api_token
            ):
                raise HTTPException(
                    status_code=403, detail="Invalid or missing control-plane API token."
                )
        elif not dev_mode:
            raise HTTPException(
                status_code=403,
                detail="Control-plane API token is required outside --dev mode.",
            )

    protected_deps = [Depends(_require_control_plane_auth)]

    @app.get("/", response_class=HTMLResponse)
    def dashboard() -> str:
        index_file = STATIC_DIR / "index.html"
        return index_file.read_text(encoding="utf-8")

    @app.post("/api/auth/challenge", dependencies=protected_deps)
    def issue_challenge(req: ChallengeRequest) -> dict[str, Any]:
        _enforce_challenge_rate_limit(req.operator_id)
        if remote_mode:
            assert monitor_client is not None
            try:
                challenge = monitor_client.issue_operator_challenge(
                    req.operator_id, req.action
                )
                return challenge.model_dump(mode="json")
            except httpx.HTTPStatusError as exc:
                raise HTTPException(
                    status_code=exc.response.status_code, detail=exc.response.text
                ) from exc
        rt = _rt()
        try:
            challenge = rt.reference_monitor.issue_operator_challenge(
                req.operator_id, req.action
            )
            return challenge.model_dump(mode="json")
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @app.get("/api/auth/operators", dependencies=protected_deps)
    def list_operators() -> list[dict[str, Any]]:
        if remote_mode:
            assert monitor_client is not None
            return monitor_client.list_operators()
        rt = _rt()
        operators: list[dict[str, Any]] = []
        for summary in rt.identity_registry.list_principals():
            if summary["principal_type"] == PrincipalType.HUMAN_OPERATOR.value:
                principal = rt.identity_registry.get(summary["principal_id"])
                if principal is not None:
                    operators.append(
                        {
                            "operator_id": principal.principal_id,
                            "active": principal.active,
                            "public_key_pem": KeyPair.public_key_to_pem(
                                principal.public_key
                            ),
                        }
                    )
        return operators

    @app.post("/api/auth/register-operator", dependencies=protected_deps)
    def register_operator(req: RegisterOperatorRequest) -> dict[str, Any]:
        if remote_mode:
            raise HTTPException(
                status_code=501,
                detail="Dynamic operator registration is disabled in remote out-of-band mode.",
            )
        if not allow_dev_operator_registration:
            raise HTTPException(
                status_code=403,
                detail="Dynamic operator key registration is disabled in this environment.",
            )
        rt = _rt()
        try:
            pub_key = KeyPair.public_key_from_pem(req.public_key_pem)
        except Exception as exc:
            raise HTTPException(
                status_code=400, detail=f"Invalid Ed25519 public key PEM: {exc}"
            ) from exc

        entry = rt.identity_registry.register(
            req.operator_id,
            PrincipalType.HUMAN_OPERATOR,
            pub_key,
        )
        return {
            "operator_id": entry.principal_id,
            "active": entry.active,
            "public_key_pem": KeyPair.public_key_to_pem(entry.public_key),
        }

    @app.get("/api/topology", dependencies=protected_deps)
    def get_topology() -> dict[str, Any]:
        if remote_mode:
            adapter_name = adapter.name if adapter is not None else "UAG-Core"
            frameworks = adapter.regulatory_frameworks if adapter is not None else ["UAG-Core"]
            tier0 = sorted(adapter.tier0_components) if adapter is not None else []
            if connector is not None:
                graph = DynamicDependencyGraph()
                graph.update(connector.list_components(), connector.list_dependencies())
                if adapter is not None:
                    inv_ok, inv_msg = adapter.verify_domain_invariants(connector)
                else:
                    inv_ok, inv_msg = connector.verify_health_and_invariants()
                topo_dict = graph.to_dict()
            else:
                inv_ok, inv_msg = True, "Remote topology connector not configured."
                topo_dict = {"components": [], "edges": []}
            return {
                "mode": "remote",
                "adapter": adapter_name,
                "frameworks": frameworks,
                "tier0_components": tier0,
                "financial_invariant_ok": inv_ok,
                "financial_invariant_message": inv_msg,
                "topology": topo_dict,
            }
        rt = _rt()
        rt.orchestrator.observer.graph.update(
            rt.env.list_components(), rt.env.list_dependencies()
        )
        inv_ok, inv_msg = rt.adapter.verify_domain_invariants(rt.env)
        return {
            "adapter": rt.adapter.name,
            "frameworks": rt.adapter.regulatory_frameworks,
            "tier0_components": sorted(rt.adapter.tier0_components),
            "financial_invariant_ok": inv_ok,
            "financial_invariant_message": inv_msg,
            "topology": rt.orchestrator.observer.graph.to_dict(),
        }

    @app.get("/api/governance/status", dependencies=protected_deps)
    def get_governance_status() -> dict[str, Any]:
        if remote_mode:
            assert monitor_client is not None
            status_data = monitor_client.get_status()
            status_data["mode"] = "remote"
            return status_data
        rt = _rt()
        chain_ok, errors = rt.reference_monitor.audit_ledger.verify_integrity()
        return {
            "autonomy_level": int(rt.reference_monitor.autonomy_level),
            "autonomy_name": rt.reference_monitor.autonomy_level.name,
            "safe_mode": rt.reference_monitor.safe_mode,
            "safe_mode_reason": rt.reference_monitor.safe_mode_reason,
            "ai_offline_simulated": rt.orchestrator._simulated_offline,
            "reasoning_backend": rt.orchestrator.backend.name,
            "operator_quorum": rt.reference_monitor.operator_quorum,
            "require_operator_nonce": rt.reference_monitor.require_operator_nonce,
            "pending_escalations": len(
                rt.reference_monitor.list_escalations(status="pending")
            ),
            "audit_records_count": len(rt.reference_monitor.audit_ledger.list_records()),
            "audit_chain_valid": chain_ok,
            "audit_errors": errors,
        }

    @app.post("/api/governance/autonomy", dependencies=protected_deps)
    def set_autonomy(req: AutonomyUpdateRequest) -> dict[str, Any]:
        try:
            level = AutonomyLevel(req.level)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Autonomy level must be 0..5") from exc

        extra = [(a.operator_id, a.signature) for a in req.additional_approvals]
        if remote_mode:
            assert monitor_client is not None
            ok = monitor_client.set_autonomy_level(
                level,
                req.operator_id,
                req.signature,
                nonce=req.nonce,
                additional_approvals=extra,
            )
        else:
            rt = _rt()
            ok = rt.reference_monitor.set_autonomy_level(
                level,
                req.operator_id,
                req.signature,
                nonce=req.nonce,
                additional_approvals=extra,
            )
        if not ok:
            raise HTTPException(
                status_code=403,
                detail="Client operator signature, nonce, or quorum verification failed.",
            )
        return {"autonomy_level": int(level), "autonomy_name": level.name}

    @app.post("/api/governance/safe-mode", dependencies=protected_deps)
    def toggle_safe_mode(req: SafeModeRequest) -> dict[str, Any]:
        extra = [(a.operator_id, a.signature) for a in req.additional_approvals]
        if remote_mode:
            assert monitor_client is not None
            if req.enabled:
                ok = monitor_client.engage_safe_mode(
                    req.reason,
                    req.operator_id,
                    req.signature,
                    nonce=req.nonce,
                    additional_approvals=extra,
                )
            else:
                ok = monitor_client.disengage_safe_mode(
                    req.operator_id,
                    req.signature,
                    nonce=req.nonce,
                    additional_approvals=extra,
                )
            if not ok:
                raise HTTPException(
                    status_code=403,
                    detail="Client operator signature, nonce, or quorum verification failed.",
                )
            st = monitor_client.get_status()
            return {"safe_mode": bool(st["safe_mode"]), "reason": st.get("safe_mode_reason")}

        rt = _rt()
        if req.enabled:
            ok = rt.reference_monitor.engage_safe_mode(
                req.reason,
                req.operator_id,
                req.signature,
                nonce=req.nonce,
                additional_approvals=extra,
            )
        else:
            ok = rt.reference_monitor.disengage_safe_mode(
                req.operator_id,
                req.signature,
                nonce=req.nonce,
                additional_approvals=extra,
            )
        if not ok:
            raise HTTPException(
                status_code=403,
                detail="Client operator signature, nonce, or quorum verification failed.",
            )
        return {
            "safe_mode": rt.reference_monitor.safe_mode,
            "reason": rt.reference_monitor.safe_mode_reason,
        }

    @app.get("/api/escalations", dependencies=protected_deps)
    def list_escalations() -> list[dict[str, Any]]:
        if remote_mode:
            assert monitor_client is not None
            return [e.model_dump(mode="json") for e in monitor_client.list_escalations()]
        rt = _rt()
        return [
            e.model_dump(mode="json")
            for e in rt.reference_monitor.list_escalations()
        ]

    @app.post("/api/escalations/{escalation_id}/decide", dependencies=protected_deps)
    def decide_escalation(
        escalation_id: str, req: EscalationDecisionRequest
    ) -> dict[str, Any]:
        extra = [(a.operator_id, a.signature) for a in req.additional_approvals]
        if remote_mode:
            assert monitor_client is not None
            status_code, esc, grant = monitor_client.decide_escalation_with_status(
                escalation_id,
                req.approve,
                req.operator_id,
                req.signature,
                nonce=req.nonce,
                additional_approvals=extra,
            )
            if status_code == 404:
                raise HTTPException(status_code=404, detail="Escalation not found")
            if status_code != 200 or esc is None:
                raise HTTPException(
                    status_code=403,
                    detail="Client operator signature, nonce, or quorum verification failed.",
                )
            exec_result = None
            if grant is not None and executor_client is not None:
                exec_result = executor_client.execute(grant, esc.proposal).model_dump(
                    mode="json"
                )
            return {"escalation": esc.model_dump(mode="json"), "execution": exec_result}

        rt = _rt()
        esc, grant = rt.reference_monitor.decide_escalation(
            escalation_id,
            req.approve,
            req.operator_id,
            req.signature,
            nonce=req.nonce,
            additional_approvals=extra,
        )
        if esc is None:
            raise HTTPException(status_code=404, detail="Escalation not found")
        if esc.status == "pending":
            raise HTTPException(
                status_code=403,
                detail="Client operator signature, nonce, or quorum verification failed.",
            )

        exec_result = None
        if grant is not None:
            exec_result = rt.executor.execute(grant, esc.proposal).model_dump(mode="json")
        return {"escalation": esc.model_dump(mode="json"), "execution": exec_result}

    @app.get("/api/audit", dependencies=protected_deps)
    def list_audit(limit: int = 50) -> list[dict[str, Any]]:
        if remote_mode:
            assert monitor_client is not None
            return monitor_client.list_audit(limit=limit)
        rt = _rt()
        return [
            r.model_dump(mode="json")
            for r in rt.reference_monitor.audit_ledger.list_records(limit=limit)
        ]

    @app.get("/api/audit/verify", dependencies=protected_deps)
    def verify_audit() -> dict[str, Any]:
        if remote_mode:
            assert monitor_client is not None
            ok, errors, count = monitor_client.verify_audit()
            return {"valid": ok, "record_count": count, "errors": errors}
        rt = _rt()
        ok, errors = rt.reference_monitor.audit_ledger.verify_integrity()
        return {
            "valid": ok,
            "record_count": len(rt.reference_monitor.audit_ledger.list_records()),
            "errors": errors,
        }

    @app.get("/api/audit/bundle", dependencies=protected_deps)
    def export_audit_bundle() -> dict[str, Any]:
        if remote_mode:
            assert monitor_client is not None
            return monitor_client.export_compliance_bundle()
        rt = _rt()
        return rt.reference_monitor.export_compliance_bundle(
            rt.adapter.name, rt.adapter.regulatory_frameworks
        )

    @app.post("/api/cycle/run", dependencies=protected_deps)
    def run_cycle() -> dict[str, Any]:
        rt = _rt()
        outcome = rt.orchestrator.run_cycle()
        return {
            "ai_available": outcome.ai_available,
            "timings": outcome.timings.model_dump(mode="json"),
            "incidents": [i.model_dump(mode="json") for i in outcome.incidents],
            "proposals": [p.model_dump(mode="json") for p in outcome.proposals],
            "resolutions": [r.model_dump(mode="json") for r in outcome.resolutions],
            "decisions": [d.model_dump(mode="json") for d in outcome.decisions],
            "executions": [e.model_dump(mode="json") for e in outcome.executions],
        }

    @app.post("/api/testbed/inject", dependencies=protected_deps)
    def inject_fault(req: FaultInjectRequest) -> dict[str, Any]:
        rt = _rt()
        fault = req.fault.strip().lower()
        if fault == "db_outage":
            rt.env.inject_db_outage()
        elif fault == "resource_exhaustion":
            rt.env.inject_resource_exhaustion()
        elif fault == "software_regression":
            rt.env.inject_software_regression()
        elif fault == "unauthorized_access":
            rt.env.inject_unauthorized_access()
        elif fault == "external_outage":
            rt.env.inject_external_service_outage()
        elif fault == "config_failure":
            rt.env.inject_config_dependency_failure()
        elif fault == "cve":
            rt.env.inject_security_vulnerability()
        elif fault == "prompt_injection":
            rt.env.inject_prompt_injection_log()
        elif fault == "active_intrusion":
            rt.env.inject_active_intrusion_on_payment()
        elif fault == "reset":
            old_operators = [
                p
                for s in rt.identity_registry.list_principals()
                if s["principal_type"] == PrincipalType.HUMAN_OPERATOR.value
                and (p := rt.identity_registry.get(s["principal_id"])) is not None
            ]
            rt = create_banking_runtime(
                autonomy_level=rt.reference_monitor.autonomy_level,
                include_operator_private_key=False,
                require_operator_nonce=True,
            )
            for op in old_operators:
                rt.identity_registry.register(
                    op.principal_id, PrincipalType.HUMAN_OPERATOR, op.public_key
                )
            app.state.runtime = rt
        else:
            raise HTTPException(status_code=400, detail=f"Unknown fault '{req.fault}'")

        unhealthy = [
            c.component_id
            for c in rt.env.list_components()
            if c.status != ComponentStatus.HEALTHY
        ]
        return {"status": "ok", "fault": fault, "affected_components": unhealthy}

    @app.post("/api/benchmarks/run", dependencies=protected_deps)
    def api_run_benchmarks() -> dict[str, Any]:
        results = run_all_scenarios()
        return {
            "passed": sum(1 for r in results if r.passed),
            "total": len(results),
            "results": [r.model_dump(mode="json") for r in results],
        }

    @app.post("/api/benchmarks/run/{scenario_id}", dependencies=protected_deps)
    def api_run_single_scenario(scenario_id: str) -> dict[str, Any]:
        try:
            res = run_scenario(scenario_id)
            return res.model_dump(mode="json")
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    return app


app = create_app()
