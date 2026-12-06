"""Standalone out-of-band Layer 5 ReferenceMonitor FastAPI service."""

from __future__ import annotations

import hmac
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, Field

from uag.core.models import (
    ActionProposal,
    AutonomyLevel,
    ComplianceAttestation,
    PrincipalType,
    SimulationReport,
    TestAttestation,
)
from uag.layer5_governance.audit import TransparencyAnchor
from uag.layer5_governance.identity import KeyPair
from uag.layer5_governance.policy import PolicyContext
from uag.layer5_governance.reference_monitor import ReferenceMonitor
from uag.layer5_governance.spiffe import SpiffeTrustPolicy


class PolicyContextPayload(BaseModel):
    autonomy_level: int | None = None
    safe_mode: bool | None = None
    test_attestation: TestAttestation | None = None
    compliance_attestation: ComplianceAttestation | None = None
    simulation_report: SimulationReport | None = None
    corroborated_security_threat: bool = False
    conflict_escalation_required: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)


class EvaluateProposalRequest(BaseModel):
    proposal: ActionProposal
    context: PolicyContextPayload | None = None


class ChallengeRequest(BaseModel):
    operator_id: str
    action: str


class ApprovalSignature(BaseModel):
    operator_id: str
    signature: str


class AutonomyRequest(BaseModel):
    level: int
    operator_id: str
    signature: str
    nonce: str | None = None
    additional_approvals: list[ApprovalSignature] = Field(default_factory=list)


class SafeModeRequest(BaseModel):
    enabled: bool
    reason: str = "Manual operator toggle"
    operator_id: str
    signature: str
    nonce: str | None = None
    additional_approvals: list[ApprovalSignature] = Field(default_factory=list)


class EscalationDecisionRequest(BaseModel):
    approve: bool
    operator_id: str
    signature: str
    nonce: str | None = None
    additional_approvals: list[ApprovalSignature] = Field(default_factory=list)


class AuditOutcomeRequest(BaseModel):
    actor_id: str
    details: dict[str, Any] = Field(default_factory=dict)


def create_monitor_app(
    monitor: ReferenceMonitor,
    *,
    service_token: str | None = None,
    audit_service_token: str | None = None,
    adapter_name: str = "UAG-Core",
    frameworks: list[str] | None = None,
    transparency_anchor: TransparencyAnchor | None = None,
    spiffe_policy: SpiffeTrustPolicy | None = None,
    audit_spiffe_policy: SpiffeTrustPolicy | None = None,
) -> FastAPI:
    """Create a standalone Layer 5 ReferenceMonitor HTTP service."""
    app = FastAPI(
        title="UAG Layer 5 ReferenceMonitor Service",
        version="0.5.2",
        description="Out-of-band cryptographic policy enforcement and ExecutionGrant issuer.",
    )
    app.state.monitor = monitor
    active_frameworks = list(frameworks or ["UAG-Core"])
    effective_audit_token = (
        audit_service_token if audit_service_token is not None else service_token
    )
    effective_audit_spiffe = (
        audit_spiffe_policy if audit_spiffe_policy is not None else spiffe_policy
    )

    def _require_service_token(
        request: Request,
        x_uag_service_token: str | None = Header(default=None),
        x_forwarded_client_cert: str | None = Header(default=None),
        x_client_cert: str | None = Header(default=None),
    ) -> None:
        if service_token is not None:
            if x_uag_service_token is None or not hmac.compare_digest(
                x_uag_service_token, service_token
            ):
                raise HTTPException(
                    status_code=403, detail="Invalid or missing service token."
                )
        if spiffe_policy is not None:
            ok, identity, reason = spiffe_policy.authenticate_request(
                request.scope,
                xfcc_header=x_forwarded_client_cert,
                client_cert_pem_header=x_client_cert,
            )
            if not ok:
                raise HTTPException(status_code=403, detail=reason)
            request.state.spiffe_identity = identity

    def _require_audit_token(
        request: Request,
        x_uag_service_token: str | None = Header(default=None),
        x_forwarded_client_cert: str | None = Header(default=None),
        x_client_cert: str | None = Header(default=None),
    ) -> None:
        if effective_audit_token is not None:
            if x_uag_service_token is None or not hmac.compare_digest(
                x_uag_service_token, effective_audit_token
            ):
                raise HTTPException(
                    status_code=403, detail="Invalid or missing audit service token."
                )
        if effective_audit_spiffe is not None:
            ok, identity, reason = effective_audit_spiffe.authenticate_request(
                request.scope,
                xfcc_header=x_forwarded_client_cert,
                client_cert_pem_header=x_client_cert,
            )
            if not ok:
                raise HTTPException(status_code=403, detail=reason)
            request.state.spiffe_identity = identity

    auth_deps = [Depends(_require_service_token)]
    audit_deps = [Depends(_require_audit_token)]

    @app.get("/v1/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "service": "uag-layer5-reference-monitor"}

    @app.get("/v1/public-key", dependencies=auth_deps)
    def get_public_key() -> dict[str, str]:
        return {
            "principal_id": "reference-monitor",
            "public_key_pem": monitor.public_key_pem,
        }

    @app.get("/v1/status", dependencies=auth_deps)
    def status() -> dict[str, Any]:
        chain_ok, errors = monitor.audit_ledger.verify_integrity()
        return {
            "autonomy_level": int(monitor.autonomy_level),
            "autonomy_name": monitor.autonomy_level.name,
            "safe_mode": monitor.safe_mode,
            "safe_mode_reason": monitor.safe_mode_reason,
            "operator_quorum": monitor.operator_quorum,
            "require_operator_nonce": monitor.require_operator_nonce,
            "require_signed_telemetry": monitor.require_signed_telemetry,
            "pending_escalations": len(monitor.list_escalations(status="pending")),
            "audit_records_count": len(monitor.audit_ledger.list_records()),
            "audit_chain_valid": chain_ok,
            "audit_errors": errors,
        }

    @app.post("/v1/evaluate", dependencies=auth_deps)
    def evaluate(req: EvaluateProposalRequest) -> dict[str, Any]:
        ctx: PolicyContext | None = None
        if req.context is not None:
            ctx = PolicyContext(
                autonomy_level=monitor.autonomy_level,
                safe_mode=monitor.safe_mode,
                test_attestation=req.context.test_attestation,
                compliance_attestation=req.context.compliance_attestation,
                simulation_report=req.context.simulation_report,
                # Layer 5 always derives security threat corroboration from verified TelemetryReceipts
                corroborated_security_threat=False,
                conflict_escalation_required=req.context.conflict_escalation_required,
                metadata=dict(req.context.metadata),
            )
        decision = monitor.evaluate_and_authorize(req.proposal, ctx)
        return decision.model_dump(mode="json")

    @app.post("/v1/auth/challenge", dependencies=auth_deps)
    def issue_challenge(req: ChallengeRequest) -> dict[str, Any]:
        try:
            ch = monitor.issue_operator_challenge(req.operator_id, req.action)
            return ch.model_dump(mode="json")
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @app.get("/v1/operators", dependencies=auth_deps)
    def list_operators() -> list[dict[str, Any]]:
        operators: list[dict[str, Any]] = []
        for summary in monitor.identity_registry.list_principals():
            if summary["principal_type"] == PrincipalType.HUMAN_OPERATOR.value:
                principal = monitor.identity_registry.get(summary["principal_id"])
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

    @app.post("/v1/autonomy", dependencies=auth_deps)
    def set_autonomy(req: AutonomyRequest) -> dict[str, Any]:
        try:
            level = AutonomyLevel(req.level)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Autonomy level must be 0..5") from exc
        extra = [(a.operator_id, a.signature) for a in req.additional_approvals]
        ok = monitor.set_autonomy_level(
            level,
            req.operator_id,
            req.signature,
            nonce=req.nonce,
            additional_approvals=extra,
        )
        if not ok:
            raise HTTPException(status_code=403, detail="Operator authorization failed.")
        return {"autonomy_level": int(level), "autonomy_name": level.name}

    @app.post("/v1/safe-mode", dependencies=auth_deps)
    def set_safe_mode(req: SafeModeRequest) -> dict[str, Any]:
        extra = [(a.operator_id, a.signature) for a in req.additional_approvals]
        if req.enabled:
            ok = monitor.engage_safe_mode(
                req.reason,
                req.operator_id,
                req.signature,
                nonce=req.nonce,
                additional_approvals=extra,
            )
        else:
            ok = monitor.disengage_safe_mode(
                req.operator_id,
                req.signature,
                nonce=req.nonce,
                additional_approvals=extra,
            )
        if not ok:
            raise HTTPException(status_code=403, detail="Operator authorization failed.")
        return {"safe_mode": monitor.safe_mode, "reason": monitor.safe_mode_reason}

    @app.get("/v1/escalations", dependencies=auth_deps)
    def list_escalations(status: str | None = None) -> list[dict[str, Any]]:
        return [e.model_dump(mode="json") for e in monitor.list_escalations(status=status)]

    @app.post("/v1/escalations/{escalation_id}/decide", dependencies=auth_deps)
    def decide_escalation(
        escalation_id: str, req: EscalationDecisionRequest
    ) -> dict[str, Any]:
        extra = [(a.operator_id, a.signature) for a in req.additional_approvals]
        esc, grant = monitor.decide_escalation(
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
            raise HTTPException(status_code=403, detail="Operator authorization failed.")
        return {
            "escalation": esc.model_dump(mode="json"),
            "grant": grant.model_dump(mode="json") if grant is not None else None,
        }

    @app.post("/v1/audit/outcome", dependencies=audit_deps)
    def record_outcome(req: AuditOutcomeRequest) -> dict[str, str]:
        monitor.record_execution_outcome(req.actor_id, req.details)
        return {"status": "recorded"}

    @app.get("/v1/audit", dependencies=auth_deps)
    def list_audit(limit: int = 50) -> list[dict[str, Any]]:
        return [r.model_dump(mode="json") for r in monitor.audit_ledger.list_records(limit=limit)]

    @app.get("/v1/audit/verify", dependencies=auth_deps)
    def verify_audit() -> dict[str, Any]:
        ok, errors = monitor.audit_ledger.verify_integrity()
        return {
            "valid": ok,
            "record_count": len(monitor.audit_ledger.list_records()),
            "errors": errors,
        }

    @app.get("/v1/audit/bundle", dependencies=auth_deps)
    def audit_bundle() -> dict[str, Any]:
        return monitor.export_compliance_bundle(
            adapter_name,
            active_frameworks,
            transparency_anchor=transparency_anchor,
        )

    return app
