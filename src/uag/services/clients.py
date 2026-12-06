"""HTTP/mTLS clients for out-of-band Layer 5 ReferenceMonitor and Layer 4 ControlledExecutor."""

from __future__ import annotations

from typing import Any

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from uag.core.models import (
    ActionProposal,
    AutonomyLevel,
    EscalationRequest,
    ExecutionGrant,
    ExecutionResult,
    GovernanceDecision,
)
from uag.layer5_governance.identity import KeyPair, OperatorChallenge
from uag.layer5_governance.policy import PolicyContext


class RemoteReferenceMonitorClient:
    """Network client talking to an out-of-band Layer 5 ReferenceMonitor service."""

    def __init__(
        self,
        base_url: str,
        *,
        transport: httpx.BaseTransport | None = None,
        http_client: httpx.Client | None = None,
        service_token: str | None = None,
        verify: bool | str = True,
        cert: str | tuple[str, str] | None = None,
        timeout: float = 15.0,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._service_token = service_token
        self._extra_headers = dict(extra_headers or {})
        self._client = http_client or httpx.Client(
            base_url=self._base_url,
            transport=transport,
            verify=verify,
            cert=cert,
            timeout=timeout,
        )

    def close(self) -> None:
        self._client.close()

    def _headers(self) -> dict[str, str]:
        headers = dict(self._extra_headers)
        if self._service_token is not None:
            headers["X-UAG-Service-Token"] = self._service_token
        return headers

    @property
    def public_key_pem(self) -> str:
        resp = self._client.get("/v1/public-key", headers=self._headers())
        resp.raise_for_status()
        return str(resp.json()["public_key_pem"])

    @property
    def public_key(self) -> Ed25519PublicKey:
        return KeyPair.public_key_from_pem(self.public_key_pem)

    def _status(self) -> dict[str, Any]:
        return self.get_status()

    def get_status(self) -> dict[str, Any]:
        resp = self._client.get("/v1/status", headers=self._headers())
        resp.raise_for_status()
        return resp.json()

    def list_operators(self) -> list[dict[str, Any]]:
        resp = self._client.get("/v1/operators", headers=self._headers())
        resp.raise_for_status()
        return list(resp.json())

    def list_audit(self, limit: int = 50) -> list[dict[str, Any]]:
        resp = self._client.get(
            "/v1/audit", headers=self._headers(), params={"limit": limit}
        )
        resp.raise_for_status()
        return list(resp.json())

    @property
    def autonomy_level(self) -> AutonomyLevel:
        return AutonomyLevel(int(self._status()["autonomy_level"]))

    @property
    def safe_mode(self) -> bool:
        return bool(self._status()["safe_mode"])

    def issue_operator_challenge(self, operator_id: str, action: str) -> OperatorChallenge:
        resp = self._client.post(
            "/v1/auth/challenge",
            headers=self._headers(),
            json={"operator_id": operator_id, "action": action},
        )
        resp.raise_for_status()
        return OperatorChallenge.model_validate(resp.json())

    def evaluate_and_authorize(
        self,
        proposal: ActionProposal,
        context: PolicyContext | None = None,
    ) -> GovernanceDecision:
        ctx_payload: dict[str, Any] | None = None
        if context is not None:
            ctx_payload = {
                "autonomy_level": int(context.autonomy_level),
                "safe_mode": context.safe_mode,
                "test_attestation": (
                    context.test_attestation.model_dump(mode="json")
                    if context.test_attestation is not None
                    else None
                ),
                "compliance_attestation": (
                    context.compliance_attestation.model_dump(mode="json")
                    if context.compliance_attestation is not None
                    else None
                ),
                "simulation_report": (
                    context.simulation_report.model_dump(mode="json")
                    if context.simulation_report is not None
                    else None
                ),
                "corroborated_security_threat": context.corroborated_security_threat,
                "conflict_escalation_required": context.conflict_escalation_required,
                "metadata": dict(context.metadata),
            }
        resp = self._client.post(
            "/v1/evaluate",
            headers=self._headers(),
            json={
                "proposal": proposal.model_dump(mode="json"),
                "context": ctx_payload,
            },
        )
        resp.raise_for_status()
        return GovernanceDecision.model_validate(resp.json())

    def set_autonomy_level(
        self,
        level: AutonomyLevel,
        operator_id: str,
        operator_signature: str,
        nonce: str | None = None,
        additional_approvals: list[tuple[str, str]] | None = None,
    ) -> bool:
        resp = self._client.post(
            "/v1/autonomy",
            headers=self._headers(),
            json={
                "level": int(level),
                "operator_id": operator_id,
                "signature": operator_signature,
                "nonce": nonce,
                "additional_approvals": [
                    {"operator_id": op, "signature": sig}
                    for op, sig in (additional_approvals or [])
                ],
            },
        )
        return resp.status_code == 200

    def engage_safe_mode(
        self,
        reason: str,
        actor_id: str,
        signature: str,
        nonce: str | None = None,
        additional_approvals: list[tuple[str, str]] | None = None,
    ) -> bool:
        resp = self._client.post(
            "/v1/safe-mode",
            headers=self._headers(),
            json={
                "enabled": True,
                "reason": reason,
                "operator_id": actor_id,
                "signature": signature,
                "nonce": nonce,
                "additional_approvals": [
                    {"operator_id": op, "signature": sig}
                    for op, sig in (additional_approvals or [])
                ],
            },
        )
        return resp.status_code == 200

    def disengage_safe_mode(
        self,
        operator_id: str,
        operator_signature: str,
        nonce: str | None = None,
        additional_approvals: list[tuple[str, str]] | None = None,
    ) -> bool:
        resp = self._client.post(
            "/v1/safe-mode",
            headers=self._headers(),
            json={
                "enabled": False,
                "operator_id": operator_id,
                "signature": operator_signature,
                "nonce": nonce,
                "additional_approvals": [
                    {"operator_id": op, "signature": sig}
                    for op, sig in (additional_approvals or [])
                ],
            },
        )
        return resp.status_code == 200

    def decide_escalation_with_status(
        self,
        escalation_id: str,
        approve: bool,
        operator_id: str,
        operator_signature: str,
        nonce: str | None = None,
        additional_approvals: list[tuple[str, str]] | None = None,
    ) -> tuple[int, EscalationRequest | None, ExecutionGrant | None]:
        resp = self._client.post(
            f"/v1/escalations/{escalation_id}/decide",
            headers=self._headers(),
            json={
                "approve": approve,
                "operator_id": operator_id,
                "signature": operator_signature,
                "nonce": nonce,
                "additional_approvals": [
                    {"operator_id": op, "signature": sig}
                    for op, sig in (additional_approvals or [])
                ],
            },
        )
        if resp.status_code != 200:
            return (resp.status_code, None, None)
        body = resp.json()
        esc = EscalationRequest.model_validate(body["escalation"])
        grant = (
            ExecutionGrant.model_validate(body["grant"])
            if body.get("grant") is not None
            else None
        )
        return (200, esc, grant)

    def decide_escalation(
        self,
        escalation_id: str,
        approve: bool,
        operator_id: str,
        operator_signature: str,
        nonce: str | None = None,
        additional_approvals: list[tuple[str, str]] | None = None,
    ) -> tuple[EscalationRequest | None, ExecutionGrant | None]:
        _, esc, grant = self.decide_escalation_with_status(
            escalation_id,
            approve,
            operator_id,
            operator_signature,
            nonce=nonce,
            additional_approvals=additional_approvals,
        )
        return (esc, grant)

    def list_escalations(self, status: str | None = None) -> list[EscalationRequest]:
        params = {"status": status} if status is not None else None
        resp = self._client.get("/v1/escalations", headers=self._headers(), params=params)
        resp.raise_for_status()
        return [EscalationRequest.model_validate(item) for item in resp.json()]

    def record_execution_outcome(self, actor_id: str, details: dict[str, Any]) -> None:
        resp = self._client.post(
            "/v1/audit/outcome",
            headers=self._headers(),
            json={"actor_id": actor_id, "details": details},
        )
        resp.raise_for_status()

    def verify_audit(self) -> tuple[bool, list[str], int]:
        resp = self._client.get("/v1/audit/verify", headers=self._headers())
        resp.raise_for_status()
        data = resp.json()
        return (bool(data["valid"]), list(data.get("errors", [])), int(data["record_count"]))

    def export_compliance_bundle(self) -> dict[str, Any]:
        resp = self._client.get("/v1/audit/bundle", headers=self._headers())
        resp.raise_for_status()
        return resp.json()


class RemoteControlledExecutorClient:
    """Network client talking to an out-of-band Layer 4 ControlledExecutor service."""

    def __init__(
        self,
        base_url: str,
        *,
        transport: httpx.BaseTransport | None = None,
        http_client: httpx.Client | None = None,
        service_token: str | None = None,
        verify: bool | str = True,
        cert: str | tuple[str, str] | None = None,
        timeout: float = 15.0,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._service_token = service_token
        self._extra_headers = dict(extra_headers or {})
        self._client = http_client or httpx.Client(
            base_url=self._base_url,
            transport=transport,
            verify=verify,
            cert=cert,
            timeout=timeout,
        )

    def close(self) -> None:
        self._client.close()

    def _headers(self) -> dict[str, str]:
        headers = dict(self._extra_headers)
        if self._service_token is not None:
            headers["X-UAG-Service-Token"] = self._service_token
        return headers

    def execute(
        self, grant: ExecutionGrant, proposal: ActionProposal
    ) -> ExecutionResult:
        resp = self._client.post(
            "/v1/execute",
            headers=self._headers(),
            json={
                "grant": grant.model_dump(mode="json"),
                "proposal": proposal.model_dump(mode="json"),
            },
        )
        resp.raise_for_status()
        return ExecutionResult.model_validate(resp.json())
