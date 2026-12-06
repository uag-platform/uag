"""Standalone out-of-band Layer 4 ControlledExecutor FastAPI service."""

from __future__ import annotations

import hmac
from pathlib import Path
from typing import Any

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from pydantic import BaseModel

from uag.adapters.base import IndustryAdapter
from uag.core.models import ActionProposal, ExecutionGrant, InfrastructureConnector
from uag.layer4_execution.executor import ControlledExecutor, ExecutionStateStore
from uag.layer5_governance.identity import KeyPair
from uag.layer5_governance.spiffe import SpiffeTrustPolicy


class ExecuteGrantRequest(BaseModel):
    grant: ExecutionGrant
    proposal: ActionProposal


class _HttpAuditSink:
    """Forwards execution outcomes to the out-of-band Layer 5 ReferenceMonitor service."""

    def __init__(
        self,
        monitor_url: str,
        service_token: str | None = None,
        http_client: httpx.Client | None = None,
        verify: bool | str = True,
        cert: str | tuple[str, str] | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self._base_url = monitor_url.rstrip("/")
        self._service_token = service_token
        self._extra_headers = dict(extra_headers or {})
        self._client = http_client or httpx.Client(
            timeout=10.0, verify=verify, cert=cert
        )

    def record_execution_outcome(self, actor_id: str, details: dict[str, Any]) -> None:
        headers: dict[str, str] = dict(self._extra_headers)
        if self._service_token is not None:
            headers["X-UAG-Service-Token"] = self._service_token
        resp = self._client.post(
            f"{self._base_url}/v1/audit/outcome",
            headers=headers,
            json={"actor_id": actor_id, "details": details},
        )
        resp.raise_for_status()


def create_executor_app(
    monitor_public_key_pem: str,
    connector: InfrastructureConnector,
    adapter: IndustryAdapter | None = None,
    *,
    monitor_audit_url: str | None = None,
    service_token: str | None = None,
    inbound_service_token: str | None = None,
    state_store: ExecutionStateStore | None = None,
    state_db_path: Path | str | None = None,
    http_client: httpx.Client | None = None,
    verify: bool | str = True,
    cert: str | tuple[str, str] | None = None,
    spiffe_policy: SpiffeTrustPolicy | None = None,
    audit_extra_headers: dict[str, str] | None = None,
) -> FastAPI:
    """Create a standalone Layer 4 ControlledExecutor HTTP service holding ONLY monitor public key."""
    monitor_pub_key = KeyPair.public_key_from_pem(monitor_public_key_pem)
    audit_sink = (
        _HttpAuditSink(
            monitor_audit_url,
            service_token=service_token,
            http_client=http_client,
            verify=verify,
            cert=cert,
            extra_headers=audit_extra_headers,
        )
        if monitor_audit_url
        else None
    )
    executor = ControlledExecutor(
        monitor_public_key=monitor_pub_key,
        connector=connector,
        adapter=adapter,
        monitor_audit_sink=audit_sink,
        state_store=state_store,
        state_db_path=state_db_path,
    )

    app = FastAPI(
        title="UAG Layer 4 ControlledExecutor Service",
        version="0.5.2",
        description="Least-privilege actuation service verifying Ed25519 ExecutionGrants.",
    )
    app.state.executor = executor

    def _require_inbound_token(
        request: Request,
        x_uag_service_token: str | None = Header(default=None),
        x_forwarded_client_cert: str | None = Header(default=None),
        x_client_cert: str | None = Header(default=None),
    ) -> None:
        if inbound_service_token is not None:
            if x_uag_service_token is None or not hmac.compare_digest(
                x_uag_service_token, inbound_service_token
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

    @app.get("/v1/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "service": "uag-layer4-controlled-executor"}

    @app.post("/v1/execute", dependencies=[Depends(_require_inbound_token)])
    def execute_grant(req: ExecuteGrantRequest) -> dict[str, Any]:
        result = executor.execute(req.grant, req.proposal)
        return result.model_dump(mode="json")

    return app
