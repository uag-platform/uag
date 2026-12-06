"""ArgoCD GitOps REST API connector implementing ShadowCloneable and Compensable protocols."""

from __future__ import annotations

import time
from typing import Any

import httpx

from uag.core.models import (
    ActionType,
    ComponentState,
    ComponentStatus,
    DependencyEdge,
    LogEntry,
    TelemetryEvent,
)


class ArgoCdConnector:
    """Layer 1/4 ArgoCD GitOps connector with dryRun sync shadows and history rollback."""

    def __init__(
        self,
        server_url: str,
        *,
        bearer_token: str | None = None,
        verify: bool | str = True,
        dry_run: bool = False,
        http_client: httpx.Client | None = None,
        timeout: float = 15.0,
        poll_sync: bool = False,
        sync_timeout_seconds: float = 60.0,
        sync_poll_interval: float = 0.5,
    ) -> None:
        self._server_url = server_url.rstrip("/")
        self._bearer_token = bearer_token
        self._verify = verify
        self._dry_run = dry_run
        self._timeout = timeout
        self._poll_sync = bool(poll_sync)
        self._sync_timeout_seconds = max(0.05, float(sync_timeout_seconds))
        self._sync_poll_interval = max(0.01, float(sync_poll_interval))
        headers: dict[str, str] = {}
        if bearer_token:
            headers["Authorization"] = f"Bearer {bearer_token}"
        self._client = http_client or httpx.Client(
            base_url=self._server_url,
            headers=headers,
            verify=verify,
            timeout=timeout,
        )

    def _auth_headers(self) -> dict[str, str]:
        if self._bearer_token:
            return {"Authorization": f"Bearer {self._bearer_token}"}
        return {}

    @staticmethod
    def _app_to_component(app: dict[str, Any]) -> ComponentState:
        meta = app.get("metadata", {}) or {}
        status = app.get("status", {}) or {}
        health = status.get("health", {}) or {}
        sync = status.get("sync", {}) or {}
        name = str(meta.get("name", "unknown"))
        health_str = str(health.get("status", "Healthy"))
        revision = str(sync.get("revision", "HEAD"))

        if health_str == "Healthy":
            comp_status = ComponentStatus.HEALTHY
        elif health_str in ("Missing", "Unknown"):
            comp_status = ComponentStatus.DOWN
        elif health_str == "Suspended":
            comp_status = ComponentStatus.ISOLATED
        else:
            comp_status = ComponentStatus.DEGRADED

        history = status.get("history", []) or []
        latest_history_id = history[-1].get("id") if history else None
        return ComponentState(
            component_id=name,
            kind="argocd-application",
            status=comp_status,
            version=revision,
            isolated=(comp_status == ComponentStatus.ISOLATED),
            metadata={
                "health_status": health_str,
                "sync_status": sync.get("status", "Synced"),
                "revision": revision,
                "history_id": latest_history_id,
                "history": history,
            },
        )

    def list_components(self) -> list[ComponentState]:
        resp = self._client.get("/api/v1/applications", headers=self._auth_headers())
        resp.raise_for_status()
        items = resp.json().get("items", []) or []
        return [self._app_to_component(item) for item in items]

    def get_component(self, component_id: str) -> ComponentState | None:
        resp = self._client.get(
            f"/api/v1/applications/{component_id}", headers=self._auth_headers()
        )
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        return self._app_to_component(resp.json())

    def list_dependencies(self) -> list[DependencyEdge]:
        return []

    def collect_telemetry(self) -> list[TelemetryEvent]:
        return []

    def collect_logs(self) -> list[LogEntry]:
        return []

    def snapshot_state(self) -> dict[str, Any]:
        snap: dict[str, Any] = {}
        for comp in self.list_components():
            snap[comp.component_id] = {
                "history_id": comp.metadata.get("history_id"),
                "revision": comp.metadata.get("revision"),
            }
        return snap

    def restore_snapshot(self, snapshot: dict[str, Any]) -> None:
        for app_name, state in snapshot.items():
            if isinstance(state, dict):
                self.compensate_operation(ActionType.DEPLOY_PATCH, app_name, state)

    def prepare_compensation(
        self, action_type: ActionType, target_id: str, parameters: dict[str, Any]
    ) -> dict[str, Any] | None:
        comp = self.get_component(target_id)
        if comp is None:
            return None
        return {
            "history_id": comp.metadata.get("history_id"),
            "revision": comp.metadata.get("revision"),
        }

    def wait_for_sync(
        self,
        app_name: str,
        *,
        expected_revision: str | None = None,
        timeout_seconds: float | None = None,
        poll_interval: float | None = None,
    ) -> tuple[bool, str]:
        """Poll an ArgoCD Application until sync=Synced and health=Healthy, or fail/timeout."""
        timeout = (
            self._sync_timeout_seconds
            if timeout_seconds is None
            else max(0.05, float(timeout_seconds))
        )
        interval = (
            self._sync_poll_interval
            if poll_interval is None
            else max(0.01, float(poll_interval))
        )
        deadline = time.monotonic() + timeout

        while True:
            resp = self._client.get(
                f"/api/v1/applications/{app_name}", headers=self._auth_headers()
            )
            if resp.status_code == 404:
                return (False, f"ArgoCD application '{app_name}' not found during sync polling.")
            resp.raise_for_status()
            app = resp.json()
            status = app.get("status", {}) or {}
            op_state = status.get("operationState", {}) or {}
            op_phase = str(op_state.get("phase", ""))
            if op_phase in ("Failed", "Error"):
                detail = str(op_state.get("message") or op_phase)
                return (False, f"ArgoCD operation for '{app_name}' failed: {detail}")

            sync = status.get("sync", {}) or {}
            health = status.get("health", {}) or {}
            sync_status = str(sync.get("status", ""))
            health_status = str(health.get("status", ""))
            revision = str(sync.get("revision", ""))

            if health_status == "Degraded" and op_phase != "Running":
                return (
                    False,
                    f"ArgoCD application '{app_name}' degraded during sync (sync={sync_status}).",
                )

            rev_ok = expected_revision is None or revision == str(expected_revision)
            if sync_status == "Synced" and health_status == "Healthy" and rev_ok:
                return (
                    True,
                    f"ArgoCD application '{app_name}' converged (Synced/Healthy).",
                )

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return (
                    False,
                    f"ArgoCD sync for '{app_name}' timed out after {timeout:.2f}s "
                    f"(sync={sync_status}, health={health_status}).",
                )
            time.sleep(min(interval, remaining))

    def compensate_operation(
        self,
        action_type: ActionType,
        target_id: str,
        compensation_state: dict[str, Any],
    ) -> tuple[bool, str]:
        history_id = compensation_state.get("history_id")
        if history_id is not None:
            resp = self._client.post(
                f"/api/v1/applications/{target_id}/rollback",
                headers=self._auth_headers(),
                json={"id": int(history_id), "dryRun": self._dry_run},
            )
            if resp.status_code < 300:
                if self._poll_sync and not self._dry_run:
                    ok_sync, sync_msg = self.wait_for_sync(target_id)
                    if not ok_sync:
                        return (False, sync_msg)
                return (
                    True,
                    f"Rolled back ArgoCD application '{target_id}' to history id {history_id}.",
                )
            return (False, f"ArgoCD rollback failed: HTTP {resp.status_code} {resp.text}")

        revision = compensation_state.get("revision")
        if revision:
            resp = self._client.post(
                f"/api/v1/applications/{target_id}/sync",
                headers=self._auth_headers(),
                json={"dryRun": self._dry_run, "revision": str(revision)},
            )
            if resp.status_code < 300:
                if self._poll_sync and not self._dry_run:
                    ok_sync, sync_msg = self.wait_for_sync(
                        target_id, expected_revision=str(revision)
                    )
                    if not ok_sync:
                        return (False, sync_msg)
                return (
                    True,
                    f"Re-synced ArgoCD application '{target_id}' to revision '{revision}'.",
                )
            return (False, f"ArgoCD compensation sync failed: HTTP {resp.status_code}")
        return (False, f"No prior ArgoCD history_id or revision for '{target_id}'.")

    def execute_operation(
        self, action_type: ActionType, target_id: str, parameters: dict[str, Any]
    ) -> tuple[bool, str]:
        dry_tag = " [dryRun]" if self._dry_run else ""
        if action_type in (
            ActionType.DEPLOY_PATCH,
            ActionType.APPLY_CONFIG,
            ActionType.RESTART_SERVICE,
        ):
            payload: dict[str, Any] = {"dryRun": self._dry_run}
            revision = parameters.get("revision") or parameters.get("new_version")
            if revision is not None:
                payload["revision"] = str(revision)
            resp = self._client.post(
                f"/api/v1/applications/{target_id}/sync",
                headers=self._auth_headers(),
                json=payload,
            )
            if resp.status_code < 300:
                if self._poll_sync and not self._dry_run:
                    ok_sync, sync_msg = self.wait_for_sync(
                        target_id,
                        expected_revision=str(revision) if revision is not None else None,
                    )
                    if not ok_sync:
                        return (False, sync_msg)
                return (True, f"Synced ArgoCD application '{target_id}'{dry_tag}.")
            return (False, f"ArgoCD sync failed: HTTP {resp.status_code} {resp.text}")

        if action_type == ActionType.ROLLBACK_DEPLOYMENT:
            history_id = parameters.get("history_id")
            if history_id is None:
                comp = self.get_component(target_id)
                history = (comp.metadata.get("history") if comp else None) or []
                if len(history) >= 2:
                    history_id = history[-2].get("id")
                elif len(history) == 1:
                    history_id = history[0].get("id")
            if history_id is None:
                return (False, f"ArgoCD rollback requires history_id for '{target_id}'.")
            resp = self._client.post(
                f"/api/v1/applications/{target_id}/rollback",
                headers=self._auth_headers(),
                json={"id": int(history_id), "dryRun": self._dry_run},
            )
            if resp.status_code < 300:
                if self._poll_sync and not self._dry_run:
                    ok_sync, sync_msg = self.wait_for_sync(target_id)
                    if not ok_sync:
                        return (False, sync_msg)
                return (
                    True,
                    f"Rolled back ArgoCD application '{target_id}' to history id {history_id}{dry_tag}.",
                )
            return (False, f"ArgoCD rollback failed: HTTP {resp.status_code} {resp.text}")

        return (False, f"Unsupported ArgoCD action '{action_type.value}'.")

    def run_sandbox_tests(
        self, target_id: str, patch_spec: dict[str, Any]
    ) -> tuple[bool, list[str], str]:
        ok, msg = self.clone().execute_operation(
            ActionType.DEPLOY_PATCH, target_id, patch_spec
        )
        return (ok, ["argocd_dry_run_sync"], msg)

    def verify_health_and_invariants(self) -> tuple[bool, str]:
        for comp in self.list_components():
            if comp.status in (ComponentStatus.DOWN, ComponentStatus.DEGRADED):
                return (
                    False,
                    f"ArgoCD application '{comp.component_id}' is {comp.status.value}.",
                )
        return (True, "All ArgoCD applications are healthy.")

    def clone(self) -> ArgoCdConnector:
        """Return a dryRun=True ArgoCdConnector clone for DigitalTwin simulation."""
        return ArgoCdConnector(
            self._server_url,
            bearer_token=self._bearer_token,
            verify=self._verify,
            dry_run=True,
            http_client=self._client,
            timeout=self._timeout,
            poll_sync=False,
            sync_timeout_seconds=self._sync_timeout_seconds,
            sync_poll_interval=self._sync_poll_interval,
        )

    def run_shadow_workload(self) -> tuple[bool, str]:
        return self.verify_health_and_invariants()
