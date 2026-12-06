"""Production Kubernetes REST API connector implementing ShadowCloneable and Compensable protocols."""

from __future__ import annotations

import copy
from datetime import datetime, timezone
import time
from typing import Any, Callable
from uuid import uuid4

import httpx

from uag.connectors.otel import OtelTelemetryCollector
from uag.core.models import (
    ActionType,
    ComponentState,
    ComponentStatus,
    DependencyEdge,
    LogEntry,
    TelemetryEvent,
    utc_now,
)


class KubernetesConnector:
    """Layer 1/4 Kubernetes connector using Apps/Core REST API with server-side ?dryRun=All."""

    def __init__(
        self,
        api_server: str,
        namespace: str = "default",
        *,
        bearer_token: str | None = None,
        verify: bool | str = True,
        dry_run: bool = False,
        http_client: httpx.Client | None = None,
        otel_collector: OtelTelemetryCollector | None = None,
        timeout: float = 10.0,
        poll_rollout: bool = False,
        rollout_timeout_seconds: float = 30.0,
        rollout_poll_interval: float = 0.25,
        shadow_mode: str = "dry-run",
        shadow_namespace_prefix: str = "uag-shadow",
        shadow_probe_fn: Callable[[str, str], tuple[bool, str]] | None = None,
        shadow_ttl_seconds: int = 300,
        clone_dependencies: bool = True,
    ) -> None:
        self._api_server = api_server.rstrip("/")
        self._namespace = namespace
        self._bearer_token = bearer_token
        self._verify = verify
        self._dry_run = dry_run
        self._otel = otel_collector
        self._timeout = timeout
        self._poll_rollout = poll_rollout
        self._rollout_timeout_seconds = max(0.1, float(rollout_timeout_seconds))
        self._rollout_poll_interval = max(0.01, float(rollout_poll_interval))
        if shadow_mode not in ("dry-run", "ephemeral-namespace"):
            raise ValueError(
                f"Unsupported shadow_mode '{shadow_mode}'. Valid: dry-run, ephemeral-namespace"
            )
        self._shadow_mode = shadow_mode
        self._shadow_namespace_prefix = shadow_namespace_prefix
        self._shadow_probe_fn = shadow_probe_fn
        self._shadow_ttl_seconds = max(1, int(shadow_ttl_seconds))
        self._clone_dependencies = bool(clone_dependencies)
        headers: dict[str, str] = {}
        if bearer_token:
            headers["Authorization"] = f"Bearer {bearer_token}"
        self._client = http_client or httpx.Client(
            base_url=self._api_server,
            headers=headers,
            verify=verify,
            timeout=timeout,
        )

    def _auth_headers(self, content_type: str | None = None) -> dict[str, str]:
        headers: dict[str, str] = {}
        if self._bearer_token:
            headers["Authorization"] = f"Bearer {self._bearer_token}"
        if content_type:
            headers["Content-Type"] = content_type
        return headers

    def _fetch_deployments(self) -> list[dict[str, Any]]:
        resp = self._client.get(
            f"/apis/apps/v1/namespaces/{self._namespace}/deployments",
            headers=self._auth_headers(),
        )
        resp.raise_for_status()
        return list(resp.json().get("items", []))

    def _deployment_to_component(self, item: dict[str, Any]) -> ComponentState:
        meta = item.get("metadata", {})
        spec = item.get("spec", {})
        status_obj = item.get("status", {})
        labels = meta.get("labels", {}) or {}
        annotations = meta.get("annotations", {}) or {}

        name = str(meta.get("name", "unknown"))
        spec_replicas = int(spec.get("replicas", 1) or 0)
        ready_replicas = int(status_obj.get("readyReplicas", 0) or 0)
        isolated = labels.get("uag.io/isolated") == "true"

        if isolated:
            comp_status = ComponentStatus.ISOLATED
        elif spec_replicas > 0 and ready_replicas == 0:
            comp_status = ComponentStatus.DOWN
        elif ready_replicas < spec_replicas:
            comp_status = ComponentStatus.DEGRADED
        else:
            comp_status = ComponentStatus.HEALTHY

        containers = spec.get("template", {}).get("spec", {}).get("containers", [])
        container_name = containers[0].get("name", name) if containers else name
        image = str(containers[0].get("image", f"{name}:latest")) if containers else f"{name}:latest"
        version = image.rsplit(":", 1)[-1] if ":" in image else "latest"

        return ComponentState(
            component_id=name,
            kind=str(labels.get("uag.io/kind", "service")),
            status=comp_status,
            version=version,
            replicas=spec_replicas,
            isolated=isolated,
            config={
                k: v
                for k, v in annotations.items()
                if k.startswith("uag.io/") and k != "uag.io/depends-on"
            },
            metadata={
                "namespace": self._namespace,
                "image": image,
                "container_name": container_name,
                "ready_replicas": ready_replicas,
                "invariant_violation": annotations.get("uag.io/invariant-violation") == "true",
            },
        )

    def list_components(self) -> list[ComponentState]:
        return [self._deployment_to_component(item) for item in self._fetch_deployments()]

    def get_component(self, component_id: str) -> ComponentState | None:
        resp = self._client.get(
            f"/apis/apps/v1/namespaces/{self._namespace}/deployments/{component_id}",
            headers=self._auth_headers(),
        )
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        return self._deployment_to_component(resp.json())

    def list_dependencies(self) -> list[DependencyEdge]:
        edges: list[DependencyEdge] = []
        for item in self._fetch_deployments():
            meta = item.get("metadata", {})
            src = str(meta.get("name", ""))
            deps_raw = (meta.get("annotations", {}) or {}).get("uag.io/depends-on", "")
            for target in [d.strip() for d in str(deps_raw).split(",") if d.strip()]:
                edges.append(DependencyEdge(source_id=src, target_id=target))
        return edges

    def collect_telemetry(self) -> list[TelemetryEvent]:
        if self._otel is None:
            return []
        return self._otel.drain_telemetry()

    def collect_logs(self) -> list[LogEntry]:
        if self._otel is None:
            return []
        return self._otel.drain_logs()

    def snapshot_state(self) -> dict[str, Any]:
        snap: dict[str, Any] = {}
        for comp in self.list_components():
            snap[comp.component_id] = {
                "replicas": comp.replicas,
                "image": comp.metadata.get("image"),
                "container_name": comp.metadata.get("container_name"),
                "isolated": comp.isolated,
            }
        return snap

    def restore_snapshot(self, snapshot: dict[str, Any]) -> None:
        for comp_id, state in snapshot.items():
            self.compensate_operation(ActionType.DEPLOY_PATCH, comp_id, state)

    def prepare_compensation(
        self, action_type: ActionType, target_id: str, parameters: dict[str, Any]
    ) -> dict[str, Any] | None:
        if action_type == ActionType.APPLY_CONFIG:
            resp = self._client.get(
                f"/api/v1/namespaces/{self._namespace}/configmaps/{target_id}",
                headers=self._auth_headers(),
            )
            if resp.status_code == 200:
                return {"kind": "configmap", "data": dict(resp.json().get("data", {}))}
            return None

        comp = self.get_component(target_id)
        if comp is None:
            return None
        return {
            "kind": "deployment",
            "replicas": comp.replicas,
            "image": comp.metadata.get("image"),
            "container_name": comp.metadata.get("container_name", target_id),
            "isolated": comp.isolated,
        }

    def compensate_operation(
        self,
        action_type: ActionType,
        target_id: str,
        compensation_state: dict[str, Any],
    ) -> tuple[bool, str]:
        params = {"dryRun": "All"} if self._dry_run else None
        if compensation_state.get("kind") == "configmap":
            resp = self._client.patch(
                f"/api/v1/namespaces/{self._namespace}/configmaps/{target_id}",
                params=params,
                headers=self._auth_headers("application/merge-patch+json"),
                json={"data": compensation_state.get("data", {})},
            )
            if resp.status_code < 300:
                return (True, f"Restored ConfigMap '{target_id}'.")
            return (False, f"ConfigMap compensation failed: HTTP {resp.status_code}")

        patch_body: dict[str, Any] = {
            "metadata": {
                "labels": {
                    "uag.io/isolated": "true" if compensation_state.get("isolated") else "false"
                }
            },
            "spec": {
                "replicas": int(compensation_state.get("replicas", 1)),
            },
        }
        if compensation_state.get("image") and compensation_state.get("container_name"):
            patch_body["spec"]["template"] = {
                "spec": {
                    "containers": [
                        {
                            "name": compensation_state["container_name"],
                            "image": compensation_state["image"],
                        }
                    ]
                }
            }
        resp = self._client.patch(
            f"/apis/apps/v1/namespaces/{self._namespace}/deployments/{target_id}",
            params=params,
            headers=self._auth_headers("application/merge-patch+json"),
            json=patch_body,
        )
        if resp.status_code < 300:
            return (True, f"Compensated Deployment '{target_id}' via Kubernetes PATCH.")
        return (False, f"Deployment compensation failed: HTTP {resp.status_code}")

    def wait_for_rollout(
        self,
        deployment_name: str,
        expected_generation: int | None = None,
        timeout_seconds: float | None = None,
        poll_interval: float | None = None,
    ) -> tuple[bool, str]:
        """Poll a Kubernetes Deployment until rollout completes, fails, or times out."""
        timeout = (
            self._rollout_timeout_seconds
            if timeout_seconds is None
            else max(0.05, float(timeout_seconds))
        )
        interval = (
            self._rollout_poll_interval
            if poll_interval is None
            else max(0.01, float(poll_interval))
        )
        deadline = time.monotonic() + timeout

        while True:
            resp = self._client.get(
                f"/apis/apps/v1/namespaces/{self._namespace}/deployments/{deployment_name}",
                headers=self._auth_headers(),
            )
            if resp.status_code == 404:
                return (
                    False,
                    f"Deployment '{deployment_name}' not found during rollout polling.",
                )
            resp.raise_for_status()
            dep = resp.json()
            meta = dep.get("metadata", {}) or {}
            spec = dep.get("spec", {}) or {}
            status_obj = dep.get("status", {}) or {}

            for cond in status_obj.get("conditions", []) or []:
                if (
                    cond.get("type") == "Progressing"
                    and cond.get("reason") == "ProgressDeadlineExceeded"
                ):
                    return (
                        False,
                        f"Rollout of '{deployment_name}' failed: ProgressDeadlineExceeded.",
                    )

            spec_replicas = int(spec.get("replicas", 1) or 0)
            ready_replicas = int(status_obj.get("readyReplicas", 0) or 0)
            updated_replicas = status_obj.get("updatedReplicas")
            observed_gen = status_obj.get("observedGeneration")
            target_gen = (
                expected_generation
                if expected_generation is not None
                else meta.get("generation")
            )

            gen_ok = (
                target_gen is None
                or observed_gen is None
                or int(observed_gen) >= int(target_gen)
            )
            updated_ok = (
                updated_replicas is None or int(updated_replicas) >= spec_replicas
            )
            ready_ok = ready_replicas >= spec_replicas

            if gen_ok and updated_ok and ready_ok:
                return (
                    True,
                    f"Rollout of '{deployment_name}' completed ({ready_replicas}/{spec_replicas} ready).",
                )

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return (
                    False,
                    f"Rollout of '{deployment_name}' timed out after {timeout:.2f}s "
                    f"({ready_replicas}/{spec_replicas} ready).",
                )
            time.sleep(min(interval, remaining))

    def execute_operation(
        self, action_type: ActionType, target_id: str, parameters: dict[str, Any]
    ) -> tuple[bool, str]:
        query = {"dryRun": "All"} if self._dry_run else None
        dry_tag = " [dryRun=All]" if self._dry_run else ""

        if action_type == ActionType.SCALE_SERVICE:
            replicas = int(parameters.get("replicas", 2))
            resp = self._client.patch(
                f"/apis/apps/v1/namespaces/{self._namespace}/deployments/{target_id}/scale",
                params=query,
                headers=self._auth_headers("application/merge-patch+json"),
                json={"spec": {"replicas": replicas}},
            )
            if resp.status_code < 300:
                if self._poll_rollout and not self._dry_run:
                    gen = (resp.json().get("metadata") or {}).get("generation")
                    ok_roll, roll_msg = self.wait_for_rollout(target_id, expected_generation=gen)
                    if not ok_roll:
                        return (False, roll_msg)
                return (True, f"Scaled deployment '{target_id}' to {replicas} replicas{dry_tag}.")
            return (False, f"Kubernetes scale failed: HTTP {resp.status_code} {resp.text}")

        if action_type == ActionType.RESTART_SERVICE:
            resp = self._client.patch(
                f"/apis/apps/v1/namespaces/{self._namespace}/deployments/{target_id}",
                params=query,
                headers=self._auth_headers("application/merge-patch+json"),
                json={
                    "spec": {
                        "template": {
                            "metadata": {
                                "annotations": {"uag.io/restartedAt": utc_now().isoformat()}
                            }
                        }
                    }
                },
            )
            if resp.status_code < 300:
                if self._poll_rollout and not self._dry_run:
                    gen = (resp.json().get("metadata") or {}).get("generation")
                    ok_roll, roll_msg = self.wait_for_rollout(target_id, expected_generation=gen)
                    if not ok_roll:
                        return (False, roll_msg)
                return (True, f"Triggered rollout restart on '{target_id}'{dry_tag}.")
            return (False, f"Kubernetes restart failed: HTTP {resp.status_code} {resp.text}")

        if action_type in (ActionType.DEPLOY_PATCH, ActionType.ROLLBACK_DEPLOYMENT):
            comp = self.get_component(target_id)
            if comp is None:
                return (False, f"Deployment '{target_id}' not found.")
            container_name = str(
                parameters.get("container")
                or comp.metadata.get("container_name")
                or target_id
            )
            current_image = str(comp.metadata.get("image") or f"{target_id}:latest")
            if parameters.get("image"):
                new_image = str(parameters["image"])
            else:
                tag = str(
                    parameters.get("new_version")
                    or parameters.get("version")
                    or "patched"
                )
                repo = current_image.rsplit(":", 1)[0]
                new_image = f"{repo}:{tag}"

            resp = self._client.patch(
                f"/apis/apps/v1/namespaces/{self._namespace}/deployments/{target_id}",
                params=query,
                headers=self._auth_headers("application/merge-patch+json"),
                json={
                    "spec": {
                        "template": {
                            "spec": {
                                "containers": [{"name": container_name, "image": new_image}]
                            }
                        }
                    }
                },
            )
            if resp.status_code < 300:
                if self._poll_rollout and not self._dry_run:
                    gen = (resp.json().get("metadata") or {}).get("generation")
                    ok_roll, roll_msg = self.wait_for_rollout(target_id, expected_generation=gen)
                    if not ok_roll:
                        return (False, roll_msg)
                return (
                    True,
                    f"Updated '{target_id}' container '{container_name}' image to '{new_image}'{dry_tag}.",
                )
            return (False, f"Kubernetes image patch failed: HTTP {resp.status_code} {resp.text}")

        if action_type == ActionType.ISOLATE_SERVICE:
            resp = self._client.patch(
                f"/apis/apps/v1/namespaces/{self._namespace}/deployments/{target_id}",
                params=query,
                headers=self._auth_headers("application/merge-patch+json"),
                json={
                    "metadata": {"labels": {"uag.io/isolated": "true"}},
                    "spec": {
                        "template": {
                            "metadata": {"labels": {"uag.io/isolated": "true"}}
                        }
                    },
                },
            )
            if resp.status_code < 300:
                return (True, f"Isolated deployment '{target_id}' via label selector{dry_tag}.")
            return (False, f"Kubernetes isolate failed: HTTP {resp.status_code} {resp.text}")

        if action_type == ActionType.APPLY_CONFIG:
            data = parameters.get("data") or parameters.get("restore_config") or parameters
            resp = self._client.patch(
                f"/api/v1/namespaces/{self._namespace}/configmaps/{target_id}",
                params=query,
                headers=self._auth_headers("application/merge-patch+json"),
                json={"data": data},
            )
            if resp.status_code < 300:
                return (True, f"Patched ConfigMap '{target_id}'{dry_tag}.")
            return (False, f"Kubernetes ConfigMap patch failed: HTTP {resp.status_code} {resp.text}")

        return (False, f"Unsupported Kubernetes action '{action_type.value}'.")

    def run_sandbox_tests(
        self, target_id: str, patch_spec: dict[str, Any]
    ) -> tuple[bool, list[str], str]:
        ok, msg = self.clone().execute_operation(
            ActionType.DEPLOY_PATCH, target_id, patch_spec
        )
        return (ok, ["k8s_server_dry_run"], msg)

    def verify_health_and_invariants(self) -> tuple[bool, str]:
        for comp in self.list_components():
            if comp.metadata.get("invariant_violation"):
                return (False, f"Component '{comp.component_id}' reported invariant violation.")
            if not comp.isolated and comp.replicas > 0 and comp.status == ComponentStatus.DOWN:
                return (False, f"Deployment '{comp.component_id}' has 0 ready replicas.")
        return (True, "All non-isolated Kubernetes deployments meet availability invariants.")

    def cleanup_expired_shadow_namespaces(self, *, now_epoch: int | None = None) -> list[str]:
        """Garbage-collect expired uag.io/shadow=true namespaces left behind by prior crashes."""
        now_ts = int(time.time()) if now_epoch is None else int(now_epoch)
        resp = self._client.get(
            "/api/v1/namespaces",
            params={"labelSelector": "uag.io/shadow=true"},
            headers=self._auth_headers(),
        )
        if resp.status_code != 200:
            return []
        deleted: list[str] = []
        current_ns = getattr(self, "_shadow_namespace", None)
        for item in resp.json().get("items", []) or []:
            meta = item.get("metadata", {}) or {}
            name = str(meta.get("name", ""))
            labels = meta.get("labels", {}) or {}
            if not name or name == current_ns or labels.get("uag.io/shadow") != "true":
                continue
            exp_raw = labels.get("uag.io/shadow-expires-at")
            if exp_raw is None:
                continue
            try:
                exp_ts = int(exp_raw)
            except (TypeError, ValueError):
                continue
            if now_ts >= exp_ts:
                del_resp = self._client.delete(
                    f"/api/v1/namespaces/{name}",
                    headers=self._auth_headers(),
                )
                if del_resp.status_code in (200, 202, 204):
                    deleted.append(name)
        return deleted

    def clone(self) -> KubernetesConnector:
        """Return either an ephemeral-namespace shadow connector or a ?dryRun=All clone."""
        if self._shadow_mode == "ephemeral-namespace":
            return EphemeralNamespaceShadowConnector(
                api_server=self._api_server,
                source_namespace=self._namespace,
                shadow_namespace=f"{self._shadow_namespace_prefix}-{uuid4().hex[:8]}",
                bearer_token=self._bearer_token,
                verify=self._verify,
                http_client=self._client,
                otel_collector=self._otel,
                timeout=self._timeout,
                rollout_timeout_seconds=self._rollout_timeout_seconds,
                rollout_poll_interval=self._rollout_poll_interval,
                shadow_probe_fn=self._shadow_probe_fn,
                shadow_ttl_seconds=self._shadow_ttl_seconds,
                clone_dependencies=self._clone_dependencies,
            )
        return KubernetesConnector(
            api_server=self._api_server,
            namespace=self._namespace,
            bearer_token=self._bearer_token,
            verify=self._verify,
            dry_run=True,
            http_client=self._client,
            otel_collector=self._otel,
            timeout=self._timeout,
        )

    def run_shadow_workload(self) -> tuple[bool, str]:
        return self.verify_health_and_invariants()


class EphemeralNamespaceShadowConnector(KubernetesConnector):
    """Shadow connector running real mutations inside an isolated ephemeral Kubernetes namespace."""

    _STRIP_META_KEYS = (
        "uid",
        "resourceVersion",
        "creationTimestamp",
        "generation",
        "managedFields",
        "selfLink",
    )

    def __init__(
        self,
        api_server: str,
        source_namespace: str,
        shadow_namespace: str,
        *,
        bearer_token: str | None = None,
        verify: bool | str = True,
        http_client: httpx.Client | None = None,
        otel_collector: OtelTelemetryCollector | None = None,
        timeout: float = 10.0,
        rollout_timeout_seconds: float = 30.0,
        rollout_poll_interval: float = 0.25,
        shadow_probe_fn: Callable[[str, str], tuple[bool, str]] | None = None,
        shadow_ttl_seconds: int = 300,
        clone_dependencies: bool = True,
    ) -> None:
        super().__init__(
            api_server=api_server,
            namespace=shadow_namespace,
            bearer_token=bearer_token,
            verify=verify,
            dry_run=False,
            http_client=http_client,
            otel_collector=otel_collector,
            timeout=timeout,
            poll_rollout=True,
            rollout_timeout_seconds=rollout_timeout_seconds,
            rollout_poll_interval=rollout_poll_interval,
            shadow_mode="dry-run",
            shadow_probe_fn=shadow_probe_fn,
            shadow_ttl_seconds=shadow_ttl_seconds,
            clone_dependencies=clone_dependencies,
        )
        self._source_namespace = source_namespace
        self._shadow_namespace = shadow_namespace
        self._namespace_created = False
        self._cloned_deployments: set[str] = set()
        self._cloned_configmaps: set[str] = set()
        self._cloned_services: set[str] = set()
        self._mutated_targets: list[str] = []

    @property
    def shadow_namespace(self) -> str:
        return self._shadow_namespace

    @property
    def cloned_configmaps(self) -> set[str]:
        return set(self._cloned_configmaps)

    @property
    def cloned_services(self) -> set[str]:
        return set(self._cloned_services)

    def _ensure_shadow_namespace(self) -> tuple[bool, str]:
        if self._namespace_created:
            return (True, "ok")
        self.cleanup_expired_shadow_namespaces()
        expires_epoch = int(time.time()) + self._shadow_ttl_seconds
        expires_iso = datetime.fromtimestamp(expires_epoch, tz=timezone.utc).isoformat()
        resp = self._client.post(
            "/api/v1/namespaces",
            headers=self._auth_headers("application/json"),
            json={
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {
                    "name": self._shadow_namespace,
                    "labels": {
                        "uag.io/shadow": "true",
                        "uag.io/shadow-source": self._source_namespace,
                        "uag.io/shadow-expires-at": str(expires_epoch),
                    },
                    "annotations": {
                        "uag.io/shadow-expires-at-iso": expires_iso,
                    },
                },
            },
        )
        if resp.status_code >= 300 and resp.status_code != 409:
            return (
                False,
                f"Failed to create shadow namespace '{self._shadow_namespace}': HTTP {resp.status_code}",
            )
        self._namespace_created = True
        return (True, "ok")

    def _clone_configmap(self, cm_name: str, *, required: bool) -> tuple[bool, str]:
        if cm_name in self._cloned_configmaps:
            return (True, "ok")
        resp = self._client.get(
            f"/api/v1/namespaces/{self._source_namespace}/configmaps/{cm_name}",
            headers=self._auth_headers(),
        )
        if resp.status_code == 404 or (not required and resp.status_code != 200):
            if required:
                return (
                    False,
                    f"ConfigMap '{cm_name}' not found in '{self._source_namespace}'.",
                )
            return (True, "skipped")
        resp.raise_for_status()
        cm = copy.deepcopy(resp.json())
        meta = cm.setdefault("metadata", {})
        for key in self._STRIP_META_KEYS:
            meta.pop(key, None)
        meta["namespace"] = self._shadow_namespace
        create_resp = self._client.post(
            f"/api/v1/namespaces/{self._shadow_namespace}/configmaps",
            headers=self._auth_headers("application/json"),
            json=cm,
        )
        if create_resp.status_code >= 300 and create_resp.status_code != 409:
            return (
                False,
                f"Failed to clone ConfigMap '{cm_name}': HTTP {create_resp.status_code}",
            )
        self._cloned_configmaps.add(cm_name)
        return (True, "ok")

    @staticmethod
    def _extract_referenced_configmaps(dep: dict[str, Any]) -> list[str]:
        pod_spec = (dep.get("spec") or {}).get("template", {}).get("spec", {}) or {}
        names: set[str] = set()
        for vol in pod_spec.get("volumes", []) or []:
            cm_ref = (vol or {}).get("configMap") or {}
            if isinstance(cm_ref.get("name"), str) and cm_ref["name"]:
                names.add(cm_ref["name"])
        for container in (pod_spec.get("containers", []) or []) + (
            pod_spec.get("initContainers", []) or []
        ):
            for env_from in (container or {}).get("envFrom", []) or []:
                cm_ref = (env_from or {}).get("configMapRef") or {}
                if isinstance(cm_ref.get("name"), str) and cm_ref["name"]:
                    names.add(cm_ref["name"])
            for env_var in (container or {}).get("env", []) or []:
                cm_ref = ((env_var or {}).get("valueFrom") or {}).get("configMapKeyRef") or {}
                if isinstance(cm_ref.get("name"), str) and cm_ref["name"]:
                    names.add(cm_ref["name"])
        return sorted(names)

    def _clone_matching_services(self, dep_name: str, dep: dict[str, Any]) -> None:
        pod_labels = (
            ((dep.get("spec") or {}).get("template") or {}).get("metadata", {}).get("labels")
            or {}
        )
        resp = self._client.get(
            f"/api/v1/namespaces/{self._source_namespace}/services",
            headers=self._auth_headers(),
        )
        if resp.status_code != 200:
            return
        for svc in resp.json().get("items", []) or []:
            svc_meta = svc.get("metadata", {}) or {}
            svc_name = str(svc_meta.get("name", ""))
            if not svc_name or svc_name in self._cloned_services:
                continue
            selector = (svc.get("spec") or {}).get("selector") or {}
            selector_matches = bool(selector) and all(
                pod_labels.get(k) == v for k, v in selector.items()
            )
            if not (selector_matches or svc_name == dep_name):
                continue
            cloned_svc = copy.deepcopy(svc)
            c_meta = cloned_svc.setdefault("metadata", {})
            for key in self._STRIP_META_KEYS:
                c_meta.pop(key, None)
            c_meta["namespace"] = self._shadow_namespace
            cloned_svc.pop("status", None)
            c_spec = cloned_svc.get("spec")
            if isinstance(c_spec, dict):
                c_spec.pop("clusterIP", None)
                c_spec.pop("clusterIPs", None)
            create_resp = self._client.post(
                f"/api/v1/namespaces/{self._shadow_namespace}/services",
                headers=self._auth_headers("application/json"),
                json=cloned_svc,
            )
            if create_resp.status_code < 300 or create_resp.status_code == 409:
                self._cloned_services.add(svc_name)

    def _ensure_cloned_resource(self, action_type: ActionType, target_id: str) -> tuple[bool, str]:
        if action_type == ActionType.APPLY_CONFIG:
            return self._clone_configmap(target_id, required=True)

        if target_id in self._cloned_deployments:
            return (True, "ok")
        resp = self._client.get(
            f"/apis/apps/v1/namespaces/{self._source_namespace}/deployments/{target_id}",
            headers=self._auth_headers(),
        )
        if resp.status_code == 404:
            return (False, f"Deployment '{target_id}' not found in '{self._source_namespace}'.")
        resp.raise_for_status()
        dep = copy.deepcopy(resp.json())
        meta = dep.setdefault("metadata", {})
        for key in self._STRIP_META_KEYS:
            meta.pop(key, None)
        meta["namespace"] = self._shadow_namespace
        dep.pop("status", None)
        create_resp = self._client.post(
            f"/apis/apps/v1/namespaces/{self._shadow_namespace}/deployments",
            headers=self._auth_headers("application/json"),
            json=dep,
        )
        if create_resp.status_code >= 300 and create_resp.status_code != 409:
            return (
                False,
                f"Failed to clone Deployment '{target_id}' to shadow namespace: HTTP {create_resp.status_code}",
            )
        self._cloned_deployments.add(target_id)
        if self._clone_dependencies:
            for cm_name in self._extract_referenced_configmaps(dep):
                cm_ok, cm_msg = self._clone_configmap(cm_name, required=False)
                if not cm_ok:
                    return (False, cm_msg)
            self._clone_matching_services(target_id, dep)
        return (True, "ok")

    def execute_operation(
        self, action_type: ActionType, target_id: str, parameters: dict[str, Any]
    ) -> tuple[bool, str]:
        ns_ok, ns_msg = self._ensure_shadow_namespace()
        if not ns_ok:
            return (False, ns_msg)
        clone_ok, clone_msg = self._ensure_cloned_resource(action_type, target_id)
        if not clone_ok:
            return (False, clone_msg)
        if action_type != ActionType.APPLY_CONFIG and target_id not in self._mutated_targets:
            self._mutated_targets.append(target_id)
        return super().execute_operation(action_type, target_id, parameters)

    def run_shadow_workload(self) -> tuple[bool, str]:
        for dep_name in self._mutated_targets:
            ok_roll, roll_msg = self.wait_for_rollout(dep_name)
            if not ok_roll:
                return (False, roll_msg)
            if self._shadow_probe_fn is not None:
                probe_ok, probe_msg = self._shadow_probe_fn(
                    self._shadow_namespace, dep_name
                )
                if not probe_ok:
                    return (False, f"Shadow probe failed: {probe_msg}")
        return self.verify_health_and_invariants()

    def cleanup(self) -> None:
        if not self._namespace_created:
            return
        resp = self._client.delete(
            f"/api/v1/namespaces/{self._shadow_namespace}",
            headers=self._auth_headers(),
        )
        if resp.status_code not in (200, 202, 204, 404):
            resp.raise_for_status()
        self._namespace_created = False
