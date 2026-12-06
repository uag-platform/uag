"""Terraform / OpenTofu IaC connector implementing ShadowCloneable and Compensable protocols."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import threading
from typing import Any, Callable

from uag.core.models import (
    ActionType,
    ComponentState,
    ComponentStatus,
    DependencyEdge,
    LogEntry,
    TelemetryEvent,
)
from uag.layer5_governance.audit import _exclusive_file_lock


class TerraformConnector:
    """Layer 1/4 Terraform/OpenTofu connector with dry-run plan shadows and var compensation."""

    _SUPPORTED_ACTIONS = frozenset(
        {
            ActionType.APPLY_CONFIG,
            ActionType.SCALE_SERVICE,
            ActionType.DEPLOY_PATCH,
            ActionType.ROLLBACK_DEPLOYMENT,
        }
    )

    def __init__(
        self,
        workdir: Path | str,
        *,
        binary: str = "tofu",
        dry_run: bool = False,
        allow_destroy: bool = False,
        timeout_seconds: float = 120.0,
        command_runner: Callable[[list[str], Path], tuple[int, str, str]] | None = None,
        state_file: Path | str | None = None,
        lock_timeout: str | None = "30s",
        read_tfstate_on_compensation: bool = True,
    ) -> None:
        self._workdir = Path(workdir)
        self._binary = binary
        self._dry_run = dry_run
        self._allow_destroy = allow_destroy
        self._timeout_seconds = max(1.0, float(timeout_seconds))
        self._command_runner = command_runner
        self._state_file = Path(state_file) if state_file is not None else None
        self._lock_timeout = lock_timeout
        self._read_tfstate_on_compensation = bool(read_tfstate_on_compensation)
        self._state_lock = threading.Lock()
        self._applied_vars: dict[str, dict[str, Any]] = {}
        self._last_operation_ok: bool = True
        self._last_status_message: str = "Terraform/OpenTofu workspace ready."
        self._load_persisted_state()

    def _load_persisted_state(self) -> None:
        if self._state_file is None or not self._state_file.exists():
            return
        lock_path = self._state_file.with_name(f"{self._state_file.name}.lock")
        with self._state_lock, _exclusive_file_lock(lock_path):
            if not self._state_file.exists():
                return
            raw = self._state_file.read_text(encoding="utf-8").strip()
            if not raw:
                return
            data = json.loads(raw)
            if isinstance(data, dict):
                self._applied_vars = {
                    str(k): dict(v)
                    for k, v in data.items()
                    if isinstance(v, dict)
                }

    def _save_persisted_state(self) -> None:
        if self._state_file is None:
            return
        lock_path = self._state_file.with_name(f"{self._state_file.name}.lock")
        with self._state_lock, _exclusive_file_lock(lock_path):
            self._state_file.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = self._state_file.with_name(
                f"{self._state_file.name}.{os.getpid()}.tmp"
            )
            tmp_path.write_text(
                json.dumps(self._applied_vars, indent=2, sort_keys=True),
                encoding="utf-8",
            )
            os.replace(tmp_path, self._state_file)

    def _read_tfstate_outputs(self) -> dict[str, Any]:
        tfstate_path = self._workdir / "terraform.tfstate"
        if not tfstate_path.exists():
            return {}
        try:
            state_obj = json.loads(tfstate_path.read_text(encoding="utf-8"))
        except Exception:
            return {}
        outputs = state_obj.get("outputs")
        if not isinstance(outputs, dict):
            return {}
        extracted: dict[str, Any] = {}
        for key, entry in outputs.items():
            if isinstance(entry, dict) and "value" in entry:
                val = entry["value"]
                if not isinstance(val, (dict, list)):
                    extracted[str(key)] = val
        return extracted

    def _lock_flags(self) -> list[str]:
        if self._lock_timeout:
            return [f"-lock-timeout={self._lock_timeout}"]
        return []

    @staticmethod
    def _is_state_lock_error(stdout: str, stderr: str) -> bool:
        combined = f"{stderr}\n{stdout}"
        return (
            "Error acquiring the state lock" in combined
            or "Lock Info:" in combined
        )

    def _run_cli(self, args: list[str]) -> tuple[int, str, str]:
        cmd = [self._binary, *args]
        if self._command_runner is not None:
            return self._command_runner(cmd, self._workdir)
        try:
            proc = subprocess.run(
                cmd,
                cwd=self._workdir,
                capture_output=True,
                text=True,
                timeout=self._timeout_seconds,
                shell=False,
                check=False,
            )
            return (int(proc.returncode), proc.stdout or "", proc.stderr or "")
        except subprocess.TimeoutExpired:
            return (124, "", f"{self._binary} command timed out after {self._timeout_seconds:.1f}s")
        except OSError as exc:
            return (127, "", f"Failed to execute {self._binary}: {exc}")

    @staticmethod
    def _extract_vars(parameters: dict[str, Any]) -> dict[str, Any]:
        if isinstance(parameters.get("vars"), dict):
            return dict(parameters["vars"])
        return {
            k: v
            for k, v in parameters.items()
            if not k.startswith("_") and k != "destroy" and not isinstance(v, (dict, list))
        }

    @staticmethod
    def _var_flags(variables: dict[str, Any]) -> list[str]:
        flags: list[str] = []
        for k in sorted(variables):
            flags.append(f"-var={k}={variables[k]}")
        return flags

    def list_components(self) -> list[ComponentState]:
        return [
            ComponentState(
                component_id=target_id,
                kind="terraform-workspace",
                status=(
                    ComponentStatus.HEALTHY
                    if self._last_operation_ok
                    else ComponentStatus.DEGRADED
                ),
                config=dict(vars_map),
                metadata={"workdir": str(self._workdir), "binary": self._binary},
            )
            for target_id, vars_map in sorted(self._applied_vars.items())
        ]

    def get_component(self, component_id: str) -> ComponentState | None:
        for comp in self.list_components():
            if comp.component_id == component_id:
                return comp
        return None

    def list_dependencies(self) -> list[DependencyEdge]:
        return []

    def collect_telemetry(self) -> list[TelemetryEvent]:
        return []

    def collect_logs(self) -> list[LogEntry]:
        return []

    def snapshot_state(self) -> dict[str, Any]:
        return {k: dict(v) for k, v in self._applied_vars.items()}

    def restore_snapshot(self, snapshot: dict[str, Any]) -> None:
        for target_id, vars_map in snapshot.items():
            if isinstance(vars_map, dict):
                self.compensate_operation(
                    ActionType.APPLY_CONFIG, target_id, {"vars": vars_map}
                )

    def prepare_compensation(
        self, action_type: ActionType, target_id: str, parameters: dict[str, Any]
    ) -> dict[str, Any] | None:
        if action_type not in self._SUPPORTED_ACTIONS:
            return None
        if target_id not in self._applied_vars:
            self._load_persisted_state()
        if target_id in self._applied_vars:
            return {
                "vars": dict(self._applied_vars[target_id]),
                "had_prior_vars": True,
            }
        if self._read_tfstate_on_compensation:
            tfstate_vars = self._read_tfstate_outputs()
            if tfstate_vars:
                return {
                    "vars": tfstate_vars,
                    "had_prior_vars": True,
                    "source": "terraform.tfstate",
                }
        return {
            "vars": {},
            "had_prior_vars": False,
        }

    def compensate_operation(
        self,
        action_type: ActionType,
        target_id: str,
        compensation_state: dict[str, Any],
    ) -> tuple[bool, str]:
        prior_vars = dict(compensation_state.get("vars") or {})
        flags = [*self._lock_flags(), *self._var_flags(prior_vars)]
        if self._dry_run:
            rc, out, err = self._run_cli(["plan", "-no-color", "-input=false", *flags])
            ok = rc == 0
            return (
                ok,
                f"Compensated Terraform target '{target_id}' [dryRun plan]"
                if ok
                else f"Terraform compensation plan failed: {err or out}",
            )
        rc, out, err = self._run_cli(
            ["apply", "-auto-approve", "-no-color", "-input=false", *flags]
        )
        if rc == 0:
            self._applied_vars[target_id] = prior_vars
            self._save_persisted_state()
            self._last_operation_ok = True
            self._last_status_message = f"Compensated Terraform target '{target_id}'."
            return (True, self._last_status_message)
        self._last_operation_ok = False
        if self._is_state_lock_error(out, err):
            self._last_status_message = (
                f"Terraform state lock conflict during compensation: {err or out}"
            )
        else:
            self._last_status_message = f"Terraform compensation apply failed: {err or out}"
        return (False, self._last_status_message)

    def execute_operation(
        self, action_type: ActionType, target_id: str, parameters: dict[str, Any]
    ) -> tuple[bool, str]:
        if action_type not in self._SUPPORTED_ACTIONS:
            return (False, f"Unsupported Terraform action '{action_type.value}'.")
        if parameters.get("destroy") and not self._allow_destroy:
            self._last_operation_ok = False
            self._last_status_message = "Terraform destroy blocked unless allow_destroy=True."
            return (False, self._last_status_message)

        variables = self._extract_vars(parameters)
        flags = [*self._lock_flags(), *self._var_flags(variables)]

        rc_plan, out_plan, err_plan = self._run_cli(
            ["plan", "-no-color", "-input=false", *flags]
        )
        if rc_plan != 0:
            self._last_operation_ok = False
            if self._is_state_lock_error(out_plan, err_plan):
                self._last_status_message = (
                    f"Terraform state lock conflict during plan (rc={rc_plan}): {err_plan or out_plan}"
                )
            else:
                self._last_status_message = f"Terraform plan failed (rc={rc_plan}): {err_plan or out_plan}"
            return (False, self._last_status_message)

        if self._dry_run:
            self._last_operation_ok = True
            self._last_status_message = f"Terraform plan succeeded for '{target_id}' [dryRun]."
            return (True, self._last_status_message)

        rc_apply, out_apply, err_apply = self._run_cli(
            ["apply", "-auto-approve", "-no-color", "-input=false", *flags]
        )
        if rc_apply != 0:
            self._last_operation_ok = False
            if self._is_state_lock_error(out_apply, err_apply):
                self._last_status_message = (
                    f"Terraform state lock conflict during apply (rc={rc_apply}): {err_apply or out_apply}"
                )
            else:
                self._last_status_message = f"Terraform apply failed (rc={rc_apply}): {err_apply or out_apply}"
            return (False, self._last_status_message)

        self._applied_vars[target_id] = variables
        self._save_persisted_state()
        self._last_operation_ok = True
        self._last_status_message = f"Applied Terraform configuration for '{target_id}'."
        return (True, self._last_status_message)

    def run_sandbox_tests(
        self, target_id: str, patch_spec: dict[str, Any]
    ) -> tuple[bool, list[str], str]:
        ok, msg = self.clone().execute_operation(
            ActionType.DEPLOY_PATCH, target_id, patch_spec
        )
        return (ok, [f"{self._binary}_plan"], msg)

    def verify_health_and_invariants(self) -> tuple[bool, str]:
        if not self._last_operation_ok:
            return (False, self._last_status_message)
        return (True, self._last_status_message)

    def clone(self) -> TerraformConnector:
        """Return a dry-run plan-only TerraformConnector for DigitalTwin simulation."""
        return TerraformConnector(
            self._workdir,
            binary=self._binary,
            dry_run=True,
            allow_destroy=self._allow_destroy,
            timeout_seconds=self._timeout_seconds,
            command_runner=self._command_runner,
            lock_timeout=self._lock_timeout,
            read_tfstate_on_compensation=self._read_tfstate_on_compensation,
        )

    def run_shadow_workload(self) -> tuple[bool, str]:
        return self.verify_health_and_invariants()
