"""Pluggable CI / containerized sandbox test runners for Layer 3 TestingAgent."""

from __future__ import annotations

from pathlib import Path
import shlex
import subprocess
from typing import Any, Callable, Protocol, runtime_checkable

from uag.core.models import InfrastructureConnector


def parse_ci_sandbox_specs(specs: list[str]) -> list[tuple[str, list[str]]]:
    """Parse CLI `--ci-sandbox-cmd` specs ('suite=cmd arg1' or 'cmd arg1')."""
    parsed: list[tuple[str, list[str]]] = []
    for idx, raw in enumerate(specs):
        text = raw.strip()
        if not text:
            raise ValueError("Empty CI sandbox command specification.")
        suite_name: str | None = None
        cmd_str = text
        if "=" in text:
            head, tail = text.split("=", 1)
            if head.strip() and not any(ch.isspace() for ch in head.strip()):
                suite_name = head.strip()
                cmd_str = tail.strip()
        argv = shlex.split(cmd_str)
        if not argv:
            raise ValueError(f"Invalid CI sandbox command specification: '{raw}'")
        resolved_name = suite_name or Path(argv[0]).name or f"suite-{idx + 1}"
        parsed.append((resolved_name, argv))
    return parsed
class SandboxTestRunner(Protocol):
    """Protocol for independent pre-deployment test and SAST execution."""

    def run_tests(
        self, target_id: str, patch_spec: dict[str, Any]
    ) -> tuple[bool, list[str], str]:
        ...


class ConnectorSandboxRunner:
    """Adapts an InfrastructureConnector.run_sandbox_tests() method to SandboxTestRunner."""

    def __init__(self, connector: InfrastructureConnector) -> None:
        self._connector = connector

    def run_tests(
        self, target_id: str, patch_spec: dict[str, Any]
    ) -> tuple[bool, list[str], str]:
        return self._connector.run_sandbox_tests(target_id, patch_spec)


class SubprocessCiSandboxRunner:
    """Executes real CI/pytest/SAST suites in a subprocess or isolated Docker container."""

    def __init__(
        self,
        test_commands: list[tuple[str, list[str]]],
        *,
        workdir: Path | str | None = None,
        timeout_seconds: float = 60.0,
        container_image: str | None = None,
        command_executor: Callable[[list[str], Path, float], tuple[int, str, str]] | None = None,
    ) -> None:
        if not test_commands:
            raise ValueError("SubprocessCiSandboxRunner requires at least one test command.")
        self._test_commands = [(str(name), list(cmd)) for name, cmd in test_commands]
        self._workdir = Path(workdir) if workdir is not None else Path.cwd()
        self._timeout_seconds = max(1.0, float(timeout_seconds))
        self._container_image = container_image
        self._command_executor = command_executor

    def build_command(self, cmd: list[str]) -> list[str]:
        """Wrap command in a hardened read-only network-isolated Docker invocation when configured."""
        if not self._container_image:
            return list(cmd)
        return [
            "docker",
            "run",
            "--rm",
            "--network=none",
            "--read-only",
            "--tmpfs",
            "/tmp",
            "-v",
            f"{self._workdir}:/workspace:ro",
            "-w",
            "/workspace",
            self._container_image,
            *cmd,
        ]

    def _run_one(self, cmd: list[str]) -> tuple[int, str, str]:
        full_cmd = self.build_command(cmd)
        if self._command_executor is not None:
            return self._command_executor(full_cmd, self._workdir, self._timeout_seconds)
        try:
            proc = subprocess.run(
                full_cmd,
                cwd=self._workdir,
                capture_output=True,
                text=True,
                timeout=self._timeout_seconds,
                shell=False,
                check=False,
            )
            return (int(proc.returncode), proc.stdout or "", proc.stderr or "")
        except subprocess.TimeoutExpired:
            return (124, "", f"Command timed out after {self._timeout_seconds:.1f}s")
        except OSError as exc:
            return (127, "", f"Failed to start command: {exc}")

    def run_tests(
        self, target_id: str, patch_spec: dict[str, Any]
    ) -> tuple[bool, list[str], str]:
        suites_executed: list[str] = []
        failures: list[str] = []
        for suite_name, cmd in self._test_commands:
            suites_executed.append(suite_name)
            rc, stdout, stderr = self._run_one(cmd)
            if rc != 0:
                detail = (stderr or stdout or "").strip().splitlines()
                tail = detail[-1] if detail else f"exit code {rc}"
                failures.append(f"{suite_name} failed (rc={rc}): {tail}")
        if failures:
            return (
                False,
                suites_executed,
                f"CI sandbox failed for '{target_id}': {'; '.join(failures)}",
            )
        return (
            True,
            suites_executed,
            f"All CI sandbox suites passed for '{target_id}': {', '.join(suites_executed)}",
        )
