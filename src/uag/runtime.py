"""Runtime assembly wiring Layers 1–5, adapters, and testbed."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from uag.adapters.banking_dora import BankingDoraAdapter
from uag.adapters.base import IndustryAdapter
from uag.core.models import AutonomyLevel, PrincipalType
from uag.layer3_reasoning.llm_provider import (
    ReasoningBackend,
    create_reasoning_backend_from_env,
)
from uag.layer3_reasoning.orchestrator import GovernanceOrchestrator
from uag.layer3_reasoning.sandbox_runner import SandboxTestRunner
from uag.layer4_execution.executor import ControlledExecutor
from uag.layer5_governance.fallback import IndependentFallbackController
from uag.layer5_governance.identity import IdentityRegistry, KeyPair
from uag.layer5_governance.policy import PolicyEngine
from uag.layer5_governance.reference_monitor import ReferenceMonitor
from uag.testbed.banking_env import SimulatedBankingEnvironment


@dataclass
class UagRuntime:
    """Complete wired UAG Platform instance."""

    env: SimulatedBankingEnvironment
    adapter: IndustryAdapter
    identity_registry: IdentityRegistry
    operator_id: str
    operator_keypair: KeyPair | None
    policy_engine: PolicyEngine
    reference_monitor: ReferenceMonitor
    executor: ControlledExecutor
    fallback_controller: IndependentFallbackController
    orchestrator: GovernanceOrchestrator


def create_banking_runtime(
    autonomy_level: AutonomyLevel = AutonomyLevel.L4_CONDITIONAL_AUTONOMY,
    backend: ReasoningBackend | None = None,
    *,
    include_operator_private_key: bool = True,
    require_operator_nonce: bool = False,
    operator_quorum: int = 1,
    audit_storage_path: Path | str | None = None,
    monitor_keypair: KeyPair | None = None,
    require_signed_telemetry: bool = False,
    sandbox_runner: SandboxTestRunner | None = None,
) -> UagRuntime:
    """Instantiate a full, ready-to-run UAG Banking/DORA governance stack."""
    env = SimulatedBankingEnvironment()
    adapter = BankingDoraAdapter()
    registry = IdentityRegistry()

    operator_id = "operator-lead"
    operator_keypair: KeyPair | None = None
    if include_operator_private_key:
        operator_keypair = KeyPair()
        registry.register(
            operator_id,
            PrincipalType.HUMAN_OPERATOR,
            operator_keypair.public_key,
        )

    policy_engine = PolicyEngine(adapter=adapter)
    monitor = ReferenceMonitor(
        identity_registry=registry,
        policy_engine=policy_engine,
        initial_autonomy=autonomy_level,
        monitor_keypair=monitor_keypair,
        audit_storage_path=audit_storage_path,
        require_operator_nonce=require_operator_nonce,
        operator_quorum=operator_quorum,
        require_signed_telemetry=require_signed_telemetry,
    )
    executor = ControlledExecutor(
        monitor_public_key=monitor.public_key,
        connector=env,
        adapter=adapter,
        monitor_audit_sink=monitor,
    )
    fallback = IndependentFallbackController(
        identity_registry=registry,
        reference_monitor=monitor,
        executor=executor,
        connector=env,
        heartbeat_timeout_seconds=2.0,
        adapter=adapter,
    )
    orchestrator = GovernanceOrchestrator(
        connector=env,
        identity_registry=registry,
        reference_monitor=monitor,
        executor=executor,
        adapter=adapter,
        fallback_controller=fallback,
        backend=backend or create_reasoning_backend_from_env(),
        sandbox_runner=sandbox_runner,
    )
    return UagRuntime(
        env=env,
        adapter=adapter,
        identity_registry=registry,
        operator_id=operator_id,
        operator_keypair=operator_keypair,
        policy_engine=policy_engine,
        reference_monitor=monitor,
        executor=executor,
        fallback_controller=fallback,
        orchestrator=orchestrator,
    )
