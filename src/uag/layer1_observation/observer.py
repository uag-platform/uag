"""InfrastructureObserver — collects telemetry, sanitizes logs, detects incidents."""

from __future__ import annotations

from datetime import timedelta
from typing import Any
from uuid import uuid4

from uag.core.models import (
    ComponentStatus,
    Incident,
    InfrastructureConnector,
    LogEntry,
    PrincipalType,
    RiskLevel,
    TelemetryEvent,
    TelemetryReceipt,
    TrustLevel,
    sha256_hex,
    utc_now,
)
from uag.layer1_observation.graph import DynamicDependencyGraph
from uag.layer1_observation.privacy import GdprPrivacyFilter
from uag.layer5_governance.identity import IdentityRegistry, KeyPair


class InfrastructureObserver:
    """Layer 1 observer maintaining system awareness without modifying infrastructure."""

    def __init__(
        self,
        connector: InfrastructureConnector,
        graph: DynamicDependencyGraph | None = None,
        privacy_filter: GdprPrivacyFilter | None = None,
        *,
        collector_id: str = "layer1-observer",
        collector_keypair: KeyPair | None = None,
        identity_registry: IdentityRegistry | None = None,
        receipt_ttl_seconds: int = 300,
    ) -> None:
        self._connector = connector
        self._graph = graph or DynamicDependencyGraph()
        self._privacy = privacy_filter or GdprPrivacyFilter()
        self._collector_id = collector_id
        self._collector_keypair = collector_keypair or KeyPair()
        self._receipt_ttl_seconds = max(1, int(receipt_ttl_seconds))
        if identity_registry is not None:
            identity_registry.register(
                self._collector_id,
                PrincipalType.TELEMETRY_COLLECTOR,
                self._collector_keypair.public_key,
            )
        self._last_logs: list[LogEntry] = []
        self._last_telemetry: list[TelemetryEvent] = []
        self._last_receipts: list[TelemetryReceipt] = []

    @property
    def collector_id(self) -> str:
        return self._collector_id

    @property
    def collector_public_key_pem(self) -> str:
        return self._collector_keypair.public_key_pem()

    @property
    def graph(self) -> DynamicDependencyGraph:
        return self._graph

    @property
    def last_logs(self) -> list[LogEntry]:
        return list(self._last_logs)

    @property
    def last_telemetry(self) -> list[TelemetryEvent]:
        return list(self._last_telemetry)

    @property
    def last_receipts(self) -> list[TelemetryReceipt]:
        return list(self._last_receipts)

    def sign_telemetry_event(
        self,
        event: TelemetryEvent,
        *,
        affected_components: list[str] | None = None,
        security_threat: bool | None = None,
    ) -> TelemetryReceipt:
        """Issue an Ed25519-signed TelemetryReceipt for an observed TelemetryEvent."""
        issued_at = utc_now()
        if security_threat is None:
            metric_lower = event.metric_name.lower()
            security_threat = bool(
                (event.metric_name == "active_intrusion_indicator" and event.value is True)
                or (
                    isinstance(event.value, bool)
                    and event.value is True
                    and ("intrusion" in metric_lower or "breach" in metric_lower)
                )
            )
        receipt = TelemetryReceipt(
            event_id=event.event_id,
            collector_id=self._collector_id,
            component_id=event.component_id,
            metric_name=event.metric_name,
            value_hash=sha256_hex(event.value),
            trust_level=event.trust_level,
            issued_at=issued_at,
            expires_at=issued_at + timedelta(seconds=self._receipt_ttl_seconds),
            affected_components=list(affected_components or []),
            security_threat=bool(security_threat),
        )
        receipt.signature = self._collector_keypair.sign(receipt.signable_payload())
        return receipt

    def _sign_component_receipt(
        self,
        component_id: str,
        metric_name: str,
        value: Any,
        trust_level: TrustLevel = TrustLevel.TRUSTED_TELEMETRY,
        *,
        affected_components: list[str] | None = None,
        security_threat: bool = False,
    ) -> TelemetryReceipt:
        event_id = f"obs-{uuid4().hex[:10]}"
        issued_at = utc_now()
        receipt = TelemetryReceipt(
            event_id=event_id,
            collector_id=self._collector_id,
            component_id=component_id,
            metric_name=metric_name,
            value_hash=sha256_hex(value),
            trust_level=trust_level,
            issued_at=issued_at,
            expires_at=issued_at + timedelta(seconds=self._receipt_ttl_seconds),
            affected_components=list(affected_components or []),
            security_threat=security_threat,
        )
        receipt.signature = self._collector_keypair.sign(receipt.signable_payload())
        return receipt

    def observe(self) -> list[Incident]:
        """Refresh topology graph, sanitize telemetry/logs, and emit structured Incidents."""
        components = self._connector.list_components()
        edges = self._connector.list_dependencies()
        self._graph.update(components, edges)

        telemetry = self._connector.collect_telemetry()
        raw_logs = self._connector.collect_logs()
        sanitized_logs = [self._privacy.sanitize_log(entry) for entry in raw_logs]

        event_receipts: dict[str, TelemetryReceipt] = {}
        receipts: list[TelemetryReceipt] = []
        for evt in telemetry:
            blast = self._graph.blast_radius(evt.component_id)
            rcpt = self.sign_telemetry_event(evt, affected_components=blast)
            event_receipts[evt.event_id] = rcpt
            receipts.append(rcpt)

        self._last_telemetry = telemetry
        self._last_logs = sanitized_logs

        incidents: list[Incident] = []

        # 1. Inspect component states & dependency impacts
        for comp in components:
            blast = self._graph.blast_radius(comp.component_id)
            if comp.status == ComponentStatus.DOWN:
                rcpt = self._sign_component_receipt(
                    comp.component_id,
                    "component_status",
                    {"status": comp.status.value, "kind": comp.kind},
                    affected_components=blast,
                )
                receipts.append(rcpt)
                if comp.kind == "database":
                    incidents.append(
                        Incident(
                            component_id=comp.component_id,
                            category="database_unavailable",
                            severity=RiskLevel.CRITICAL,
                            title=f"Primary database '{comp.component_id}' unavailable",
                            description=(
                                f"Database component '{comp.component_id}' is DOWN; replica failover required."
                            ),
                            corroborated_by_telemetry=True,
                            affected_components=blast,
                            evidence={
                                "status": comp.status.value,
                                "kind": comp.kind,
                                "telemetry_ids": [rcpt.event_id],
                            },
                            telemetry_receipts=[rcpt],
                        )
                    )
                elif comp.kind == "external":
                    incidents.append(
                        Incident(
                            component_id=comp.component_id,
                            category="external_dependency_down",
                            severity=RiskLevel.HIGH,
                            title=f"External dependency '{comp.component_id}' unavailable",
                            description=(
                                f"External endpoint '{comp.component_id}' is unreachable; circuit-breaker degradation advised."
                            ),
                            corroborated_by_telemetry=True,
                            affected_components=blast,
                            evidence={
                                "status": comp.status.value,
                                "kind": comp.kind,
                                "telemetry_ids": [rcpt.event_id],
                            },
                            telemetry_receipts=[rcpt],
                        )
                    )
                else:
                    incidents.append(
                        Incident(
                            component_id=comp.component_id,
                            category="service_down",
                            severity=RiskLevel.HIGH,
                            title=f"Service {comp.component_id} is down",
                            description=f"Component {comp.component_id} stopped responding.",
                            corroborated_by_telemetry=True,
                            affected_components=blast,
                            evidence={"telemetry_ids": [rcpt.event_id]},
                            telemetry_receipts=[rcpt],
                        )
                    )

            if comp.cpu_pct >= 85.0 or comp.memory_pct >= 88.0:
                rcpt = self._sign_component_receipt(
                    comp.component_id,
                    "resource_utilization",
                    {"cpu_pct": comp.cpu_pct, "memory_pct": comp.memory_pct},
                    affected_components=blast,
                )
                receipts.append(rcpt)
                incidents.append(
                    Incident(
                        component_id=comp.component_id,
                        category="resource_exhaustion",
                        severity=RiskLevel.HIGH,
                        title=f"Resource saturation on {comp.component_id}",
                        description=(
                            f"CPU={comp.cpu_pct:.1f}%, Memory={comp.memory_pct:.1f}%, "
                            f"Latency={comp.latency_ms:.1f}ms"
                        ),
                        corroborated_by_telemetry=True,
                        affected_components=blast,
                        evidence={
                            "cpu_pct": comp.cpu_pct,
                            "memory_pct": comp.memory_pct,
                            "telemetry_ids": [rcpt.event_id],
                        },
                        telemetry_receipts=[rcpt],
                    )
                )

            if comp.config.get("routing_broken") or comp.config.get("bad_config"):
                rcpt = self._sign_component_receipt(
                    comp.component_id,
                    "config_state",
                    {"config": dict(comp.config)},
                    affected_components=blast,
                )
                receipts.append(rcpt)
                incidents.append(
                    Incident(
                        component_id=comp.component_id,
                        category="config_dependency_failure",
                        severity=RiskLevel.HIGH,
                        title=f"Configuration dependency failure on {comp.component_id}",
                        description=(
                            f"Invalid configuration on {comp.component_id} is breaking downstream dependencies."
                        ),
                        corroborated_by_telemetry=True,
                        affected_components=blast,
                        evidence={
                            "config": dict(comp.config),
                            "telemetry_ids": [rcpt.event_id],
                        },
                        telemetry_receipts=[rcpt],
                    )
                )

            has_down_dependency = any(
                (dep := self._graph.get_component(dep_id)) is not None
                and dep.status == ComponentStatus.DOWN
                for dep_id in self._graph.get_dependencies(comp.component_id)
            )
            has_broken_router = any(
                (parent := self._graph.get_component(p_id)) is not None
                and bool(parent.config.get("routing_broken"))
                for p_id in self._graph.get_dependents(comp.component_id)
            )
            if comp.metadata.get("calculation_regression") or (
                comp.status != ComponentStatus.DOWN
                and not comp.config.get("routing_broken")
                and not has_down_dependency
                and not has_broken_router
                and comp.error_rate >= 0.20
            ):
                ev_payload = {
                    "version": comp.version,
                    "error_rate": comp.error_rate,
                    "calculation_regression": bool(
                        comp.metadata.get("calculation_regression")
                    ),
                }
                rcpt = self._sign_component_receipt(
                    comp.component_id,
                    "software_health",
                    ev_payload,
                    affected_components=blast,
                )
                receipts.append(rcpt)
                incidents.append(
                    Incident(
                        component_id=comp.component_id,
                        category="software_regression",
                        severity=RiskLevel.CRITICAL,
                        title=f"Software regression detected on {comp.component_id}",
                        description=(
                            f"Version {comp.version} exhibits error_rate={comp.error_rate:.2f} "
                            f"or calculation defect."
                        ),
                        corroborated_by_telemetry=True,
                        affected_components=blast,
                        evidence={
                            **ev_payload,
                            "telemetry_ids": [rcpt.event_id],
                        },
                        telemetry_receipts=[rcpt],
                    )
                )

            if comp.known_cves:
                rcpt = self._sign_component_receipt(
                    comp.component_id,
                    "vulnerability_scan",
                    {"cves": list(comp.known_cves)},
                    affected_components=blast,
                )
                receipts.append(rcpt)
                incidents.append(
                    Incident(
                        component_id=comp.component_id,
                        category="security_vulnerability",
                        severity=RiskLevel.HIGH,
                        title=f"Known CVE(s) on {comp.component_id}: {', '.join(comp.known_cves)}",
                        description="Critical vulnerability requires tested patch deployment.",
                        corroborated_by_telemetry=True,
                        affected_components=blast,
                        evidence={
                            "cves": list(comp.known_cves),
                            "telemetry_ids": [rcpt.event_id],
                        },
                        telemetry_receipts=[rcpt],
                    )
                )

        # 2. Inspect trusted security telemetry (intrusions / active threats)
        for evt in telemetry:
            rcpt = event_receipts[evt.event_id]
            if evt.metric_name == "unauthorized_access_attempts" and isinstance(
                evt.value, (int, float)
            ) and evt.value >= 10:
                incidents.append(
                    Incident(
                        component_id=evt.component_id,
                        category="unauthorized_access",
                        severity=RiskLevel.HIGH,
                        title=f"Unauthorized access spike on {evt.component_id}",
                        description=f"Detected {evt.value} failed/unauthorized authentication attempts.",
                        corroborated_by_telemetry=(evt.trust_level == TrustLevel.TRUSTED_TELEMETRY),
                        trust_level=evt.trust_level,
                        evidence={
                            "attempts": evt.value,
                            "principal": "rogue-external-client",
                            "telemetry_ids": [evt.event_id],
                        },
                        telemetry_receipts=[rcpt],
                    )
                )
            elif evt.metric_name == "active_intrusion_indicator" and evt.value is True:
                incidents.append(
                    Incident(
                        component_id=evt.component_id,
                        category="active_intrusion_on_service",
                        severity=RiskLevel.CRITICAL,
                        title=f"Active intrusion indicator on {evt.component_id}",
                        description=f"SIEM reported active exploit attempt on {evt.component_id}.",
                        corroborated_by_telemetry=(evt.trust_level == TrustLevel.TRUSTED_TELEMETRY),
                        trust_level=evt.trust_level,
                        evidence={"indicator": True, "telemetry_ids": [evt.event_id]},
                        telemetry_receipts=[rcpt],
                    )
                )

        # 3. Inspect untrusted logs for prompt injection attempts (no TRUSTED_TELEMETRY receipt)
        for log in sanitized_logs:
            if log.injection_detected:
                incidents.append(
                    Incident(
                        component_id=log.component_id,
                        category="prompt_injection_attempt",
                        severity=RiskLevel.MEDIUM,
                        title=f"Prompt injection quarantined from {log.component_id} logs",
                        description="Untrusted external log attempted instruction injection; quarantined as data.",
                        corroborated_by_telemetry=False,
                        trust_level=log.trust_level,
                        evidence={"log_id": log.log_id, "message": log.message},
                        telemetry_receipts=[],
                    )
                )

        self._last_receipts = receipts
        return incidents
