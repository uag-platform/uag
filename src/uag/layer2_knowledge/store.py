"""KnowledgeStore — operational memory (incidents, LKG snapshots, CVEs, playbooks)."""

from __future__ import annotations

from typing import Any

from uag.core.models import ComponentState, Incident


class KnowledgeStore:
    """Stores architectural memory and historical operational records."""

    def __init__(self) -> None:
        self._incidents: list[Incident] = []
        self._lkg_configs: dict[str, dict[str, Any]] = {}
        self._lkg_versions: dict[str, str] = {}
        self._playbooks: dict[str, str] = {
            "database_unavailable": "Failover primary database cluster to synchronous replica and verify domain invariants.",
            "resource_exhaustion": "Scale target service replicas horizontally within resource bounds.",
            "software_regression": "Rollback faulty release or apply tested patch with invariant verification.",
            "unauthorized_access": "Block offending external principal and audit auth logs.",
            "external_dependency_down": "Enable circuit-breaker degraded mode while keeping core services healthy.",
            "config_dependency_failure": "Restore last-known-good configuration verified against dependency graph.",
            "security_vulnerability": "Develop patch, run independent TestingAgent + DigitalTwin validation, deploy.",
        }

    def record_incidents(self, incidents: list[Incident]) -> None:
        self._incidents.extend(incidents)

    def list_incidents(self, limit: int | None = None) -> list[Incident]:
        if limit is None or limit >= len(self._incidents):
            return list(self._incidents)
        return list(self._incidents[-limit:])

    def snapshot_healthy_baseline(self, components: list[ComponentState]) -> None:
        """Record last-known-good versions and configurations for healthy components."""
        for comp in components:
            if not comp.config.get("bad_config") and not comp.config.get("routing_broken"):
                self._lkg_configs[comp.component_id] = dict(comp.config)
            if not comp.metadata.get("calculation_regression"):
                self._lkg_versions[comp.component_id] = comp.version

    def get_lkg_config(self, component_id: str) -> dict[str, Any]:
        return dict(self._lkg_configs.get(component_id, {}))

    def get_lkg_version(self, component_id: str) -> str | None:
        return self._lkg_versions.get(component_id)

    def get_playbook(self, category: str) -> str | None:
        return self._playbooks.get(category)
