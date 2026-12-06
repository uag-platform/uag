"""Canonical JSON Schema (Draft 2020-12) definitions for UAG-Core v0.5 protocol artifacts."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from uag.core.models import (
    ActionProposal,
    AuditRecord,
    ComplianceAttestation,
    ExecutionGrant,
    SimulationReport,
    TelemetryReceipt,
    TestAttestation,
)
from uag.layer5_governance.audit import TransparencyCheckpoint

SCHEMA_DRAFT = "https://json-schema.org/draft/2020-12/schema"
SCHEMA_VERSION = "0.5.2"


def _with_header(schema: dict[str, Any], schema_id: str, title: str) -> dict[str, Any]:
    out = dict(schema)
    out["$schema"] = SCHEMA_DRAFT
    out["$id"] = schema_id
    out.setdefault("title", title)
    return out


def build_uag_audit_bundle_schema() -> dict[str, Any]:
    """Return canonical JSON Schema for uag-audit-bundle/v1."""
    audit_record_schema = AuditRecord.model_json_schema()
    checkpoint_schema = TransparencyCheckpoint.model_json_schema()
    defs: dict[str, Any] = {}
    for src in (audit_record_schema, checkpoint_schema):
        if "$defs" in src:
            defs.update(src["$defs"])

    record_ref = {k: v for k, v in audit_record_schema.items() if k != "$defs"}
    checkpoint_ref = {k: v for k, v in checkpoint_schema.items() if k != "$defs"}

    schema: dict[str, Any] = {
        "$schema": SCHEMA_DRAFT,
        "$id": "https://uag.dev/schemas/v0.5/uag-audit-bundle-v1.schema.json",
        "title": "UagAuditBundleV1",
        "description": "Self-contained, offline-verifiable UAG regulatory compliance bundle (uag-audit-bundle/v1).",
        "type": "object",
        "additionalProperties": False,
        "required": [
            "schema_version",
            "exported_at",
            "adapter",
            "frameworks",
            "monitor_public_key_pem",
            "record_count",
            "chain_tip_hash",
            "checkpoint_signature",
            "records",
        ],
        "properties": {
            "schema_version": {"type": "string", "const": "uag-audit-bundle/v1"},
            "exported_at": {"type": "string", "format": "date-time"},
            "adapter": {"type": "string"},
            "frameworks": {"type": "array", "items": {"type": "string"}},
            "monitor_public_key_pem": {"type": "string"},
            "record_count": {"type": "integer", "minimum": 0},
            "chain_tip_hash": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
            "checkpoint_signature": {"type": "string"},
            "records": {"type": "array", "items": record_ref},
            "transparency_anchor": checkpoint_ref,
        },
    }
    if defs:
        schema["$defs"] = defs
    return schema


def get_canonical_schemas() -> dict[str, dict[str, Any]]:
    """Return mapping of artifact filename stem to Draft 2020-12 JSON Schema."""
    models: list[tuple[str, type[Any]]] = [
        ("action-proposal", ActionProposal),
        ("telemetry-receipt", TelemetryReceipt),
        ("simulation-report", SimulationReport),
        ("test-attestation", TestAttestation),
        ("compliance-attestation", ComplianceAttestation),
        ("execution-grant", ExecutionGrant),
        ("audit-record", AuditRecord),
        ("transparency-checkpoint", TransparencyCheckpoint),
    ]
    schemas: dict[str, dict[str, Any]] = {}
    for slug, model_cls in models:
        raw = model_cls.model_json_schema()
        schemas[slug] = _with_header(
            raw,
            f"https://uag.dev/schemas/v0.5/{slug}.schema.json",
            model_cls.__name__,
        )
    schemas["uag-audit-bundle-v1"] = build_uag_audit_bundle_schema()
    return schemas


def export_all_schemas(out_dir: Path | str) -> list[Path]:
    """Write canonical UAG-Core JSON Schema files and index.json into out_dir."""
    target = Path(out_dir)
    target.mkdir(parents=True, exist_ok=True)
    schemas = get_canonical_schemas()
    written: list[Path] = []
    manifest_entries: dict[str, dict[str, str]] = {}

    for slug, schema in sorted(schemas.items()):
        file_path = target / f"{slug}.schema.json"
        file_path.write_text(
            json.dumps(schema, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        written.append(file_path)
        manifest_entries[slug] = {
            "file": file_path.name,
            "$id": str(schema.get("$id", "")),
            "title": str(schema.get("title", slug)),
        }

    index_path = target / "index.json"
    index_payload = {
        "uag_core_version": SCHEMA_VERSION,
        "json_schema_draft": SCHEMA_DRAFT,
        "schemas": manifest_entries,
    }
    index_path.write_text(
        json.dumps(index_payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    written.append(index_path)
    return written


def get_service_openapi_specs() -> dict[str, dict[str, Any]]:
    """Build OpenAPI 3.1.0 schemas for all 4 UAG FastAPI HTTP services."""
    from uag.adapters.cloud_nis2 import CloudNis2Adapter
    from uag.api.app import create_app
    from uag.connectors.otel import OtelTelemetryCollector, create_otlp_receiver_app
    from uag.layer5_governance.identity import IdentityRegistry, KeyPair
    from uag.layer5_governance.policy import PolicyEngine
    from uag.layer5_governance.reference_monitor import ReferenceMonitor
    from uag.services.executor_service import create_executor_app
    from uag.services.monitor_service import create_monitor_app
    from uag.testbed.banking_env import SimulatedBankingEnvironment

    reg = IdentityRegistry()
    mon = ReferenceMonitor(reg, PolicyEngine(adapter=CloudNis2Adapter()))
    mon_app = create_monitor_app(mon)
    exec_app = create_executor_app(
        KeyPair().public_key_pem(),
        SimulatedBankingEnvironment(),
    )
    otel_app = create_otlp_receiver_app(OtelTelemetryCollector())
    cp_app = create_app(None)

    return {
        "monitor-service": mon_app.openapi(),
        "executor-service": exec_app.openapi(),
        "otel-collector": otel_app.openapi(),
        "control-plane": cp_app.openapi(),
    }


def export_all_openapi_specs(out_dir: Path | str) -> list[Path]:
    """Write canonical OpenAPI 3.1.0 specs and index.json for all UAG services."""
    target = Path(out_dir)
    target.mkdir(parents=True, exist_ok=True)
    specs = get_service_openapi_specs()
    written: list[Path] = []
    manifest_entries: dict[str, dict[str, str]] = {}

    for slug, spec in sorted(specs.items()):
        file_path = target / f"{slug}.openapi.json"
        file_path.write_text(
            json.dumps(spec, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        written.append(file_path)
        info = spec.get("info", {})
        manifest_entries[slug] = {
            "file": file_path.name,
            "openapi": str(spec.get("openapi", "")),
            "title": str(info.get("title", slug)),
            "version": str(info.get("version", SCHEMA_VERSION)),
        }

    index_path = target / "index.json"
    index_payload = {
        "uag_core_version": SCHEMA_VERSION,
        "services": manifest_entries,
    }
    index_path.write_text(
        json.dumps(index_payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    written.append(index_path)
    return written
