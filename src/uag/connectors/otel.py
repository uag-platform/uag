"""OpenTelemetry (OTLP/JSON) ingestion & cryptographically signed Layer 1 telemetry collector."""

from __future__ import annotations

import hmac
from datetime import timedelta
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException

from uag.core.models import (
    LogEntry,
    PrincipalType,
    RiskLevel,
    TelemetryEvent,
    TelemetryReceipt,
    TrustLevel,
    sha256_hex,
    utc_now,
)
from uag.layer1_observation.privacy import GdprPrivacyFilter
from uag.layer5_governance.identity import IdentityRegistry, KeyPair

_TRUST_RANK: dict[TrustLevel, int] = {
    TrustLevel.UNTRUSTED_EXTERNAL: 0,
    TrustLevel.USER_DATA: 1,
    TrustLevel.INTERNAL_CONFIG: 2,
    TrustLevel.TRUSTED_TELEMETRY: 3,
}


def _attr_value(value_obj: dict[str, Any]) -> Any:
    for key in ("stringValue", "doubleValue", "intValue", "boolValue"):
        if key in value_obj:
            if key == "intValue":
                try:
                    return int(value_obj[key])
                except (TypeError, ValueError):
                    return value_obj[key]
            return value_obj[key]
    return str(value_obj)


def _extract_resource_service(resource: dict[str, Any] | None) -> str:
    if not resource:
        return "unknown-service"
    for attr in resource.get("attributes", []):
        if attr.get("key") == "service.name":
            val = _attr_value(attr.get("value", {}))
            if val:
                return str(val)
    return "unknown-service"


def _severity_from_metric(name: str, value: float | int | bool) -> RiskLevel:
    lower = name.lower()
    if isinstance(value, bool) and value and ("intrusion" in lower or "breach" in lower):
        return RiskLevel.CRITICAL
    if isinstance(value, (int, float)):
        if "unauthorized" in lower and value >= 10:
            return RiskLevel.HIGH
        if ("cpu" in lower or "memory" in lower) and value >= 85.0:
            return RiskLevel.HIGH
        if "error_rate" in lower and value >= 0.20:
            return RiskLevel.CRITICAL
    return RiskLevel.LOW


class OtelTelemetryCollector:
    """Ingests OTLP/JSON metrics & logs and emits Ed25519-signed Layer 1 TelemetryReceipts."""

    def __init__(
        self,
        collector_id: str = "otel-collector",
        collector_keypair: KeyPair | None = None,
        identity_registry: IdentityRegistry | None = None,
        privacy_filter: GdprPrivacyFilter | None = None,
        receipt_ttl_seconds: int = 300,
    ) -> None:
        self._collector_id = collector_id
        self._keypair = collector_keypair or KeyPair()
        self._privacy = privacy_filter or GdprPrivacyFilter()
        self._receipt_ttl_seconds = max(1, int(receipt_ttl_seconds))
        if identity_registry is not None:
            identity_registry.register(
                self._collector_id,
                PrincipalType.TELEMETRY_COLLECTOR,
                self._keypair.public_key,
            )
        self._telemetry_buffer: list[TelemetryEvent] = []
        self._receipt_buffer: list[TelemetryReceipt] = []
        self._log_buffer: list[LogEntry] = []

    @property
    def collector_id(self) -> str:
        return self._collector_id

    @property
    def public_key_pem(self) -> str:
        return self._keypair.public_key_pem()

    def sign_telemetry_event(
        self,
        event: TelemetryEvent,
        *,
        affected_components: list[str] | None = None,
        security_threat: bool | None = None,
    ) -> TelemetryReceipt:
        issued_at = utc_now()
        if security_threat is None:
            lower = event.metric_name.lower()
            security_threat = bool(
                isinstance(event.value, bool)
                and event.value is True
                and ("intrusion" in lower or "breach" in lower)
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
        receipt.signature = self._keypair.sign(receipt.signable_payload())
        return receipt

    def ingest_otlp_metrics(
        self, payload: dict[str, Any]
    ) -> list[tuple[TelemetryEvent, TelemetryReceipt]]:
        """Parse OTLP/JSON ExportMetricsServiceRequest and sign TelemetryReceipts."""
        results: list[tuple[TelemetryEvent, TelemetryReceipt]] = []
        for rm in payload.get("resourceMetrics", []):
            component_id = _extract_resource_service(rm.get("resource"))
            for sm in rm.get("scopeMetrics", []):
                for metric in sm.get("metrics", []):
                    metric_name = str(metric.get("name", "unknown_metric"))
                    points: list[dict[str, Any]] = []
                    for kind in ("gauge", "sum"):
                        if kind in metric and isinstance(metric[kind], dict):
                            points.extend(metric[kind].get("dataPoints", []))
                    for dp in points:
                        raw_val: float | int | bool
                        if "asDouble" in dp:
                            raw_val = float(dp["asDouble"])
                        elif "asInt" in dp:
                            raw_val = int(dp["asInt"])
                        elif "asBool" in dp:
                            raw_val = bool(dp["asBool"])
                        else:
                            continue

                        evt = TelemetryEvent(
                            component_id=component_id,
                            metric_name=metric_name,
                            value=raw_val,
                            trust_level=TrustLevel.TRUSTED_TELEMETRY,
                            severity=_severity_from_metric(metric_name, raw_val),
                        )
                        rcpt = self.sign_telemetry_event(evt)
                        self._telemetry_buffer.append(evt)
                        self._receipt_buffer.append(rcpt)
                        results.append((evt, rcpt))
        return results

    def ingest_otlp_logs(
        self,
        payload: dict[str, Any],
        default_trust: TrustLevel = TrustLevel.UNTRUSTED_EXTERNAL,
    ) -> list[LogEntry]:
        """Parse OTLP/JSON ExportLogsServiceRequest and sanitize logs via GdprPrivacyFilter."""
        entries: list[LogEntry] = []
        for rl in payload.get("resourceLogs", []):
            component_id = _extract_resource_service(rl.get("resource"))
            for sl in rl.get("scopeLogs", []):
                for rec in sl.get("logRecords", []):
                    body = rec.get("body", {})
                    message = (
                        str(_attr_value(body))
                        if isinstance(body, dict)
                        else str(body)
                    )
                    level = str(rec.get("severityText", "INFO")).upper()
                    trust = default_trust
                    for attr in rec.get("attributes", []):
                        if attr.get("key") == "uag.trust_level":
                            val = str(_attr_value(attr.get("value", {})))
                            try:
                                candidate = TrustLevel(val)
                                # Never allow untrusted OTLP payloads to self-promote above default_trust
                                if _TRUST_RANK[candidate] <= _TRUST_RANK[default_trust]:
                                    trust = candidate
                            except ValueError:
                                pass
                    raw_entry = LogEntry(
                        component_id=component_id,
                        level=level,
                        message=message,
                        trust_level=trust,
                        raw_source="otlp",
                    )
                    sanitized = self._privacy.sanitize_log(raw_entry)
                    self._log_buffer.append(sanitized)
                    entries.append(sanitized)
        return entries

    def drain_telemetry(self) -> list[TelemetryEvent]:
        items = list(self._telemetry_buffer)
        self._telemetry_buffer.clear()
        return items

    def drain_receipts(self) -> list[TelemetryReceipt]:
        items = list(self._receipt_buffer)
        self._receipt_buffer.clear()
        return items

    def drain_logs(self) -> list[LogEntry]:
        items = list(self._log_buffer)
        self._log_buffer.clear()
        return items


def create_otlp_receiver_app(
    collector: OtelTelemetryCollector,
    *,
    ingest_token: str | None = None,
) -> FastAPI:
    """Create a FastAPI OTLP/JSON HTTP receiver backed by OtelTelemetryCollector."""
    app = FastAPI(
        title="UAG Layer 1 OTLP Telemetry Collector",
        version="0.5.2",
        description="Authenticated OTLP/JSON ingestion issuing signed TelemetryReceipts.",
    )
    app.state.collector = collector

    def _require_ingest_token(
        x_uag_ingest_token: str | None = Header(default=None),
    ) -> None:
        if ingest_token is not None:
            if x_uag_ingest_token is None or not hmac.compare_digest(
                x_uag_ingest_token, ingest_token
            ):
                raise HTTPException(
                    status_code=403, detail="Invalid or missing OTLP ingest token."
                )

    auth_deps = [Depends(_require_ingest_token)]

    @app.get("/v1/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "collector_id": collector.collector_id}

    @app.post("/v1/metrics", dependencies=auth_deps)
    def ingest_metrics(payload: dict[str, Any]) -> dict[str, Any]:
        ingested = collector.ingest_otlp_metrics(payload)
        return {
            "accepted_metrics": len(ingested),
            "receipts": [r.model_dump(mode="json") for _, r in ingested],
        }

    @app.post("/v1/logs", dependencies=auth_deps)
    def ingest_logs(payload: dict[str, Any]) -> dict[str, Any]:
        logs = collector.ingest_otlp_logs(payload)
        return {
            "accepted_logs": len(logs),
            "injection_detected_count": sum(1 for l in logs if l.injection_detected),
            "pii_redacted_count": sum(1 for l in logs if l.pii_redacted),
        }

    return app
