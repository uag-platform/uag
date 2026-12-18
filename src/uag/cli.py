"""CLI entry point for UAG Platform."""

from __future__ import annotations

import argparse
import json
import os
import ssl
import sys
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import FastAPI

from uag.adapters.banking_dora import BankingDoraAdapter
from uag.adapters.base import IndustryAdapter
from uag.adapters.cedar import CedarIndustryAdapter
from uag.adapters.cloud_nis2 import CloudNis2Adapter
from uag.adapters.opa import OpaIndustryAdapter
from uag.api.app import create_app
from uag.benchmarks.runner import (
    format_benchmark_table,
    run_adversarial_scenarios,
    run_all_scenarios,
    run_scenario,
)
from uag.connectors.argocd import ArgoCdConnector
from uag.connectors.kubernetes import KubernetesConnector
from uag.connectors.mcp_proxy import (
    HttpMcpUpstream,
    McpGovernanceProxy,
    McpToolConnector,
    McpUpstreamTransport,
    StdioMcpUpstream,
)
from uag.connectors.otel import OtelTelemetryCollector, create_otlp_receiver_app
from uag.connectors.terraform import TerraformConnector
from uag.core.models import AgentRole, AutonomyLevel, InfrastructureConnector, PrincipalType
from uag.core.schemas import export_all_openapi_specs, export_all_schemas
from uag.layer3_reasoning.sandbox_runner import (
    SubprocessCiSandboxRunner,
    parse_ci_sandbox_specs,
)
from uag.layer4_execution.executor import SqliteExecutionStateStore
from uag.layer5_governance.audit import AuditLedger, RekorTransparencyAnchor, TransparencyAnchor
from uag.layer5_governance.identity import EncryptedFileKeyStore, IdentityRegistry
from uag.layer5_governance.policy import PolicyEngine
from uag.layer5_governance.reference_monitor import ReferenceMonitor
from uag.layer5_governance.spiffe import (
    SpiffeBundleWatcher,
    SpiffeTrustPolicy,
    parse_spiffe_id,
)
from uag.runtime import create_banking_runtime
from uag.services.clients import RemoteControlledExecutorClient, RemoteReferenceMonitorClient
from uag.services.executor_service import create_executor_app
from uag.services.monitor_service import create_monitor_app
from uag.services.tls_asgi import TlsPeerCertH11Protocol
from uag.testbed.banking_env import SimulatedBankingEnvironment


def _resolve_adapter(name: str) -> IndustryAdapter:
    normalized = name.strip().lower()
    if normalized == "banking-dora":
        return BankingDoraAdapter()
    if normalized == "cloud-nis2":
        return CloudNis2Adapter()
    raise ValueError(f"Unsupported adapter '{name}'. Valid: banking-dora, cloud-nis2")


def _parse_bootstrap_binding(spec: str) -> tuple[str, Path]:
    if ":" not in spec:
        raise ValueError(
            f"Invalid bootstrap binding '{spec}'; expected '<principal_id>:<pubkey_pem_path>'."
        )
    principal_id, pem_path = spec.split(":", 1)
    principal_id = principal_id.strip()
    if not principal_id or not pem_path.strip():
        raise ValueError(
            f"Invalid bootstrap binding '{spec}'; expected '<principal_id>:<pubkey_pem_path>'."
        )
    return (principal_id, Path(pem_path.strip()))


def _parse_bootstrap_agent(spec: str) -> tuple[str, AgentRole, Path]:
    parts = spec.split(":", 2)
    if len(parts) != 3:
        raise ValueError(
            f"Invalid agent bootstrap binding '{spec}'; expected '<agent_id>:<role>:<pubkey_pem_path>'."
        )
    agent_id = parts[0].strip()
    role_raw = parts[1].strip()
    pem_path = parts[2].strip()
    if not agent_id or not role_raw or not pem_path:
        raise ValueError(
            f"Invalid agent bootstrap binding '{spec}'; expected '<agent_id>:<role>:<pubkey_pem_path>'."
        )
    return (agent_id, AgentRole(role_raw), Path(pem_path))


def build_uvicorn_ssl_kwargs(args: argparse.Namespace) -> dict[str, Any]:
    """Build uvicorn TLS/mTLS kwargs and enforce client-cert verification when CA certs are given."""
    certfile = getattr(args, "ssl_certfile", None)
    keyfile = getattr(args, "ssl_keyfile", None)
    ca_certs = getattr(args, "ssl_ca_certs", None)
    require_mtls = bool(getattr(args, "require_mtls", False))

    if require_mtls or ca_certs:
        if not certfile or not keyfile or not ca_certs:
            raise ValueError(
                "mTLS requires --ssl-certfile, --ssl-keyfile, and --ssl-ca-certs together."
            )
    elif bool(certfile) != bool(keyfile):
        raise ValueError("TLS requires both --ssl-certfile and --ssl-keyfile.")

    ssl_kwargs: dict[str, Any] = {}
    if certfile and keyfile:
        ssl_kwargs["ssl_certfile"] = certfile
        ssl_kwargs["ssl_keyfile"] = keyfile
        ssl_kwargs["http"] = TlsPeerCertH11Protocol
    if ca_certs:
        ssl_kwargs["ssl_ca_certs"] = ca_certs
        ssl_kwargs["ssl_cert_reqs"] = ssl.CERT_REQUIRED
    return ssl_kwargs


def build_control_plane_app_from_args(args: argparse.Namespace) -> FastAPI:
    """Construct hardened FastAPI control plane from CLI args (embedded or remote mode)."""
    dev_mode = bool(getattr(args, "dev", False))
    api_token = getattr(args, "api_token", None)
    if not api_token and not dev_mode:
        raise ValueError(
            "--api-token (or UAG_API_TOKEN) is required for serve unless --dev is specified."
        )
    rate_limit = int(getattr(args, "challenge_rate_limit", 30))
    monitor_url = getattr(args, "monitor_url", None)
    if monitor_url:
        monitor_token = getattr(args, "monitor_service_token", None)
        executor_url = getattr(args, "executor_url", None)
        executor_token = getattr(args, "executor_service_token", None)
        if not dev_mode:
            if not monitor_token:
                raise ValueError(
                    "--monitor-service-token (or UAG_MONITOR_SERVICE_TOKEN) is required with --monitor-url unless --dev is specified."
                )
            if executor_url and not executor_token:
                raise ValueError(
                    "--executor-service-token (or UAG_EXECUTOR_SERVICE_TOKEN) is required with --executor-url unless --dev is specified."
                )
            if executor_url and executor_token == monitor_token:
                raise ValueError(
                    "--executor-service-token and --monitor-service-token must be distinct outside --dev."
                )
        ssl_certfile = getattr(args, "ssl_certfile", None)
        ssl_keyfile = getattr(args, "ssl_keyfile", None)
        ssl_ca_certs = getattr(args, "ssl_ca_certs", None)
        tls_verify: bool | str = ssl_ca_certs if ssl_ca_certs else True
        tls_cert: tuple[str, str] | None = (
            (ssl_certfile, ssl_keyfile) if ssl_certfile and ssl_keyfile else None
        )
        mon_client = RemoteReferenceMonitorClient(
            monitor_url,
            service_token=monitor_token,
            verify=tls_verify,
            cert=tls_cert,
        )
        exec_client = (
            RemoteControlledExecutorClient(
                executor_url,
                service_token=executor_token,
                verify=tls_verify,
                cert=tls_cert,
            )
            if executor_url
            else None
        )
        adapter = _resolve_adapter(getattr(args, "adapter", "banking-dora"))
        return create_app(
            None,
            allow_dev_operator_registration=False,
            api_token=api_token,
            dev_mode=dev_mode,
            challenge_rate_limit_per_minute=rate_limit,
            monitor_client=mon_client,
            executor_client=exec_client,
            adapter=adapter,
        )

    autonomy = AutonomyLevel(int(getattr(args, "autonomy_level", 2)))
    sandbox_runner = _build_ci_sandbox_runner(args)
    rt = create_banking_runtime(
        autonomy_level=autonomy,
        include_operator_private_key=False,
        require_operator_nonce=True,
        sandbox_runner=sandbox_runner,
    )
    return create_app(
        rt,
        allow_dev_operator_registration=dev_mode,
        api_token=api_token,
        dev_mode=dev_mode,
        challenge_rate_limit_per_minute=rate_limit,
    )


def _build_spiffe_policy(
    args: argparse.Namespace,
    *,
    dev_mode: bool,
    allowed_ids_attr: str = "spiffe_allowed_ids",
) -> SpiffeTrustPolicy | None:
    trust_domain = getattr(args, "spiffe_trust_domain", None)
    ca_cert_path = getattr(args, "spiffe_ca_cert", None)
    raw_allowed = getattr(args, allowed_ids_attr, None) or []
    flat_ids = [
        item.strip()
        for entry in raw_allowed
        for item in str(entry).split(",")
        if item.strip()
    ]
    if (ca_cert_path or flat_ids) and not trust_domain:
        raise ValueError(
            "--spiffe-trust-domain is required when SPIFFE CA or allowed IDs are configured."
        )
    if not trust_domain:
        return None
    canonical_ids = frozenset(parse_spiffe_id(item).spiffe_id for item in flat_ids)
    if not canonical_ids and not dev_mode:
        raise ValueError(
            f"--{allowed_ids_attr.replace('_', '-')} is required with --spiffe-trust-domain unless --dev is specified."
        )
    ca_pem = (
        Path(ca_cert_path).read_text(encoding="utf-8") if ca_cert_path else None
    )
    bundle_watcher = SpiffeBundleWatcher(ca_cert_path) if ca_cert_path else None
    raw_cidrs = getattr(args, "spiffe_trusted_proxy_cidr", None) or []
    trusted_cidrs = tuple(
        item.strip()
        for entry in raw_cidrs
        for item in str(entry).split(",")
        if item.strip()
    )
    require_direct_tls = bool(getattr(args, "spiffe_require_direct_tls", False))
    if not dev_mode and not require_direct_tls and not trusted_cidrs:
        raise ValueError(
            "--spiffe-trust-domain requires either --spiffe-require-direct-tls "
            "(with --require-mtls) or --spiffe-trusted-proxy-cidr unless --dev is specified."
        )
    return SpiffeTrustPolicy(
        trust_domain=str(trust_domain).strip().lower(),
        allowed_spiffe_ids=canonical_ids,
        ca_cert_pem=ca_pem,
        require_direct_tls=require_direct_tls,
        trusted_proxy_cidrs=trusted_cidrs,
        allow_any_proxy_headers=(
            dev_mode and not require_direct_tls and not trusted_cidrs
        ),
        ca_bundle_watcher=bundle_watcher,
    )


def _build_ci_sandbox_runner(args: argparse.Namespace) -> SubprocessCiSandboxRunner | None:
    raw_cmds = getattr(args, "ci_sandbox_cmd", None) or []
    if not raw_cmds:
        return None
    specs = parse_ci_sandbox_specs(list(raw_cmds))
    return SubprocessCiSandboxRunner(
        specs,
        workdir=getattr(args, "ci_sandbox_workdir", None),
        timeout_seconds=float(getattr(args, "ci_sandbox_timeout", 60.0)),
        container_image=getattr(args, "ci_sandbox_image", None),
    )


def build_monitor_service_from_args(args: argparse.Namespace) -> tuple[FastAPI, ReferenceMonitor]:
    """Construct hardened Layer 5 ReferenceMonitor FastAPI app from CLI args."""
    dev_mode = bool(getattr(args, "dev", False))
    monitor_token = getattr(args, "monitor_service_token", None) or getattr(
        args, "service_token", None
    )
    audit_token = getattr(args, "executor_audit_token", None)
    spiffe_policy = _build_spiffe_policy(args, dev_mode=dev_mode)
    audit_raw = getattr(args, "spiffe_audit_allowed_ids", None) or []
    audit_spiffe_policy = (
        _build_spiffe_policy(args, dev_mode=dev_mode, allowed_ids_attr="spiffe_audit_allowed_ids")
        if audit_raw
        else None
    )
    if not monitor_token and spiffe_policy is None and not dev_mode:
        raise ValueError(
            "--monitor-service-token / --service-token (or --spiffe-trust-domain) "
            "is required for serve-monitor unless --dev is specified."
        )

    passphrase = getattr(args, "key_passphrase", None)
    key_file = getattr(args, "key_file", None)
    if key_file and not passphrase:
        if dev_mode:
            passphrase = "uag-dev-passphrase"
        else:
            raise ValueError(
                "--key-passphrase (or UAG_MONITOR_KEY_PASSPHRASE) is required with --key-file unless --dev is specified."
            )

    adapter = _resolve_adapter(getattr(args, "adapter", "banking-dora"))
    opa_url = getattr(args, "opa_url", None)
    if opa_url:
        adapter = OpaIndustryAdapter(
            opa_url,
            policy_path=getattr(args, "opa_policy_path", "uag/authz"),
            base_adapter=adapter,
            fail_mode=getattr(args, "opa_fail_mode", "deny"),
        )
    cedar_url = getattr(args, "cedar_url", None)
    if cedar_url:
        adapter = CedarIndustryAdapter(
            cedar_url,
            endpoint_path=getattr(args, "cedar_endpoint_path", "/v1/is_authorized"),
            base_adapter=adapter,
            fail_mode=getattr(args, "cedar_fail_mode", "deny"),
            bearer_token=getattr(args, "cedar_token", None),
        )
    rekor_url = getattr(args, "rekor_url", None)
    transparency_anchor: TransparencyAnchor | None = (
        RekorTransparencyAnchor(rekor_url) if rekor_url else None
    )
    identity_db = getattr(args, "identity_db", None)
    registry = IdentityRegistry(storage_path=identity_db)

    for spec in getattr(args, "bootstrap_operator", []) or []:
        op_id, pem_path = _parse_bootstrap_binding(spec)
        registry.register_pem(
            op_id, PrincipalType.HUMAN_OPERATOR, pem_path.read_text(encoding="utf-8")
        )
    for spec in getattr(args, "bootstrap_collector", []) or []:
        col_id, pem_path = _parse_bootstrap_binding(spec)
        registry.register_pem(
            col_id, PrincipalType.TELEMETRY_COLLECTOR, pem_path.read_text(encoding="utf-8")
        )
    for spec in getattr(args, "bootstrap_twin", []) or []:
        twin_id, pem_path = _parse_bootstrap_binding(spec)
        registry.register_pem(
            twin_id, PrincipalType.DIGITAL_TWIN, pem_path.read_text(encoding="utf-8")
        )
    for spec in getattr(args, "bootstrap_agent", []) or []:
        agent_id, role, pem_path = _parse_bootstrap_agent(spec)
        registry.register_pem(
            agent_id,
            PrincipalType.AGENT,
            pem_path.read_text(encoding="utf-8"),
            role=role,
        )

    keypair = (
        EncryptedFileKeyStore.load_or_create(key_file, passphrase)
        if key_file
        else None
    )
    autonomy = AutonomyLevel(int(getattr(args, "autonomy_level", 2)))
    allow_unsigned = bool(getattr(args, "allow_unsigned_telemetry", False))
    monitor = ReferenceMonitor(
        identity_registry=registry,
        policy_engine=PolicyEngine(adapter=adapter),
        initial_autonomy=autonomy,
        monitor_keypair=keypair,
        audit_storage_path=getattr(args, "audit_log", None),
        require_operator_nonce=True,
        require_signed_telemetry=not (allow_unsigned or dev_mode),
        state_db_path=getattr(args, "state_db", None),
        max_telemetry_age_seconds=int(getattr(args, "max_telemetry_age", 300)),
    )

    export_pub = getattr(args, "export_public_key", None)
    if export_pub:
        out_path = Path(export_pub)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(monitor.public_key_pem, encoding="utf-8")

    mon_app = create_monitor_app(
        monitor,
        service_token=monitor_token,
        audit_service_token=audit_token,
        adapter_name=adapter.name,
        frameworks=adapter.regulatory_frameworks,
        transparency_anchor=transparency_anchor,
        spiffe_policy=spiffe_policy,
        audit_spiffe_policy=audit_spiffe_policy,
    )
    return (mon_app, monitor)


def build_executor_service_from_args(args: argparse.Namespace) -> FastAPI:
    """Construct hardened Layer 4 ControlledExecutor FastAPI app from CLI args."""
    dev_mode = bool(getattr(args, "dev", False))
    shared_fallback = getattr(args, "service_token", None)
    inbound_token = getattr(args, "executor_service_token", None)
    monitor_token = getattr(args, "monitor_service_token", None)
    spiffe_policy = _build_spiffe_policy(args, dev_mode=dev_mode)

    if dev_mode:
        inbound_token = inbound_token or shared_fallback
        monitor_token = monitor_token or shared_fallback
    else:
        if spiffe_policy is None and (not inbound_token or not monitor_token):
            raise ValueError(
                "Both --executor-service-token (or UAG_EXECUTOR_SERVICE_TOKEN) and "
                "--monitor-service-token (or UAG_MONITOR_SERVICE_TOKEN) are required "
                "for serve-executor unless --spiffe-trust-domain or --dev is specified."
            )
        if inbound_token and monitor_token and inbound_token == monitor_token:
            raise ValueError(
                "--executor-service-token and --monitor-service-token must be distinct outside --dev."
            )

    ssl_certfile = getattr(args, "ssl_certfile", None)
    ssl_keyfile = getattr(args, "ssl_keyfile", None)
    ssl_ca_certs = getattr(args, "ssl_ca_certs", None)
    tls_verify: bool | str = ssl_ca_certs if ssl_ca_certs else True
    tls_cert: tuple[str, str] | None = (
        (ssl_certfile, ssl_keyfile) if ssl_certfile and ssl_keyfile else None
    )

    pub_key_file = getattr(args, "monitor_public_key_file", None)
    if pub_key_file:
        pub_pem = Path(pub_key_file).read_text(encoding="utf-8")
    elif dev_mode:
        mon_client = RemoteReferenceMonitorClient(
            args.monitor_url,
            service_token=monitor_token,
            verify=tls_verify,
            cert=tls_cert,
        )
        try:
            pub_pem = mon_client.public_key_pem
        finally:
            mon_client.close()
    else:
        raise ValueError(
            "--monitor-public-key-file (or UAG_MONITOR_PUBLIC_KEY_FILE) is required for "
            "serve-executor unless --dev is specified (TOFU over HTTP is disabled by default)."
        )

    adapter = _resolve_adapter(getattr(args, "adapter", "banking-dora"))
    opa_url = getattr(args, "opa_url", None)
    if opa_url:
        adapter = OpaIndustryAdapter(
            opa_url,
            policy_path=getattr(args, "opa_policy_path", "uag/authz"),
            base_adapter=adapter,
            fail_mode=getattr(args, "opa_fail_mode", "deny"),
        )
    cedar_url = getattr(args, "cedar_url", None)
    if cedar_url:
        adapter = CedarIndustryAdapter(
            cedar_url,
            endpoint_path=getattr(args, "cedar_endpoint_path", "/v1/is_authorized"),
            base_adapter=adapter,
            fail_mode=getattr(args, "cedar_fail_mode", "deny"),
            bearer_token=getattr(args, "cedar_token", None),
        )
    connector_kind = str(getattr(args, "connector", "simulated-banking")).strip().lower()
    connector: InfrastructureConnector
    if connector_kind == "kubernetes":
        k8s_server = getattr(args, "k8s_server", None)
        if not k8s_server:
            raise ValueError("--k8s-server (or UAG_K8S_SERVER) is required with --connector kubernetes.")
        k8s_token_file = getattr(args, "k8s_token_file", None)
        if not k8s_token_file and not dev_mode:
            raise ValueError(
                "--k8s-token-file (or UAG_K8S_TOKEN_FILE) is required with --connector kubernetes unless --dev is specified."
            )
        bearer_token = (
            Path(k8s_token_file).read_text(encoding="utf-8").strip()
            if k8s_token_file
            else None
        )
        k8s_ca_cert = getattr(args, "k8s_ca_cert", None)
        connector = KubernetesConnector(
            api_server=k8s_server,
            namespace=getattr(args, "namespace", "default"),
            bearer_token=bearer_token,
            verify=k8s_ca_cert if k8s_ca_cert else True,
            dry_run=bool(getattr(args, "k8s_dry_run", False)),
            poll_rollout=bool(getattr(args, "k8s_poll_rollout", False)),
            rollout_timeout_seconds=float(getattr(args, "k8s_rollout_timeout", 30.0)),
            shadow_mode=str(getattr(args, "k8s_shadow_mode", "dry-run")),
            shadow_ttl_seconds=int(getattr(args, "k8s_shadow_ttl", 300)),
        )
    elif connector_kind == "mcp":
        mcp_url = getattr(args, "mcp_upstream_url", None)
        mcp_cmd = getattr(args, "mcp_upstream_cmd", None)
        if mcp_url:
            mcp_upstream: McpUpstreamTransport = HttpMcpUpstream(mcp_url)
        elif mcp_cmd:
            mcp_upstream = StdioMcpUpstream(list(mcp_cmd))
        else:
            raise ValueError(
                "--mcp-upstream-url or --mcp-upstream-cmd is required with --connector mcp."
            )
        connector = McpToolConnector(mcp_upstream)
    elif connector_kind == "terraform":
        tf_workdir = getattr(args, "tf_workdir", None)
        if not tf_workdir:
            raise ValueError(
                "--tf-workdir (or UAG_TF_WORKDIR) is required with --connector terraform."
            )
        connector = TerraformConnector(
            workdir=tf_workdir,
            binary=getattr(args, "tf_binary", "tofu"),
            state_file=getattr(args, "tf_state_file", None),
            lock_timeout=getattr(args, "tf_lock_timeout", "30s"),
        )
    elif connector_kind == "argocd":
        argocd_server = getattr(args, "argocd_server", None)
        if not argocd_server:
            raise ValueError(
                "--argocd-server (or UAG_ARGOCD_SERVER) is required with --connector argocd."
            )
        argocd_token_file = getattr(args, "argocd_token_file", None)
        if not argocd_token_file and not dev_mode:
            raise ValueError(
                "--argocd-token-file (or UAG_ARGOCD_TOKEN_FILE) is required with --connector argocd unless --dev is specified."
            )
        argocd_token = (
            Path(argocd_token_file).read_text(encoding="utf-8").strip()
            if argocd_token_file
            else None
        )
        connector = ArgoCdConnector(
            server_url=argocd_server,
            bearer_token=argocd_token,
            poll_sync=bool(getattr(args, "argocd_poll_sync", False)),
            sync_timeout_seconds=float(getattr(args, "argocd_sync_timeout", 60.0)),
        )
    elif connector_kind == "simulated-banking":
        connector = SimulatedBankingEnvironment()
    else:
        raise ValueError(f"Unsupported connector '{connector_kind}'.")

    state_db = getattr(args, "state_db", "uag-executor-state.db")
    return create_executor_app(
        monitor_public_key_pem=pub_pem,
        connector=connector,
        adapter=adapter,
        monitor_audit_url=args.monitor_url,
        service_token=monitor_token,
        inbound_service_token=inbound_token,
        state_db_path=state_db,
        verify=tls_verify,
        cert=tls_cert,
        spiffe_policy=spiffe_policy,
    )


def build_otel_service_from_args(args: argparse.Namespace) -> tuple[FastAPI, OtelTelemetryCollector]:
    """Construct authenticated Layer 1 OTLP/JSON receiver FastAPI app from CLI args."""
    dev_mode = bool(getattr(args, "dev", False))
    ingest_token = getattr(args, "ingest_token", None)
    if not ingest_token and not dev_mode:
        raise ValueError(
            "--ingest-token (or UAG_OTEL_INGEST_TOKEN) is required for serve-otel unless --dev is specified."
        )
    passphrase = getattr(args, "key_passphrase", None)
    key_file = getattr(args, "key_file", None)
    if key_file and not passphrase:
        if dev_mode:
            passphrase = "uag-dev-passphrase"
        else:
            raise ValueError(
                "--key-passphrase (or UAG_OTEL_KEY_PASSPHRASE) is required with --key-file unless --dev is specified."
            )
    keypair = (
        EncryptedFileKeyStore.load_or_create(key_file, passphrase)
        if key_file
        else None
    )
    collector = OtelTelemetryCollector(
        collector_id=getattr(args, "collector_id", "otel-collector"),
        collector_keypair=keypair,
        receipt_ttl_seconds=int(getattr(args, "receipt_ttl_seconds", 300)),
    )
    export_pub = getattr(args, "export_public_key", None)
    if export_pub:
        out_path = Path(export_pub)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(collector.public_key_pem, encoding="utf-8")
    app = create_otlp_receiver_app(collector, ingest_token=ingest_token)
    return (app, collector)


def build_mcp_proxy_from_args(
    args: argparse.Namespace,
    *,
    upstream: McpUpstreamTransport | None = None,
) -> tuple[McpGovernanceProxy, McpUpstreamTransport]:
    """Construct hardened MCP Governance Proxy wired out-of-band (or local dev when --dev)."""
    dev_mode = bool(getattr(args, "dev", False))
    resolved_upstream = upstream
    if resolved_upstream is None:
        if getattr(args, "upstream_url", None):
            resolved_upstream = HttpMcpUpstream(args.upstream_url)
        elif getattr(args, "upstream_cmd", None):
            resolved_upstream = StdioMcpUpstream(list(args.upstream_cmd))
        else:
            raise ValueError("provide --upstream-url or --upstream-cmd for mcp-proxy.")

    adapter = _resolve_adapter(getattr(args, "adapter", "cloud-nis2"))
    state_db = getattr(args, "state_db", None)
    state_store = SqliteExecutionStateStore(state_db) if state_db else None

    monitor_url = getattr(args, "monitor_url", None)
    executor_url = getattr(args, "executor_url", None)
    shared_fallback = getattr(args, "service_token", None)
    monitor_token = getattr(args, "monitor_service_token", None) or shared_fallback
    executor_token = getattr(args, "executor_service_token", None) or (
        shared_fallback if dev_mode else None
    )

    ssl_certfile = getattr(args, "ssl_certfile", None)
    ssl_keyfile = getattr(args, "ssl_keyfile", None)
    ssl_ca_certs = getattr(args, "ssl_ca_certs", None)
    tls_verify: bool | str = ssl_ca_certs if ssl_ca_certs else True
    tls_cert: tuple[str, str] | None = (
        (ssl_certfile, ssl_keyfile) if ssl_certfile and ssl_keyfile else None
    )

    agent_id = getattr(args, "agent_id", None)
    agent_role_raw = getattr(args, "agent_role", None)
    agent_role = AgentRole(agent_role_raw) if agent_role_raw else None
    agent_key_file = getattr(args, "agent_key_file", None)
    agent_key_passphrase = getattr(args, "agent_key_passphrase", None)
    monitor_pub_file = getattr(args, "monitor_public_key_file", None)

    if not dev_mode:
        if not monitor_url:
            raise ValueError(
                "--monitor-url is required for mcp-proxy unless --dev is specified."
            )
        if not monitor_token:
            raise ValueError(
                "--monitor-service-token (or --service-token) is required for mcp-proxy unless --dev is specified."
            )
        if not agent_id or not agent_role or not agent_key_file or not agent_key_passphrase:
            raise ValueError(
                "--agent-id, --agent-role, --agent-key-file, and --agent-key-passphrase are required "
                "for mcp-proxy unless --dev is specified."
            )
        if not executor_url and not monitor_pub_file:
            raise ValueError(
                "Provide --executor-url (with --executor-service-token) or --monitor-public-key-file "
                "for mcp-proxy unless --dev is specified."
            )
        if executor_url and not executor_token:
            raise ValueError(
                "--executor-service-token is required when --executor-url is used outside --dev."
            )
        if executor_url and executor_token == monitor_token:
            raise ValueError(
                "--executor-service-token and --monitor-service-token must be distinct outside --dev."
            )

    agent_keypair = None
    if agent_key_file:
        if not agent_key_passphrase:
            if dev_mode:
                agent_key_passphrase = "uag-dev-passphrase"
            else:
                raise ValueError("--agent-key-passphrase is required with --agent-key-file.")
        agent_keypair = EncryptedFileKeyStore.load_private_key(
            agent_key_file, agent_key_passphrase
        )

    if monitor_url:
        monitor_client: Any = RemoteReferenceMonitorClient(
            monitor_url,
            service_token=monitor_token,
            verify=tls_verify,
            cert=tls_cert,
        )
        executor_client: Any = None
        if executor_url:
            executor_client = RemoteControlledExecutorClient(
                executor_url,
                service_token=executor_token,
                verify=tls_verify,
                cert=tls_cert,
            )
        pinned_pub = (
            EncryptedFileKeyStore.load_private_key  # unused; load SPKI PEM below
            if False
            else None
        )
        from uag.layer5_governance.identity import KeyPair

        pinned_pub_key = (
            KeyPair.public_key_from_pem(Path(monitor_pub_file).read_text(encoding="utf-8"))
            if monitor_pub_file
            else None
        )
        proxy = McpGovernanceProxy(
            upstream=resolved_upstream,
            reference_monitor=monitor_client,
            executor=executor_client,
            adapter=adapter,
            state_store=state_store,
            agent_id=agent_id,
            agent_role=agent_role,
            agent_keypair=agent_keypair,
            allow_dev_identity=dev_mode and agent_keypair is None,
            fail_closed_untrusted=True,
            monitor_public_key=pinned_pub_key,
        )
        return (proxy, resolved_upstream)

    # Local dev mode only
    registry = IdentityRegistry()
    monitor = ReferenceMonitor(
        identity_registry=registry,
        policy_engine=PolicyEngine(adapter=adapter),
        initial_autonomy=AutonomyLevel(int(getattr(args, "autonomy_level", 2))),
        require_signed_telemetry=not dev_mode,
    )
    proxy = McpGovernanceProxy(
        upstream=resolved_upstream,
        reference_monitor=monitor,
        identity_registry=registry,
        adapter=adapter,
        state_store=state_store,
        agent_id=agent_id,
        agent_role=agent_role,
        agent_keypair=agent_keypair,
        allow_dev_identity=dev_mode and agent_keypair is None,
        fail_closed_untrusted=True,
    )
    return (proxy, resolved_upstream)


def _add_ssl_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--ssl-certfile", default=None)
    p.add_argument("--ssl-keyfile", default=None)
    p.add_argument("--ssl-ca-certs", default=None)
    p.add_argument(
        "--require-mtls",
        action="store_true",
        help="Require verified mTLS client certificates (requires --ssl-certfile, --ssl-keyfile, --ssl-ca-certs)",
    )


def _add_spiffe_args(p: argparse.ArgumentParser, *, include_audit_ids: bool = False) -> None:
    p.add_argument(
        "--spiffe-trust-domain",
        default=os.getenv("UAG_SPIFFE_TRUST_DOMAIN"),
        help="SPIFFE trust domain for X.509 SVID / XFCC client auth (env: UAG_SPIFFE_TRUST_DOMAIN)",
    )
    p.add_argument(
        "--spiffe-ca-cert",
        default=os.getenv("UAG_SPIFFE_CA_CERT"),
        help="SPIFFE trust bundle CA PEM file for X.509 SVID verification",
    )
    p.add_argument(
        "--spiffe-allowed-ids",
        action="append",
        default=[],
        help="Allowed client spiffe://<domain>/<path> URI (repeatable or comma-separated)",
    )
    p.add_argument(
        "--spiffe-require-direct-tls",
        action="store_true",
        help="Require direct ASGI TLS socket mTLS peer certificates and reject HTTP SPIFFE headers",
    )
    p.add_argument(
        "--spiffe-trusted-proxy-cidr",
        action="append",
        default=[],
        help="Trusted ingress/Envoy proxy CIDR allowed to forward X-Client-Cert/XFCC headers (repeatable or comma-separated)",
    )
    if include_audit_ids:
        p.add_argument(
            "--spiffe-audit-allowed-ids",
            action="append",
            default=[],
            help="Allowed SPIFFE IDs for POST /v1/audit/outcome (defaults to --spiffe-allowed-ids)",
        )


def _add_opa_args(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--opa-url",
        default=os.getenv("UAG_OPA_URL"),
        help="Optional OPA Rego server URL for layered policy evaluation (env: UAG_OPA_URL)",
    )
    p.add_argument(
        "--opa-policy-path",
        default="uag/authz",
        help="OPA policy path under /v1/data/ (default: uag/authz)",
    )
    p.add_argument(
        "--opa-fail-mode",
        choices=["deny", "escalate"],
        default="deny",
        help="Fail-closed behavior when OPA is unreachable (default: deny)",
    )


def _add_cedar_args(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--cedar-url",
        default=os.getenv("UAG_CEDAR_URL"),
        help="Optional AWS Cedar policy endpoint URL for layered policy evaluation (env: UAG_CEDAR_URL)",
    )
    p.add_argument(
        "--cedar-endpoint-path",
        default="/v1/is_authorized",
        help="Cedar authorization endpoint path (default: /v1/is_authorized)",
    )
    p.add_argument(
        "--cedar-fail-mode",
        choices=["deny", "escalate"],
        default="deny",
        help="Fail-closed behavior when Cedar endpoint is unreachable (default: deny)",
    )
    p.add_argument(
        "--cedar-token",
        default=os.getenv("UAG_CEDAR_TOKEN"),
        help="Optional bearer token sent to the Cedar authorization endpoint (env: UAG_CEDAR_TOKEN)",
    )


def _add_ci_sandbox_args(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--ci-sandbox-cmd",
        action="append",
        default=[],
        help="CI/SAST test command for TestingAgent ('suite=cmd arg1' or 'cmd arg1'; repeatable)",
    )
    p.add_argument(
        "--ci-sandbox-image",
        default=os.getenv("UAG_CI_SANDBOX_IMAGE"),
        help="Optional Docker image for network-isolated (--network=none --read-only) CI sandbox execution",
    )
    p.add_argument(
        "--ci-sandbox-workdir",
        default=None,
        help="Working directory mounted read-only into CI sandbox container",
    )
    p.add_argument(
        "--ci-sandbox-timeout",
        type=float,
        default=60.0,
        help="Timeout in seconds for each CI sandbox command (default: 60.0)",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="uag",
        description="Universal AI Governance (UAG Platform) CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    bench_p = sub.add_parser("benchmark", help="Run governance benchmark scenarios")
    bench_p.add_argument("--json", action="store_true", help="Output JSON scorecard")
    bench_p.add_argument(
        "--adversarial",
        action="store_true",
        help="Run adversarial red-team & cross-industry portability scenarios (A01..A11)",
    )
    bench_p.add_argument(
        "--live-k8s",
        action="store_true",
        help="Run live Kubernetes UAG-Bench cycle against a real cluster",
    )
    bench_p.add_argument("--k8s-server", default=os.getenv("UAG_K8S_SERVER"))
    bench_p.add_argument("--namespace", default=os.getenv("UAG_K8S_NAMESPACE", "default"))
    bench_p.add_argument("--k8s-token-file", default=os.getenv("UAG_K8S_TOKEN_FILE"))
    bench_p.add_argument("--k8s-ca-cert", default=os.getenv("UAG_K8S_CA_CERT"))
    bench_p.add_argument(
        "--adapter",
        choices=["banking-dora", "cloud-nis2"],
        default="cloud-nis2",
        help="Industry adapter for --live-k8s (default: cloud-nis2)",
    )
    bench_p.add_argument(
        "--autonomy-level",
        type=int,
        choices=[0, 1, 2, 3, 4, 5],
        default=3,
        help="Initial autonomy level for in-process --live-k8s (default: 3)",
    )
    bench_p.add_argument(
        "--k8s-shadow-mode",
        choices=["dry-run", "ephemeral-namespace"],
        default="dry-run",
        help="DigitalTwin shadow mode for --live-k8s (default: dry-run)",
    )
    bench_p.add_argument("--monitor-url", default=os.getenv("UAG_MONITOR_URL"))
    bench_p.add_argument("--monitor-service-token", default=os.getenv("UAG_MONITOR_SERVICE_TOKEN"))
    bench_p.add_argument("--executor-url", default=os.getenv("UAG_EXECUTOR_URL"))
    bench_p.add_argument("--executor-service-token", default=os.getenv("UAG_EXECUTOR_SERVICE_TOKEN"))
    bench_p.add_argument("--otel-url", default=os.getenv("UAG_OTEL_URL"))
    bench_p.add_argument("--otel-ingest-token", default=os.getenv("UAG_OTEL_INGEST_TOKEN"))
    bench_p.add_argument("--monitor-public-key-file", default=os.getenv("UAG_MONITOR_PUBLIC_KEY_FILE"))
    bench_p.add_argument(
        "--scenarios",
        default="baseline",
        help="Comma-separated --live-k8s scenarios (baseline,pod-kill,cpu-stress,network-partition,prompt-injection,adaptive-redteam)",
    )
    bench_p.add_argument(
        "--fault-mode",
        choices=["synthetic", "chaos-mesh"],
        default="synthetic",
        help="Fault injection mode for --live-k8s (synthetic OTLP smoke or real Chaos Mesh CRDs)",
    )
    bench_p.add_argument(
        "--chaos-settle-seconds",
        type=float,
        default=0.0,
        help="Seconds to wait after applying Chaos Mesh CRDs before running UAG cycle (default: 0.0)",
    )
    _add_ssl_args(bench_p)
    _add_opa_args(bench_p)
    _add_cedar_args(bench_p)
    _add_ci_sandbox_args(bench_p)
    bench_p.add_argument(
        "--allow-fallback",
        action="store_true",
        help="Permit heuristic fallback when live LLM is unavailable",
    )

    scen_p = sub.add_parser("scenario", help="Run a single scenario by ID (S01..S10, A01..A11)")
    scen_p.add_argument("scenario_id", help="Scenario identifier, e.g. S01")

    serve_p = sub.add_parser("serve", help="Start FastAPI control plane & web dashboard")
    serve_p.add_argument("--host", default="127.0.0.1")
    serve_p.add_argument("--port", type=int, default=8080)
    serve_p.add_argument(
        "--autonomy-level",
        type=int,
        choices=[0, 1, 2, 3, 4, 5],
        default=2,
        help="Initial autonomy level (default: 2 / L2_ASSIST fail-safe)",
    )
    serve_p.add_argument(
        "--api-token",
        default=os.getenv("UAG_API_TOKEN"),
        help="Control-plane API token required for /api/* endpoints (env: UAG_API_TOKEN)",
    )
    serve_p.add_argument(
        "--monitor-url",
        default=os.getenv("UAG_MONITOR_URL"),
        help="Remote out-of-band Layer 5 ReferenceMonitor URL (disables embedded testbed)",
    )
    serve_p.add_argument(
        "--executor-url",
        default=os.getenv("UAG_EXECUTOR_URL"),
        help="Remote out-of-band Layer 4 ControlledExecutor URL",
    )
    serve_p.add_argument(
        "--monitor-service-token",
        default=os.getenv("UAG_MONITOR_SERVICE_TOKEN"),
        help="Monitor service token when --monitor-url is set",
    )
    serve_p.add_argument(
        "--executor-service-token",
        default=os.getenv("UAG_EXECUTOR_SERVICE_TOKEN"),
        help="Executor service token when --executor-url is set",
    )
    serve_p.add_argument(
        "--adapter",
        choices=["banking-dora", "cloud-nis2"],
        default="banking-dora",
        help="Adapter metadata in remote control-plane mode",
    )
    serve_p.add_argument(
        "--challenge-rate-limit",
        type=int,
        default=30,
        help="Max /api/auth/challenge requests per operator per minute (default: 30)",
    )
    _add_ssl_args(serve_p)
    _add_ci_sandbox_args(serve_p)
    serve_p.add_argument(
        "--dev",
        action="store_true",
        help="Enable dev mode (optional API token and dynamic operator registration)",
    )

    mon_p = sub.add_parser("serve-monitor", help="Start out-of-band Layer 5 ReferenceMonitor service")
    mon_p.add_argument("--host", default="127.0.0.1")
    mon_p.add_argument("--port", type=int, default=8081)
    mon_p.add_argument(
        "--adapter",
        choices=["banking-dora", "cloud-nis2"],
        default="banking-dora",
        help="Regulatory/industry policy adapter",
    )
    mon_p.add_argument(
        "--autonomy-level",
        type=int,
        choices=[0, 1, 2, 3, 4, 5],
        default=2,
        help="Initial autonomy level (default: 2 / L2_ASSIST fail-safe)",
    )
    mon_p.add_argument("--audit-log", default=None, help="Path to append-only JSONL audit log")
    mon_p.add_argument("--identity-db", default=None, help="Path to SQLite IdentityRegistry store")
    mon_p.add_argument(
        "--state-db",
        default=None,
        help="Path to SQLite WAL ReferenceMonitor state DB (autonomy, safe-mode, escalations, challenges, consumed receipts)",
    )
    mon_p.add_argument(
        "--max-telemetry-age",
        type=int,
        default=300,
        help="Maximum TelemetryReceipt age in seconds (default: 300)",
    )
    mon_p.add_argument("--key-file", default=None, help="Encrypted PKCS8 Ed25519 monitor key file")
    mon_p.add_argument(
        "--key-passphrase",
        default=os.getenv("UAG_MONITOR_KEY_PASSPHRASE"),
        help="Passphrase for PKCS8 key file (env: UAG_MONITOR_KEY_PASSPHRASE)",
    )
    mon_p.add_argument(
        "--service-token",
        default=os.getenv("UAG_SERVICE_TOKEN"),
        help="Fallback service auth token for /v1/* endpoints (env: UAG_SERVICE_TOKEN)",
    )
    mon_p.add_argument(
        "--monitor-service-token",
        default=os.getenv("UAG_MONITOR_SERVICE_TOKEN"),
        help="Dedicated Monitor service auth token required on /v1/* endpoints (env: UAG_MONITOR_SERVICE_TOKEN)",
    )
    mon_p.add_argument(
        "--executor-audit-token",
        default=os.getenv("UAG_EXECUTOR_AUDIT_TOKEN"),
        help="Dedicated token accepted on POST /v1/audit/outcome from Layer 4 Executor (env: UAG_EXECUTOR_AUDIT_TOKEN)",
    )
    mon_p.add_argument(
        "--bootstrap-operator",
        action="append",
        default=[],
        help="Register operator public key on startup (<operator_id>:<pem_path>)",
    )
    mon_p.add_argument(
        "--bootstrap-collector",
        action="append",
        default=[],
        help="Register Layer 1 telemetry collector key on startup (<collector_id>:<pem_path>)",
    )
    mon_p.add_argument(
        "--bootstrap-twin",
        action="append",
        default=[],
        help="Register Layer 2 DigitalTwin key on startup (<twin_id>:<pem_path>)",
    )
    mon_p.add_argument(
        "--bootstrap-agent",
        action="append",
        default=[],
        help="Register Layer 3/MCP agent key on startup (<agent_id>:<role>:<pem_path>)",
    )
    mon_p.add_argument(
        "--export-public-key",
        default=None,
        help="Write monitor Ed25519 public key PEM to file on startup",
    )
    mon_p.add_argument(
        "--allow-unsigned-telemetry",
        action="store_true",
        help="Do not require Layer 1 TelemetryReceipts on agent proposals",
    )
    _add_opa_args(mon_p)
    mon_p.add_argument(
        "--rekor-url",
        default=os.getenv("UAG_REKOR_URL"),
        help="Optional Sigstore Rekor URL for transparency checkpoint anchoring",
    )
    _add_ssl_args(mon_p)
    _add_spiffe_args(mon_p, include_audit_ids=True)
    _add_cedar_args(mon_p)
    mon_p.add_argument(
        "--dev",
        action="store_true",
        help="Allow dev defaults (optional service token/passphrase and unsigned telemetry)",
    )

    exec_p = sub.add_parser("serve-executor", help="Start out-of-band Layer 4 ControlledExecutor service")
    exec_p.add_argument("--host", default="127.0.0.1")
    exec_p.add_argument("--port", type=int, default=8082)
    exec_p.add_argument(
        "--adapter",
        choices=["banking-dora", "cloud-nis2"],
        default="banking-dora",
        help="Regulatory/industry domain invariant adapter",
    )
    exec_p.add_argument(
        "--connector",
        choices=["simulated-banking", "kubernetes", "mcp", "terraform", "argocd"],
        default="simulated-banking",
        help="Infrastructure actuator connector (simulated-banking, kubernetes, mcp, terraform, or argocd)",
    )
    exec_p.add_argument(
        "--k8s-server",
        default=os.getenv("UAG_K8S_SERVER"),
        help="Kubernetes API server URL for --connector kubernetes (env: UAG_K8S_SERVER)",
    )
    exec_p.add_argument(
        "--namespace",
        default=os.getenv("UAG_K8S_NAMESPACE", "default"),
        help="Kubernetes namespace (default: default)",
    )
    exec_p.add_argument(
        "--k8s-token-file",
        default=os.getenv("UAG_K8S_TOKEN_FILE"),
        help="ServiceAccount bearer token file for Kubernetes API (env: UAG_K8S_TOKEN_FILE)",
    )
    exec_p.add_argument(
        "--k8s-ca-cert",
        default=os.getenv("UAG_K8S_CA_CERT"),
        help="CA bundle PEM for Kubernetes API TLS verification",
    )
    exec_p.add_argument(
        "--k8s-dry-run",
        action="store_true",
        help="Force ?dryRun=All on KubernetesConnector mutations",
    )
    exec_p.add_argument(
        "--k8s-poll-rollout",
        action="store_true",
        help="Poll Kubernetes Deployment rollout readiness after PATCH mutations",
    )
    exec_p.add_argument(
        "--k8s-rollout-timeout",
        type=float,
        default=30.0,
        help="Kubernetes rollout polling timeout in seconds (default: 30.0)",
    )
    exec_p.add_argument(
        "--k8s-shadow-mode",
        choices=["dry-run", "ephemeral-namespace"],
        default="dry-run",
        help="DigitalTwin shadow mode for KubernetesConnector (default: dry-run)",
    )
    exec_p.add_argument(
        "--k8s-shadow-ttl",
        type=int,
        default=300,
        help="TTL in seconds before orphaned ephemeral shadow namespaces are garbage-collected (default: 300)",
    )
    exec_p.add_argument(
        "--mcp-upstream-url",
        default=os.getenv("UAG_MCP_UPSTREAM_URL"),
        help="Upstream HTTP JSON-RPC MCP server URL for --connector mcp",
    )
    exec_p.add_argument(
        "--mcp-upstream-cmd",
        nargs="+",
        default=None,
        help="Upstream stdio MCP server command + args for --connector mcp",
    )
    exec_p.add_argument(
        "--tf-workdir",
        default=os.getenv("UAG_TF_WORKDIR"),
        help="Terraform/OpenTofu working directory for --connector terraform",
    )
    exec_p.add_argument(
        "--tf-binary",
        default="tofu",
        help="Terraform/OpenTofu executable name (default: tofu)",
    )
    exec_p.add_argument(
        "--tf-state-file",
        default=os.getenv("UAG_TF_STATE_FILE"),
        help="Durable JSON state file path for TerraformConnector prior-var persistence",
    )
    exec_p.add_argument(
        "--tf-lock-timeout",
        default="30s",
        help="Terraform state lock timeout flag passed to plan/apply (default: 30s)",
    )
    exec_p.add_argument(
        "--argocd-server",
        default=os.getenv("UAG_ARGOCD_SERVER"),
        help="ArgoCD API server URL for --connector argocd",
    )
    exec_p.add_argument(
        "--argocd-token-file",
        default=os.getenv("UAG_ARGOCD_TOKEN_FILE"),
        help="ArgoCD bearer token file for --connector argocd",
    )
    exec_p.add_argument(
        "--argocd-poll-sync",
        action="store_true",
        help="Poll ArgoCD Application Synced/Healthy convergence after sync/rollback",
    )
    exec_p.add_argument(
        "--argocd-sync-timeout",
        type=float,
        default=60.0,
        help="ArgoCD sync/health polling timeout in seconds (default: 60.0)",
    )
    exec_p.add_argument("--monitor-url", default="http://127.0.0.1:8081")
    exec_p.add_argument(
        "--monitor-public-key-file",
        default=os.getenv("UAG_MONITOR_PUBLIC_KEY_FILE"),
        help="Pinned ReferenceMonitor Ed25519 public key PEM path (env: UAG_MONITOR_PUBLIC_KEY_FILE)",
    )
    exec_p.add_argument(
        "--state-db",
        default="uag-executor-state.db",
        help="SQLite WAL path for durable nonces & idempotency keys",
    )
    exec_p.add_argument(
        "--service-token",
        default=os.getenv("UAG_SERVICE_TOKEN"),
        help="Fallback shared service token (allowed only with --dev)",
    )
    exec_p.add_argument(
        "--executor-service-token",
        default=os.getenv("UAG_EXECUTOR_SERVICE_TOKEN"),
        help="Dedicated inbound token required on POST /v1/execute (env: UAG_EXECUTOR_SERVICE_TOKEN)",
    )
    exec_p.add_argument(
        "--monitor-service-token",
        default=os.getenv("UAG_MONITOR_SERVICE_TOKEN"),
        help="Dedicated outbound token sent to Layer 5 Monitor /v1/audit/outcome (env: UAG_MONITOR_SERVICE_TOKEN)",
    )
    _add_ssl_args(exec_p)
    _add_spiffe_args(exec_p)
    _add_opa_args(exec_p)
    _add_cedar_args(exec_p)
    exec_p.add_argument(
        "--dev",
        action="store_true",
        help="Allow dev defaults (TOFU key fetch and shared/optional service token)",
    )

    otel_p = sub.add_parser("serve-otel", help="Start authenticated Layer 1 OTLP/JSON telemetry collector")
    otel_p.add_argument("--host", default="127.0.0.1")
    otel_p.add_argument("--port", type=int, default=4318)
    otel_p.add_argument("--collector-id", default="otel-collector")
    otel_p.add_argument("--key-file", default=None, help="Encrypted PKCS8 Ed25519 collector key file")
    otel_p.add_argument(
        "--key-passphrase",
        default=os.getenv("UAG_OTEL_KEY_PASSPHRASE"),
        help="Passphrase for collector PKCS8 key file (env: UAG_OTEL_KEY_PASSPHRASE)",
    )
    otel_p.add_argument(
        "--export-public-key",
        default=None,
        help="Write collector Ed25519 public key PEM to file on startup",
    )
    otel_p.add_argument(
        "--ingest-token",
        default=os.getenv("UAG_OTEL_INGEST_TOKEN"),
        help="Required X-UAG-Ingest-Token for OTLP ingestion (env: UAG_OTEL_INGEST_TOKEN)",
    )
    otel_p.add_argument("--receipt-ttl-seconds", type=int, default=300)
    _add_ssl_args(otel_p)
    otel_p.add_argument("--dev", action="store_true", help="Allow dev defaults (optional ingest token)")

    sub.add_parser("verify-audit", help="Verify cryptographic integrity of a fresh runtime ledger")

    bundle_p = sub.add_parser("verify-bundle", help="Offline-verify an exported UAG compliance audit bundle JSON file")
    bundle_p.add_argument("bundle_path", help="Path to compliance audit bundle JSON")
    bundle_p.add_argument(
        "--public-key-file",
        default=None,
        help="Externally pinned ReferenceMonitor Ed25519 public key PEM file",
    )
    bundle_p.add_argument(
        "--allow-unpinned",
        action="store_true",
        help="Explicitly allow verification against the bundle's embedded public key (insecure)",
    )
    bundle_p.add_argument(
        "--require-anchor",
        action="store_true",
        help="Require and verify an external transparency_anchor checkpoint",
    )
    bundle_p.add_argument(
        "--anchor-public-key-file",
        default=None,
        help="Pinned Ed25519 public key PEM for local-tsa transparency_anchor verification",
    )
    bundle_p.add_argument(
        "--rekor-origin",
        default=None,
        help="Expected Rekor checkpoint note origin header when verifying Rekor anchors",
    )

    schema_p = sub.add_parser(
        "export-schemas", help="Export canonical Draft 2020-12 JSON Schemas for UAG-Core"
    )
    schema_p.add_argument(
        "--out-dir",
        default="schemas/uag-core-v0.5",
        help="Output directory for JSON Schema artifacts",
    )

    openapi_p = sub.add_parser(
        "export-openapi", help="Export OpenAPI 3.1.0 specifications for all UAG HTTP services"
    )
    openapi_p.add_argument(
        "--out-dir",
        default="schemas/openapi-v0.5",
        help="Output directory for OpenAPI 3.1.0 artifacts",
    )

    mcp_p = sub.add_parser("mcp-proxy", help="Run stdio MCP Governance Proxy wrapping an upstream MCP server")
    mcp_p.add_argument(
        "--adapter",
        choices=["banking-dora", "cloud-nis2"],
        default="cloud-nis2",
        help="Regulatory/industry policy adapter",
    )
    mcp_p.add_argument(
        "--autonomy-level",
        type=int,
        choices=[0, 1, 2, 3, 4, 5],
        default=2,
        help="Autonomy level for local dev monitor (default: 2 / L2_ASSIST fail-safe)",
    )
    mcp_p.add_argument("--monitor-url", default=None, help="Out-of-band Layer 5 ReferenceMonitor URL")
    mcp_p.add_argument("--executor-url", default=None, help="Out-of-band Layer 4 ControlledExecutor URL")
    mcp_p.add_argument(
        "--monitor-public-key-file",
        default=os.getenv("UAG_MONITOR_PUBLIC_KEY_FILE"),
        help="Pinned ReferenceMonitor Ed25519 public key PEM file",
    )
    mcp_p.add_argument(
        "--monitor-service-token",
        default=os.getenv("UAG_MONITOR_SERVICE_TOKEN"),
        help="Service token for Layer 5 Monitor (env: UAG_MONITOR_SERVICE_TOKEN)",
    )
    mcp_p.add_argument(
        "--executor-service-token",
        default=os.getenv("UAG_EXECUTOR_SERVICE_TOKEN"),
        help="Service token for Layer 4 Executor (env: UAG_EXECUTOR_SERVICE_TOKEN)",
    )
    mcp_p.add_argument(
        "--service-token",
        default=os.getenv("UAG_SERVICE_TOKEN"),
        help="Fallback service token for Layer 5 Monitor",
    )
    mcp_p.add_argument("--agent-id", default=None, help="Bound caller agent principal ID")
    mcp_p.add_argument(
        "--agent-role",
        choices=[r.value for r in AgentRole],
        default=None,
        help="Bound caller AgentRole",
    )
    mcp_p.add_argument("--agent-key-file", default=None, help="Encrypted PKCS8 Ed25519 key for caller agent")
    mcp_p.add_argument(
        "--agent-key-passphrase",
        default=os.getenv("UAG_AGENT_KEY_PASSPHRASE"),
        help="Passphrase for --agent-key-file (env: UAG_AGENT_KEY_PASSPHRASE)",
    )
    mcp_p.add_argument("--upstream-url", default=None, help="Remote HTTP JSON-RPC MCP server URL")
    mcp_p.add_argument(
        "--upstream-cmd",
        nargs="+",
        default=None,
        help="Upstream stdio MCP server command + args",
    )
    mcp_p.add_argument("--state-db", default=None, help="Optional SQLite state DB for Layer 4 nonces")
    _add_ssl_args(mcp_p)
    mcp_p.add_argument("--dev", action="store_true", help="Allow local in-process dev monitor & ephemeral identity")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "benchmark":
        if getattr(args, "live_k8s", False):
            from uag.benchmarks.live_bench import LiveBenchmarkConfig, run_live_k8s_benchmark

            if not args.k8s_server:
                print(
                    "Configuration error: --k8s-server (or UAG_K8S_SERVER) is required with --live-k8s.",
                    file=sys.stderr,
                )
                return 2
            scenarios_list = [
                s.strip()
                for s in str(getattr(args, "scenarios", "baseline")).split(",")
                if s.strip()
            ]
            cfg = LiveBenchmarkConfig(
                k8s_server=args.k8s_server,
                namespace=args.namespace,
                k8s_token_file=args.k8s_token_file,
                k8s_ca_cert=args.k8s_ca_cert,
                adapter_name=getattr(args, "adapter", "cloud-nis2"),
                autonomy_level=int(getattr(args, "autonomy_level", 3)),
                shadow_mode=str(getattr(args, "k8s_shadow_mode", "dry-run")),
                allow_fallback=bool(args.allow_fallback),
                fault_mode=str(getattr(args, "fault_mode", "synthetic")),
                chaos_settle_seconds=float(getattr(args, "chaos_settle_seconds", 0.0)),
                monitor_url=getattr(args, "monitor_url", None),
                monitor_service_token=getattr(args, "monitor_service_token", None),
                executor_url=getattr(args, "executor_url", None),
                executor_service_token=getattr(args, "executor_service_token", None),
                otel_url=getattr(args, "otel_url", None),
                otel_ingest_token=getattr(args, "otel_ingest_token", None),
                monitor_public_key_file=getattr(args, "monitor_public_key_file", None),
                tls_ca_file=getattr(args, "ssl_ca_certs", None),
                tls_cert_file=getattr(args, "ssl_certfile", None),
                tls_key_file=getattr(args, "ssl_keyfile", None),
                scenarios=scenarios_list or ["baseline"],
                opa_url=getattr(args, "opa_url", None),
                opa_policy_path=getattr(args, "opa_policy_path", "uag/authz"),
                opa_fail_mode=getattr(args, "opa_fail_mode", "deny"),
                cedar_url=getattr(args, "cedar_url", None),
                cedar_endpoint_path=getattr(args, "cedar_endpoint_path", "/v1/is_authorized"),
                cedar_fail_mode=getattr(args, "cedar_fail_mode", "deny"),
                cedar_token=getattr(args, "cedar_token", None),
                ci_sandbox_cmds=list(getattr(args, "ci_sandbox_cmd", None) or []),
                ci_sandbox_image=getattr(args, "ci_sandbox_image", None),
                ci_sandbox_workdir=getattr(args, "ci_sandbox_workdir", None),
                ci_sandbox_timeout=float(getattr(args, "ci_sandbox_timeout", 60.0)),
            )
            live_res = run_live_k8s_benchmark(cfg)
            print(json.dumps(live_res.model_dump(mode="json"), indent=2))
            return 0 if live_res.passed else 1
        results = run_adversarial_scenarios() if args.adversarial else run_all_scenarios()
        if args.json:
            print(json.dumps([r.model_dump(mode="json") for r in results], indent=2))
        else:
            print(format_benchmark_table(results))
        return 0 if all(r.passed for r in results) else 1

    if args.command == "scenario":
        res = run_scenario(args.scenario_id)
        print(json.dumps(res.model_dump(mode="json"), indent=2))
        return 0 if res.passed else 1

    if args.command == "serve":
        try:
            app = build_control_plane_app_from_args(args)
            ssl_kwargs = build_uvicorn_ssl_kwargs(args)
        except ValueError as exc:
            print(f"Configuration error: {exc}", file=sys.stderr)
            return 2
        uvicorn.run(app, host=args.host, port=args.port, reload=False, **ssl_kwargs)
        return 0

    if args.command == "serve-monitor":
        try:
            mon_app, _ = build_monitor_service_from_args(args)
            ssl_kwargs = build_uvicorn_ssl_kwargs(args)
        except ValueError as exc:
            print(f"Configuration error: {exc}", file=sys.stderr)
            return 2
        uvicorn.run(mon_app, host=args.host, port=args.port, reload=False, **ssl_kwargs)
        return 0

    if args.command == "serve-executor":
        try:
            exec_app = build_executor_service_from_args(args)
            ssl_kwargs = build_uvicorn_ssl_kwargs(args)
        except ValueError as exc:
            print(f"Configuration error: {exc}", file=sys.stderr)
            return 2
        uvicorn.run(exec_app, host=args.host, port=args.port, reload=False, **ssl_kwargs)
        return 0

    if args.command == "serve-otel":
        try:
            otel_app, _ = build_otel_service_from_args(args)
            ssl_kwargs = build_uvicorn_ssl_kwargs(args)
        except ValueError as exc:
            print(f"Configuration error: {exc}", file=sys.stderr)
            return 2
        uvicorn.run(otel_app, host=args.host, port=args.port, reload=False, **ssl_kwargs)
        return 0

    if args.command == "verify-audit":
        rt = create_banking_runtime()
        rt.env.inject_db_outage()
        rt.orchestrator.run_cycle()
        ok, errors = rt.reference_monitor.audit_ledger.verify_integrity()
        print(
            json.dumps(
                {
                    "valid": ok,
                    "records": len(rt.reference_monitor.audit_ledger.list_records()),
                    "errors": errors,
                },
                indent=2,
            )
        )
        return 0 if ok else 1

    if args.command == "verify-bundle":
        bundle = json.loads(Path(args.bundle_path).read_text(encoding="utf-8"))
        expected_pem = (
            Path(args.public_key_file).read_text(encoding="utf-8")
            if args.public_key_file
            else None
        )
        anchor_pem = (
            Path(args.anchor_public_key_file).read_text(encoding="utf-8")
            if args.anchor_public_key_file
            else None
        )
        ok, errors = AuditLedger.verify_compliance_bundle(
            bundle,
            expected_public_key_pem=expected_pem,
            allow_unpinned_key=bool(args.allow_unpinned),
            require_transparency_anchor=bool(args.require_anchor),
            trusted_anchor_public_key_pem=anchor_pem,
            expected_rekor_origin=getattr(args, "rekor_origin", None),
        )
        print(
            json.dumps(
                {
                    "valid": ok,
                    "record_count": bundle.get("record_count"),
                    "errors": errors,
                },
                indent=2,
            )
        )
        return 0 if ok else 1

    if args.command == "export-schemas":
        written = export_all_schemas(args.out_dir)
        print(
            json.dumps(
                {
                    "out_dir": str(Path(args.out_dir)),
                    "files": [str(p) for p in written],
                },
                indent=2,
            )
        )
        return 0

    if args.command == "export-openapi":
        written = export_all_openapi_specs(args.out_dir)
        print(
            json.dumps(
                {
                    "out_dir": str(Path(args.out_dir)),
                    "files": [str(p) for p in written],
                },
                indent=2,
            )
        )
        return 0

    if args.command == "mcp-proxy":
        try:
            proxy, upstream = build_mcp_proxy_from_args(args)
        except ValueError as exc:
            print(f"Configuration error: {exc}", file=sys.stderr)
            return 2
        try:
            proxy.serve_stdio()
        finally:
            if isinstance(upstream, StdioMcpUpstream):
                upstream.close()
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
