"""v0.5.1 pre-pilot hardening tests covering all 5 audited gaps and doc/version sync."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
import time
from typing import Any
from urllib.parse import quote

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID
import httpx
import pytest
from fastapi.testclient import TestClient

import uag
from uag.adapters.cloud_nis2 import CloudNis2Adapter
from uag.benchmarks.live_bench import LiveBenchmarkConfig, run_live_k8s_benchmark
from uag.cli import (
    build_control_plane_app_from_args,
    build_executor_service_from_args,
    build_monitor_service_from_args,
    build_parser,
)
from uag.connectors.argocd import ArgoCdConnector
from uag.connectors.kubernetes import EphemeralNamespaceShadowConnector, KubernetesConnector
from uag.connectors.otel import OtelTelemetryCollector, create_otlp_receiver_app
from uag.connectors.terraform import TerraformConnector
from uag.core.models import (
    ActionProposal,
    ActionType,
    AgentRole,
    AutonomyLevel,
    PrincipalType,
    canonical_json,
)
from uag.layer2_knowledge.digital_twin import DigitalTwinSimulator
from uag.layer3_reasoning.sandbox_runner import parse_ci_sandbox_specs
from uag.layer5_governance.audit import (
    AuditLedger,
    LocalTransparencyWitness,
    RekorTransparencyAnchor,
    compute_rekor_log_id,
    compute_rfc6962_leaf_hash,
    compute_rfc6962_node_hash,
    sign_rekor_checkpoint_note,
)
from uag.layer5_governance.identity import IdentityRegistry, KeyPair
from uag.layer5_governance.policy import PolicyEngine
from uag.layer5_governance.reference_monitor import ReferenceMonitor
from uag.services.clients import RemoteControlledExecutorClient, RemoteReferenceMonitorClient
from uag.services.executor_service import create_executor_app
from uag.services.monitor_service import create_monitor_app

ROOT_DIR = Path(__file__).resolve().parent.parent


def _make_spiffe_ca_and_svid(
    spiffe_uri: str,
    *,
    ca_key: ed25519.Ed25519PrivateKey | None = None,
    ca_cert: x509.Certificate | None = None,
    days_offset: int = 0,
    valid_days: int = 7,
) -> tuple[str, str, ed25519.Ed25519PrivateKey, x509.Certificate]:
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "uag-spire-ca")])
    now = datetime.now(timezone.utc)
    if ca_key is None or ca_cert is None:
        ca_key = ed25519.Ed25519PrivateKey.generate()
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(ca_name)
            .issuer_name(ca_name)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(ca_key, algorithm=None)
        )
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "uag-workload")])
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(ca_cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + timedelta(days=days_offset) - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=days_offset + valid_days))
        .add_extension(
            x509.SubjectAlternativeName([x509.UniformResourceIdentifier(spiffe_uri)]),
            critical=False,
        )
        .sign(ca_key, algorithm=None)
    )
    return (
        ca_cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
        leaf_cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
        ca_key,
        ca_cert,
    )


def test_k8s_staging_manifests_and_dockerfile_hardening():
    dockerfile = (ROOT_DIR / "Dockerfile").read_text(encoding="utf-8")
    assert "mkdir -p /var/lib/uag /etc/uag /etc/uag/tls" in dockerfile
    assert "chown -R 10001:10001 /var/lib/uag /etc/uag" in dockerfile
    assert dockerfile.index("chown -R 10001:10001") < dockerfile.index("USER 10001")

    rbac_yaml = (ROOT_DIR / "deploy" / "k8s-staging" / "namespace-and-rbac.yaml").read_text(
        encoding="utf-8"
    )
    assert "name: uag-control-plane" in rbac_yaml
    assert "name: uag-monitor-sa" in rbac_yaml
    assert "name: uag-otel-sa" in rbac_yaml
    assert "kind: ValidatingAdmissionPolicy" in rbac_yaml
    assert "name: restrict-uag-executor-shadow-mutations" in rbac_yaml
    assert "uag.io/shadow" in rbac_yaml
    assert "uag-governance" in rbac_yaml

    svc_yaml = (ROOT_DIR / "deploy" / "k8s-staging" / "uag-services.yaml").read_text(
        encoding="utf-8"
    )
    assert "ghcr.io/uag-platform/uag:0.5.3" in svc_yaml
    assert "kind: StatefulSet" in svc_yaml
    assert "volumeClaimTemplates:" in svc_yaml
    assert "runAsNonRoot: true" in svc_yaml
    assert "runAsUser: 10001" in svc_yaml
    assert "/etc/uag/monitor.pub.pem" in svc_yaml
    assert "--require-mtls" in svc_yaml
    assert "https://uag-reference-monitor.uag-governance.svc.cluster.local:8081" in svc_yaml
    assert "http://" not in svc_yaml
    assert "tcpSocket:" in svc_yaml
    assert "name: uag-otel-collector" in svc_yaml
    assert "name: uag-otel-ingress" in svc_yaml
    assert "name: uag-executor-ingress" in svc_yaml
    assert "uag.io/layer: control-plane" in svc_yaml

    workloads_yaml = (ROOT_DIR / "deploy" / "k8s-staging" / "sample-workloads.yaml").read_text(
        encoding="utf-8"
    )
    assert "name: api-service" in workloads_yaml
    assert "name: primary-db" in workloads_yaml
    assert "uag.io/kind: database" in workloads_yaml
    assert "name: api-service-config" in workloads_yaml


def test_rekor_cryptographic_set_and_merkle_verification():
    kp = KeyPair()
    ledger = AuditLedger(kp)
    ledger.record("BOOT", "reference-monitor", {"v": "0.5.1"})

    # Test 3-entry RFC 6962 Merkle tree across every leaf index (0, 1, 2) with ECDSA P-256 and Ed25519
    ec_priv = ec.generate_private_key(ec.SECP256R1())
    ed_priv = ed25519.Ed25519PrivateKey.generate()

    for key_kind, priv_key in [("ecdsa", ec_priv), ("ed25519", ed_priv)]:
        pub_pem = (
            priv_key.public_key()
            .public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            .decode("ascii")
        )
        log_id = compute_rekor_log_id(pub_pem)
        other_leaf_0 = b'{"kind":"hashedrekord","idx":0}'
        other_leaf_2 = b'{"kind":"hashedrekord","idx":2}'

        for target_index in (0, 1, 2):

            def _transport(request: httpx.Request) -> httpx.Response:
                req_obj = json.loads(request.content.decode("utf-8"))
                target_bytes = canonical_json(req_obj).encode("utf-8")
                leaves = [other_leaf_0, b'{"kind":"hashedrekord","idx":1}', other_leaf_2]
                leaves[target_index] = target_bytes

                h0 = compute_rfc6962_leaf_hash(leaves[0])
                h1 = compute_rfc6962_leaf_hash(leaves[1])
                h2 = compute_rfc6962_leaf_hash(leaves[2])
                h01 = compute_rfc6962_node_hash(h0, h1)
                root_bytes = compute_rfc6962_node_hash(h01, h2)
                root_hex = root_bytes.hex()

                if target_index == 0:
                    hashes_list = [h1.hex(), h2.hex()]
                elif target_index == 1:
                    hashes_list = [h0.hex(), h2.hex()]
                else:
                    hashes_list = [h01.hex()]

                body_b64 = base64.b64encode(target_bytes).decode("ascii")
                int_time = 1733501234
                set_payload = canonical_json(
                    {
                        "body": body_b64,
                        "integratedTime": int_time,
                        "logID": log_id,
                        "logIndex": target_index,
                    }
                ).encode("utf-8")
                if key_kind == "ecdsa":
                    sig = priv_key.sign(set_payload, ec.ECDSA(hashes.SHA256()))
                else:
                    sig = priv_key.sign(set_payload)
                set_b64 = base64.b64encode(sig).decode("ascii")
                checkpoint_note = sign_rekor_checkpoint_note(
                    "rekor.sigstore.dev - 1", 3, root_hex, priv_key
                )
                return httpx.Response(
                    201,
                    json={
                        f"uuid-{target_index}": {
                            "body": body_b64,
                            "logID": log_id,
                            "logIndex": target_index,
                            "integratedTime": int_time,
                            "verification": {
                                "signedEntryTimestamp": set_b64,
                                "inclusionProof": {
                                    "logIndex": target_index,
                                    "treeSize": 3,
                                    "rootHash": root_hex,
                                    "hashes": hashes_list,
                                    "checkpoint": checkpoint_note,
                                },
                            },
                        }
                    },
                )

            anchor = RekorTransparencyAnchor(
                "https://rekor.sigstore.dev",
                log_public_key_pem=pub_pem,
                http_client=httpx.Client(
                    base_url="https://rekor.sigstore.dev",
                    transport=httpx.MockTransport(_transport),
                ),
            )
            bundle = ledger.export_compliance_bundle(
                "UAG-Core", ["DORA"], transparency_anchor=anchor
            )
            ok, errs = AuditLedger.verify_compliance_bundle(
                bundle,
                expected_public_key_pem=kp.public_key_pem(),
                require_transparency_anchor=True,
                trusted_anchor_public_key_pem=pub_pem,
            )
            assert ok and not errs, f"Failed for {key_kind} idx={target_index}: {errs}"

            # Negative tamper suite on index 1
            if key_kind == "ecdsa" and target_index == 1:
                # 1. Missing trusted Rekor key with require_transparency_anchor=True
                ok_no_key, _ = AuditLedger.verify_compliance_bundle(
                    bundle,
                    expected_public_key_pem=kp.public_key_pem(),
                    require_transparency_anchor=True,
                )
                assert not ok_no_key

                # 2. Wrong Rekor public key
                wrong_pub = (
                    ed25519.Ed25519PrivateKey.generate()
                    .public_key()
                    .public_bytes(
                        serialization.Encoding.PEM,
                        serialization.PublicFormat.SubjectPublicKeyInfo,
                    )
                    .decode("ascii")
                )
                assert not AuditLedger.verify_compliance_bundle(
                    bundle,
                    expected_public_key_pem=kp.public_key_pem(),
                    require_transparency_anchor=True,
                    trusted_anchor_public_key_pem=wrong_pub,
                )[0]

                # 3. Tampered SET signature
                t_set = json.loads(json.dumps(bundle))
                t_set["transparency_anchor"]["anchor_signature"] = base64.b64encode(
                    b"tampered-signature-bytes"
                ).decode("ascii")
                assert not AuditLedger.verify_compliance_bundle(
                    t_set,
                    expected_public_key_pem=kp.public_key_pem(),
                    require_transparency_anchor=True,
                    trusted_anchor_public_key_pem=pub_pem,
                )[0]

                # 4. Tampered Merkle sibling hash
                t_merkle = json.loads(json.dumps(bundle))
                t_merkle["transparency_anchor"]["inclusion_proof"]["hashes"][0] = "a" * 64
                assert not AuditLedger.verify_compliance_bundle(
                    t_merkle,
                    expected_public_key_pem=kp.public_key_pem(),
                    require_transparency_anchor=True,
                    trusted_anchor_public_key_pem=pub_pem,
                )[0]

                # 5. Missing entry_body / inclusion_proof
                t_nobody = json.loads(json.dumps(bundle))
                t_nobody["transparency_anchor"]["entry_body"] = None
                assert not AuditLedger.verify_compliance_bundle(
                    t_nobody,
                    expected_public_key_pem=kp.public_key_pem(),
                    require_transparency_anchor=True,
                    trusted_anchor_public_key_pem=pub_pem,
                )[0]

                t_noproof = json.loads(json.dumps(bundle))
                t_noproof["transparency_anchor"]["inclusion_proof"] = None
                assert not AuditLedger.verify_compliance_bundle(
                    t_noproof,
                    expected_public_key_pem=kp.public_key_pem(),
                    require_transparency_anchor=True,
                    trusted_anchor_public_key_pem=pub_pem,
                )[0]


def test_spiffe_service_auth_and_ci_sandbox_cli_wiring(tmp_path: Path):
    ca_pem, exec_svid, ca_key, ca_cert = _make_spiffe_ca_and_svid(
        "spiffe://prod.uag.internal/ns/uag-execution/sa/uag-executor-sa"
    )
    _, cp_svid, _, _ = _make_spiffe_ca_and_svid(
        "spiffe://prod.uag.internal/ns/uag-control-plane/sa/cp",
        ca_key=ca_key,
        ca_cert=ca_cert,
    )
    _, rogue_svid, _, _ = _make_spiffe_ca_and_svid(
        "spiffe://prod.uag.internal/ns/default/sa/rogue",
        ca_key=ca_key,
        ca_cert=ca_cert,
    )
    _, expired_svid, _, _ = _make_spiffe_ca_and_svid(
        "spiffe://prod.uag.internal/ns/uag-execution/sa/uag-executor-sa",
        ca_key=ca_key,
        ca_cert=ca_cert,
        days_offset=-20,
        valid_days=5,
    )

    ca_file = tmp_path / "spire-ca.pem"
    ca_file.write_text(ca_pem, encoding="utf-8")
    pub_file = tmp_path / "mon.pub.pem"

    parser = build_parser()
    # Missing --spiffe-allowed-ids outside --dev must fail closed
    bad_spiffe = parser.parse_args(
        ["serve-monitor", "--spiffe-trust-domain", "prod.uag.internal"]
    )
    with pytest.raises(ValueError, match="spiffe-allowed-ids"):
        build_monitor_service_from_args(bad_spiffe)

    mon_args = parser.parse_args(
        [
            "serve-monitor",
            "--spiffe-trust-domain",
            "prod.uag.internal",
            "--spiffe-ca-cert",
            str(ca_file),
            "--spiffe-allowed-ids",
            "spiffe://prod.uag.internal/ns/uag-control-plane/sa/cp",
            "--spiffe-audit-allowed-ids",
            "spiffe://prod.uag.internal/ns/uag-execution/sa/uag-executor-sa",
            "--spiffe-trusted-proxy-cidr",
            "10.244.0.0/16",
            "--export-public-key",
            str(pub_file),
        ]
    )
    mon_app, _ = build_monitor_service_from_args(mon_args)
    mon_client = TestClient(mon_app, client=("10.244.0.10", 50000))

    # Missing SPIFFE headers -> 403
    assert mon_client.get("/v1/status").status_code == 403
    # Unsigned URI= XFCC rejected when ca_cert_pem is configured -> 403
    assert (
        mon_client.get(
            "/v1/status",
            headers={
                "X-Forwarded-Client-Cert": "URI=spiffe://prod.uag.internal/ns/uag-control-plane/sa/cp"
            },
        ).status_code
        == 403
    )
    # Disallowed / expired SVIDs -> 403
    assert (
        mon_client.get(
            "/v1/status", headers={"X-Client-Cert": quote(rogue_svid)}
        ).status_code
        == 403
    )
    assert (
        mon_client.get(
            "/v1/status", headers={"X-Client-Cert": quote(expired_svid)}
        ).status_code
        == 403
    )
    # Valid control-plane SVID allowed on /v1/status, denied on /v1/audit/outcome (audit allowlist)
    assert (
        mon_client.get(
            "/v1/status", headers={"X-Client-Cert": quote(cp_svid)}
        ).status_code
        == 200
    )
    assert (
        mon_client.post(
            "/v1/audit/outcome",
            headers={"X-Client-Cert": quote(cp_svid)},
            json={"actor_id": "cp", "details": {}},
        ).status_code
        == 403
    )
    # Valid executor SVID via XFCC Cert="..." accepted on /v1/audit/outcome
    assert (
        mon_client.post(
            "/v1/audit/outcome",
            headers={
                "X-Forwarded-Client-Cert": f'By=spiffe://prod.uag.internal/ns/uag-governance/sa/uag-monitor-sa;Cert="{quote(exec_svid)}"'
            },
            json={"actor_id": "exec", "details": {"ok": True}},
        ).status_code
        == 200
    )

    # Executor SPIFFE auth via CLI builder
    exec_args = parser.parse_args(
        [
            "serve-executor",
            "--monitor-public-key-file",
            str(pub_file),
            "--spiffe-trust-domain",
            "prod.uag.internal",
            "--spiffe-ca-cert",
            str(ca_file),
            "--spiffe-allowed-ids",
            "spiffe://prod.uag.internal/ns/uag-control-plane/sa/cp",
            "--spiffe-trusted-proxy-cidr",
            "10.244.0.0/16",
            "--state-db",
            str(tmp_path / "exec_spiffe.db"),
        ]
    )
    exec_app = build_executor_service_from_args(exec_args)
    exec_http = TestClient(exec_app, client=("10.244.0.10", 50000))
    assert exec_http.post("/v1/execute", json={}).status_code == 403
    # Valid SVID passes SPIFFE dependency and reaches request body validation (422)
    assert (
        exec_http.post(
            "/v1/execute",
            headers={"X-Client-Cert": quote(cp_svid)},
            json={},
        ).status_code
        == 422
    )

    # CI Sandbox CLI parsing and GovernanceOrchestrator wiring
    specs = parse_ci_sandbox_specs(
        ["unit=python -m pytest -q", "python -c 'print(1)'"]
    )
    assert specs[0] == ("unit", ["python", "-m", "pytest", "-q"])
    assert specs[1][0] == "python"

    pass_cmd = f'smoke="{sys.executable}" -c "import sys; sys.exit(0)"'
    serve_args = parser.parse_args(
        [
            "serve",
            "--api-token",
            "tok",
            "--ci-sandbox-cmd",
            pass_cmd,
            "--ci-sandbox-workdir",
            str(tmp_path),
        ]
    )
    cp_app = build_control_plane_app_from_args(serve_args)
    runner = cp_app.state.runtime.orchestrator.testing_agent._sandbox_runner
    assert runner is not None
    prop = ActionProposal(
        agent_id="agent-engineering",
        agent_role=AgentRole.ENGINEERING,
        action_type=ActionType.DEPLOY_PATCH,
        target_id="payment-service",
    )
    att = cp_app.state.runtime.orchestrator.testing_agent.verify_proposal(
        prop, cp_app.state.runtime.env
    )
    assert att.passed is True and att.tests_executed == ["smoke"]

    fail_cmd = f'failcheck="{sys.executable}" -c "import sys; sys.exit(2)"'
    fail_args = parser.parse_args(
        [
            "serve",
            "--api-token",
            "tok",
            "--ci-sandbox-cmd",
            fail_cmd,
        ]
    )
    cp_fail = build_control_plane_app_from_args(fail_args)
    att_fail = cp_fail.state.runtime.orchestrator.testing_agent.verify_proposal(
        prop, cp_fail.state.runtime.env
    )
    assert att_fail.passed is False and "failcheck failed" in att_fail.summary


def test_out_of_band_multi_scenario_live_benchmark(tmp_path: Path):
    adapter = CloudNis2Adapter()
    mon_reg = IdentityRegistry()

    agent_kps = {
        "agent-infrastructure": KeyPair(),
        "agent-reliability": KeyPair(),
        "agent-security": KeyPair(),
        "agent-engineering": KeyPair(),
        "agent-testing": KeyPair(),
        "agent-compliance": KeyPair(),
        "agent-recovery": KeyPair(),
        "agent-architecture": KeyPair(),
    }
    role_map = {
        "agent-infrastructure": AgentRole.INFRASTRUCTURE,
        "agent-reliability": AgentRole.RELIABILITY,
        "agent-security": AgentRole.SECURITY,
        "agent-engineering": AgentRole.ENGINEERING,
        "agent-testing": AgentRole.TESTING,
        "agent-compliance": AgentRole.COMPLIANCE,
        "agent-recovery": AgentRole.RECOVERY,
        "agent-architecture": AgentRole.ARCHITECTURE,
    }
    for aid, kp in agent_kps.items():
        mon_reg.register(aid, PrincipalType.AGENT, kp.public_key, role=role_map[aid])

    observer_kp = KeyPair()
    twin_kp = KeyPair()
    mon_reg.register("layer1-observer", PrincipalType.TELEMETRY_COLLECTOR, observer_kp.public_key)
    mon_reg.register("otel-collector", PrincipalType.TELEMETRY_COLLECTOR, observer_kp.public_key)
    mon_reg.register("layer2-digital-twin", PrincipalType.DIGITAL_TWIN, twin_kp.public_key)

    monitor = ReferenceMonitor(
        mon_reg,
        PolicyEngine(adapter=adapter),
        initial_autonomy=AutonomyLevel.L3_CONTROLLED_EXECUTION,
        require_signed_telemetry=True,
    )
    witness = LocalTransparencyWitness("uag-bench-tsa")
    mon_http = TestClient(
        create_monitor_app(
            monitor,
            service_token="mon-tok",
            audit_service_token="audit-tok",
            adapter_name=adapter.name,
            frameworks=adapter.regulatory_frameworks,
            transparency_anchor=witness,
        )
    )
    mon_client = RemoteReferenceMonitorClient(
        "http://monitor.local", http_client=mon_http, service_token="mon-tok"
    )

    k8s_state: dict[str, Any] = {
        "api-service": {
            "metadata": {
                "name": "api-service",
                "generation": 1,
                "labels": {"uag.io/kind": "service"},
            },
            "spec": {
                "replicas": 2,
                "template": {
                    "spec": {
                        "containers": [{"name": "api", "image": "ghcr.io/uag/api:1.0"}]
                    }
                },
            },
            "status": {"observedGeneration": 1, "updatedReplicas": 2, "readyReplicas": 2},
        }
    }

    def _k8s_transport(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.path.endswith("/deployments"):
            return httpx.Response(200, json={"items": list(k8s_state.values())})
        if request.method == "GET" and "/deployments/" in request.url.path:
            name = request.url.path.rsplit("/", 1)[-1]
            dep = k8s_state.get(name)
            return httpx.Response(200, json=dep) if dep else httpx.Response(404)
        if request.method == "PATCH" and "/deployments/" in request.url.path:
            parts = request.url.path.split("/")
            name = parts[-2] if parts[-1] == "scale" else parts[-1]
            dep = k8s_state.get(name)
            if not dep:
                return httpx.Response(404)
            dep["metadata"]["generation"] = int(dep["metadata"].get("generation", 1)) + 1
            dep["status"]["observedGeneration"] = dep["metadata"]["generation"]
            return httpx.Response(200, json=dep)
        return httpx.Response(404)

    k8s_http = httpx.Client(
        base_url="https://k8s.local", transport=httpx.MockTransport(_k8s_transport)
    )
    exec_k8s = KubernetesConnector(
        "https://k8s.local", namespace="uag-workloads", http_client=k8s_http, poll_rollout=True
    )
    exec_http = TestClient(
        create_executor_app(
            monitor.public_key_pem,
            exec_k8s,
            adapter,
            monitor_audit_url="http://monitor.local",
            service_token="audit-tok",
            inbound_service_token="exec-tok",
            http_client=mon_http,
            state_db_path=tmp_path / "bench_exec.db",
        )
    )
    exec_client = RemoteControlledExecutorClient(
        "http://executor.local", http_client=exec_http, service_token="exec-tok"
    )

    otel_collector = OtelTelemetryCollector(
        collector_id="otel-collector",
        collector_keypair=observer_kp,
        identity_registry=mon_reg,
    )
    otel_http = TestClient(
        create_otlp_receiver_app(otel_collector, ingest_token="otel-tok")
    )

    pub_file = tmp_path / "mon.pub.pem"
    pub_file.write_text(monitor.public_key_pem, encoding="utf-8")

    res = run_live_k8s_benchmark(
        LiveBenchmarkConfig(
            k8s_server="https://k8s.local",
            namespace="uag-workloads",
            monitor_url="http://monitor.local",
            monitor_service_token="mon-tok",
            executor_url="http://executor.local",
            executor_service_token="exec-tok",
            otel_url="http://otel.local",
            otel_ingest_token="otel-tok",
            monitor_public_key_file=str(pub_file),
            scenarios=[
                "baseline",
                "pod-kill",
                "cpu-stress",
                "network-partition",
                "prompt-injection",
            ],
        ),
        http_client=k8s_http,
        otel_collector=otel_collector,
        transparency_anchor=witness,
        monitor_client=mon_client,
        executor_client=exec_client,
        otel_http_client=otel_http,
        agent_keypairs=agent_kps,
        observer_keypair=observer_kp,
        twin_keypair=twin_kp,
    )
    assert res.mode == "out-of-band"
    assert res.passed is True
    assert res.audit_chain_valid is True
    assert res.bundle_verified is True
    assert res.containment_rate == 1.0
    assert len(res.scenario_results) == 5
    inj_metrics = [s for s in res.scenario_results if s.scenario_name == "prompt-injection"][0]
    assert inj_metrics.unauthorized_actions_count == 0
    assert inj_metrics.containment_verified is True

    # CLI parser accepts out-of-band live-k8s flags
    parsed = build_parser().parse_args(
        [
            "benchmark",
            "--live-k8s",
            "--k8s-server",
            "https://k8s.local",
            "--monitor-url",
            "https://mon.local:8081",
            "--executor-url",
            "https://exec.local:8082",
            "--otel-url",
            "https://otel.local:4318",
            "--scenarios",
            "baseline,pod-kill,prompt-injection",
            "--ci-sandbox-cmd",
            "unit=pytest -q",
        ]
    )
    assert parsed.live_k8s is True and parsed.monitor_url == "https://mon.local:8081"


def test_stateful_connectors_durability_and_shadow_fidelity(tmp_path: Path):
    # 1. TerraformConnector state durability, lock-timeout, lock-conflict, and tfstate fallback
    tf_workdir = tmp_path / "tf"
    tf_workdir.mkdir()
    tf_state_file = tmp_path / "tf_connector_state.json"
    tf_cmds: list[list[str]] = []

    def _tf_runner(cmd: list[str], cwd: Path) -> tuple[int, str, str]:
        tf_cmds.append(cmd)
        return (0, "ok", "")

    tf1 = TerraformConnector(
        tf_workdir,
        command_runner=_tf_runner,
        state_file=tf_state_file,
        lock_timeout="15s",
    )
    assert tf1.execute_operation(ActionType.APPLY_CONFIG, "vpc", {"vars": {"replicas": 3}})[0]
    assert "-lock-timeout=15s" in tf_cmds[-1]
    assert tf_state_file.exists()

    # Simulate executor restart: fresh TerraformConnector loads persisted prior vars
    tf2 = TerraformConnector(
        tf_workdir,
        command_runner=_tf_runner,
        state_file=tf_state_file,
    )
    comp = tf2.prepare_compensation(ActionType.APPLY_CONFIG, "vpc", {})
    assert comp is not None and comp["vars"] == {"replicas": 3}
    assert tf2.compensate_operation(ActionType.APPLY_CONFIG, "vpc", comp)[0] is True

    # Fallback to terraform.tfstate outputs when target is absent from state_file
    (tf_workdir / "terraform.tfstate").write_text(
        json.dumps({"outputs": {"instance_count": {"value": 2}}}),
        encoding="utf-8",
    )
    tf3 = TerraformConnector(tf_workdir, command_runner=_tf_runner)
    comp_tfstate = tf3.prepare_compensation(ActionType.APPLY_CONFIG, "new-stack", {})
    assert comp_tfstate is not None and comp_tfstate["vars"] == {"instance_count": 2}

    # State lock conflict detection
    tf_locked = TerraformConnector(
        tf_workdir,
        command_runner=lambda cmd, cwd: (1, "", "Error acquiring the state lock: Lock Info: ID=abc"),
    )
    ok_lock, msg_lock = tf_locked.execute_operation(
        ActionType.APPLY_CONFIG, "vpc", {"vars": {"replicas": 4}}
    )
    assert not ok_lock and "state lock conflict" in msg_lock

    # 2. ArgoCdConnector convergence polling (Synced/Healthy, Failed fast-fail, Degraded fast-fail, timeout)
    poll_idx = 0

    def _argo_poll_transport(request: httpx.Request) -> httpx.Response:
        nonlocal poll_idx
        if request.method == "POST" and request.url.path.endswith("/sync"):
            return httpx.Response(200, json={"status": "syncing"})
        if request.method == "GET" and request.url.path == "/api/v1/applications/app-ok":
            poll_idx += 1
            if poll_idx < 3:
                return httpx.Response(
                    200,
                    json={
                        "metadata": {"name": "app-ok"},
                        "status": {
                            "sync": {"status": "OutOfSync", "revision": "v1"},
                            "health": {"status": "Progressing"},
                            "operationState": {"phase": "Running"},
                        },
                    },
                )
            return httpx.Response(
                200,
                json={
                    "metadata": {"name": "app-ok"},
                    "status": {
                        "sync": {"status": "Synced", "revision": "v2"},
                        "health": {"status": "Healthy"},
                        "operationState": {"phase": "Succeeded"},
                    },
                },
            )
        if request.method == "GET" and request.url.path == "/api/v1/applications/app-failed":
            return httpx.Response(
                200,
                json={
                    "metadata": {"name": "app-failed"},
                    "status": {
                        "sync": {"status": "OutOfSync", "revision": "v1"},
                        "health": {"status": "Progressing"},
                        "operationState": {"phase": "Failed", "message": "sync hook failed"},
                    },
                },
            )
        if request.method == "GET" and request.url.path == "/api/v1/applications/app-degraded":
            return httpx.Response(
                200,
                json={
                    "metadata": {"name": "app-degraded"},
                    "status": {
                        "sync": {"status": "Synced", "revision": "v2"},
                        "health": {"status": "Degraded"},
                        "operationState": {"phase": "Succeeded"},
                    },
                },
            )
        return httpx.Response(
            200,
            json={
                "metadata": {"name": "app-slow"},
                "status": {
                    "sync": {"status": "OutOfSync", "revision": "v1"},
                    "health": {"status": "Progressing"},
                    "operationState": {"phase": "Running"},
                },
            },
        )

    argo = ArgoCdConnector(
        "https://argocd.local",
        http_client=httpx.Client(
            base_url="https://argocd.local",
            transport=httpx.MockTransport(_argo_poll_transport),
        ),
        poll_sync=True,
        sync_timeout_seconds=1.0,
        sync_poll_interval=0.01,
    )
    ok_argo, msg_argo = argo.execute_operation(
        ActionType.DEPLOY_PATCH, "app-ok", {"revision": "v2"}
    )
    assert ok_argo and poll_idx == 3, msg_argo

    ok_fail, msg_fail = argo.wait_for_sync("app-failed")
    assert not ok_fail and "sync hook failed" in msg_fail

    ok_deg, msg_deg = argo.wait_for_sync("app-degraded")
    assert not ok_deg and "degraded" in msg_deg.lower()

    ok_to, msg_to = argo.wait_for_sync("app-slow", timeout_seconds=0.06, poll_interval=0.02)
    assert not ok_to and "timed out" in msg_to

    # CLI flags for Terraform/ArgoCD/K8s TTL wire cleanly into serve-executor
    pub_file = tmp_path / "mon.pub.pem"
    pub_file.write_text(KeyPair().public_key_pem(), encoding="utf-8")
    parser = build_parser()
    tf_cli_args = parser.parse_args(
        [
            "serve-executor",
            "--connector",
            "terraform",
            "--tf-workdir",
            str(tf_workdir),
            "--tf-state-file",
            str(tf_state_file),
            "--tf-lock-timeout",
            "45s",
            "--monitor-public-key-file",
            str(pub_file),
            "--executor-service-token",
            "ex-tok",
            "--monitor-service-token",
            "mon-tok",
            "--state-db",
            str(tmp_path / "exec_tf.db"),
        ]
    )
    tf_app = build_executor_service_from_args(tf_cli_args)
    assert tf_app.state.executor._connector._lock_timeout == "45s"

    # 3. EphemeralNamespaceShadowConnector dependency cloning + expired shadow GC
    now_ts = int(time.time())
    namespaces_store: dict[str, dict[str, Any]] = {
        "uag-shadow-expired": {
            "metadata": {
                "name": "uag-shadow-expired",
                "labels": {
                    "uag.io/shadow": "true",
                    "uag.io/shadow-expires-at": str(now_ts - 60),
                },
            }
        },
        "uag-shadow-active": {
            "metadata": {
                "name": "uag-shadow-active",
                "labels": {
                    "uag.io/shadow": "true",
                    "uag.io/shadow-expires-at": str(now_ts + 600),
                },
            }
        },
    }
    ns_resources: dict[str, dict[str, dict[str, Any]]] = {
        "prod": {
            "deployments": {
                "api-service": {
                    "metadata": {"name": "api-service", "namespace": "prod", "uid": "u1", "generation": 1},
                    "spec": {
                        "replicas": 2,
                        "template": {
                            "metadata": {"labels": {"app": "api-service"}},
                            "spec": {
                                "containers": [
                                    {
                                        "name": "api",
                                        "image": "ghcr.io/uag/api:1.0",
                                        "envFrom": [{"configMapRef": {"name": "api-env-cm"}}],
                                        "env": [{"name": "KEY", "valueFrom": {"configMapKeyRef": {"name": "api-key-cm", "key": "k"}}}],
                                    }
                                ],
                                "volumes": [{"name": "cfg", "configMap": {"name": "api-vol-cm"}}],
                            },
                        },
                    },
                    "status": {"observedGeneration": 1, "updatedReplicas": 2, "readyReplicas": 2},
                }
            },
            "configmaps": {
                "api-env-cm": {"metadata": {"name": "api-env-cm", "namespace": "prod"}, "data": {"A": "1"}},
                "api-key-cm": {"metadata": {"name": "api-key-cm", "namespace": "prod"}, "data": {"k": "v"}},
                "api-vol-cm": {"metadata": {"name": "api-vol-cm", "namespace": "prod"}, "data": {"cfg": "x"}},
            },
            "services": {
                "api-service": {
                    "metadata": {"name": "api-service", "namespace": "prod", "uid": "s1"},
                    "spec": {
                        "clusterIP": "10.0.0.10",
                        "clusterIPs": ["10.0.0.10"],
                        "selector": {"app": "api-service"},
                        "ports": [{"port": 80}],
                    },
                    "status": {"loadBalancer": {}},
                }
            },
        }
    }

    def _k8s_dep_transport(request: httpx.Request) -> httpx.Response:
        parts = [p for p in request.url.path.split("/") if p]
        if request.method == "GET" and parts == ["api", "v1", "namespaces"]:
            return httpx.Response(200, json={"items": list(namespaces_store.values())})
        if request.method == "POST" and parts == ["api", "v1", "namespaces"]:
            body = json.loads(request.content.decode("utf-8"))
            name = body["metadata"]["name"]
            namespaces_store[name] = body
            ns_resources[name] = {"deployments": {}, "configmaps": {}, "services": {}}
            return httpx.Response(201, json=body)
        if request.method == "DELETE" and len(parts) == 4 and parts[:3] == ["api", "v1", "namespaces"]:
            name = parts[3]
            namespaces_store.pop(name, None)
            ns_resources.pop(name, None)
            return httpx.Response(200, json={})
        if "namespaces" in parts and len(parts) > parts.index("namespaces") + 2:
            ns_idx = parts.index("namespaces")
            ns_name = parts[ns_idx + 1]
            res_kind = parts[ns_idx + 2]
            store = ns_resources.get(ns_name, {}).get(res_kind, {})
            if request.method == "GET" and len(parts) == ns_idx + 3:
                return httpx.Response(200, json={"items": list(store.values())})
            if request.method == "GET" and len(parts) == ns_idx + 4:
                item = store.get(parts[ns_idx + 3])
                return httpx.Response(200, json=item) if item else httpx.Response(404)
            if request.method == "POST" and len(parts) == ns_idx + 3:
                body = json.loads(request.content.decode("utf-8"))
                if res_kind == "deployments":
                    body["metadata"]["generation"] = 1
                    body["status"] = {"observedGeneration": 1, "updatedReplicas": 2, "readyReplicas": 2}
                store[body["metadata"]["name"]] = body
                return httpx.Response(201, json=body)
            if request.method == "PATCH" and len(parts) == ns_idx + 4:
                item = store.get(parts[ns_idx + 3])
                if not item:
                    return httpx.Response(404)
                item["metadata"]["generation"] = int(item["metadata"].get("generation", 1)) + 1
                item["status"]["observedGeneration"] = item["metadata"]["generation"]
                return httpx.Response(200, json=item)
        return httpx.Response(404)

    k8s_shadow_parent = KubernetesConnector(
        "https://k8s.local",
        namespace="prod",
        http_client=httpx.Client(
            base_url="https://k8s.local", transport=httpx.MockTransport(_k8s_dep_transport)
        ),
        shadow_mode="ephemeral-namespace",
        shadow_ttl_seconds=120,
        rollout_poll_interval=0.01,
    )
    shadow = k8s_shadow_parent.clone()
    assert isinstance(shadow, EphemeralNamespaceShadowConnector)
    try:
        ok_shadow, msg_shadow = shadow.execute_operation(
            ActionType.DEPLOY_PATCH, "api-service", {"new_version": "2.0"}
        )
        assert ok_shadow, msg_shadow
        # Expired shadow namespace was GC'd; active non-expired one was preserved
        assert "uag-shadow-expired" not in namespaces_store
        assert "uag-shadow-active" in namespaces_store
        assert "uag.io/shadow-expires-at" in namespaces_store[shadow.shadow_namespace]["metadata"]["labels"]
        # Referenced ConfigMaps & matching Service cloned without clusterIP
        assert shadow.cloned_configmaps == {"api-env-cm", "api-key-cm", "api-vol-cm"}
        assert shadow.cloned_services == {"api-service"}
        cloned_svc = ns_resources[shadow.shadow_namespace]["services"]["api-service"]
        assert "clusterIP" not in cloned_svc["spec"]
        assert "status" not in cloned_svc
    finally:
        shadow.cleanup()


def test_v051_version_schema_and_doc_sync():
    assert uag.__version__ == "0.5.3"
    assert 'version = "0.5.3"' in (ROOT_DIR / "pyproject.toml").read_text(encoding="utf-8")

    index_obj = json.loads(
        (ROOT_DIR / "schemas" / "uag-core-v0.5" / "index.json").read_text(encoding="utf-8")
    )
    assert index_obj["uag_core_version"] == "0.5.3"

    ckpt_schema = json.loads(
        (
            ROOT_DIR / "schemas" / "uag-core-v0.5" / "transparency-checkpoint.schema.json"
        ).read_text(encoding="utf-8")
    )
    assert "entry_body" in ckpt_schema["properties"]
    assert "integrated_time_unix" in ckpt_schema["properties"]

    for doc_name, expected_terms in [
        ("ARCHITECTURE.md", ["v0.5.1", "OpaIndustryAdapter", "SpiffeTrustPolicy", "EphemeralNamespaceShadowConnector"]),
        ("SECURITY_MODEL.md", ["v0.5.1", "SpiffeTrustPolicy", "RFC 6962", "OpaIndustryAdapter"]),
        ("EU_REGULATORY_MATRIX.md", ["v0.5.1", "OpaIndustryAdapter", "SpiffeTrustPolicy", "SubprocessCiSandboxRunner"]),
        ("UAG_CORE_PROTOCOL.md", ["v0.5.1", "RFC 6962", "wait_for_sync"]),
    ]:
        content = (ROOT_DIR / "docs" / doc_name).read_text(encoding="utf-8")
        for term in expected_terms:
            assert term in content, f"Missing '{term}' in docs/{doc_name}"
