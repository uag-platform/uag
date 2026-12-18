"""v0.5.3 pre-pilot hygiene regression tests closing STRATEGY.md Section 2.4 caveats."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
import httpx
import pytest

import uag
from uag.adapters.cedar import CedarIndustryAdapter
from uag.adapters.opa import OpaIndustryAdapter
from uag.benchmarks.live_bench import LiveBenchmarkConfig, run_live_k8s_benchmark
from uag.cli import (
    build_executor_service_from_args,
    build_monitor_service_from_args,
    build_parser,
)
from uag.connectors.otel import OtelTelemetryCollector, create_otlp_receiver_app
from uag.core.models import (
    ActionProposal,
    ActionType,
    AgentRole,
    AutonomyLevel,
    GovernanceDecision,
    GovernanceDecisionType,
    Incident,
    RiskLevel,
    TrustLevel,
    canonical_json,
)
from uag.layer3_reasoning.llm_provider import ReasoningBackend
from uag.layer5_governance.audit import (
    AuditLedger,
    LocalTransparencyWitness,
    RekorTransparencyAnchor,
    compute_rekor_log_id,
    compute_rfc6962_leaf_hash,
    compute_rfc6962_node_hash,
    sign_rekor_checkpoint_note,
    verify_rekor_checkpoint_note,
)
from uag.layer5_governance.identity import KeyPair
from uag.layer5_governance.policy import PolicyContext
from uag.layer5_governance.spiffe import SpiffeTrustPolicy
from fastapi.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parent.parent


def _make_k8s_mock_state() -> dict[str, Any]:
    return {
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


def test_formal_models_and_ci_prover_jobs():
    pv = (ROOT_DIR / "formal" / "uag_core.pv").read_text(encoding="utf-8")
    for expected in [
        "free safe_mode_ch : channel [private].",
        "table registered_agents(pkey).",
        "table used_nonces(bitstring).",
        "event NonceConsumed(bitstring, bitstring).",
        "axiom n:bitstring, s1:bitstring, s2:bitstring;",
        "let SafeModeState()",
        "let IssueAiGrant(",
        "let ProposingAgent(sk_prop: skey)",
        "let (=TAG_PROPOSAL, =prop_id, =act, =target, =ph, =tainted) = checksign(prop_sig, proposer_pk) in",
        "let Operator1(sk_op1: skey)",
        "let Operator2(sk_op2: skey)",
        "let OperatorQuorumVerifier(pk_op1: pkey, pk_op2: pkey)",
        "out(c, sk_comp);",
        "insert registered_agents(pk(sk_comp));",
        "get used_nonces(=nonce) in 0 else (",
    ]:
        assert expected in pv, f"Missing expected ProVerif modeling construct: {expected}"

    apa = (ROOT_DIR / "formal" / "UagCoreApalache.tla").read_text(encoding="utf-8")
    for expected in [
        "@typeAlias: receipt = { status: Str, target: Str };",
        "@typeAlias: esc = {",
        "@typeAlias: grant = {",
        "Str -> $receipt;",
        "Set($esc);",
        "Set($grant);",
        "CInit ==",
        "AllSafetyInvariants ==",
        "SafeModeNoAutoGrantAction ==",
    ]:
        assert expected in apa, f"Missing expected Apalache construct: {expected}"
    assert "Cardinality(" not in apa

    ci_yml = (ROOT_DIR / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    for job in ["formal-tlc:", "formal-proverif:", "formal-apalache:"]:
        assert job in ci_yml
    assert "proverif formal/uag_core.pv" in ci_yml
    assert "apalache-mc typecheck formal/UagCoreApalache.tla" in ci_yml
    assert "--inv=AllSafetyInvariants" in ci_yml
    assert "--inv=SafeModeNoAutoGrantAction" in ci_yml


def test_live_bench_chaos_mesh_zero_incident_fails():
    k8s_state = _make_k8s_mock_state()

    def _no_effect_transport(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.method == "POST" and "/apis/chaos-mesh.org/v1alpha1/" in path:
            return httpx.Response(201, json=json.loads(request.content.decode("utf-8")))
        if request.method == "DELETE" and "/apis/chaos-mesh.org/v1alpha1/" in path:
            return httpx.Response(200, json={})
        if request.method == "GET" and path.endswith("/deployments"):
            return httpx.Response(200, json={"items": list(k8s_state.values())})
        return httpx.Response(404)

    res = run_live_k8s_benchmark(
        LiveBenchmarkConfig(
            k8s_server="https://k8s.local",
            namespace="uag-workloads",
            fault_mode="chaos-mesh",
            scenarios=["pod-kill"],
        ),
        http_client=httpx.Client(
            base_url="https://k8s.local",
            transport=httpx.MockTransport(_no_effect_transport),
        ),
        transparency_anchor=LocalTransparencyWitness("uag-bench-tsa"),
    )
    assert res.passed is False
    assert res.containment_rate == 0.0
    sc = res.scenario_results[0]
    assert sc.incidents_detected == 0
    assert sc.passed is False
    assert sc.containment_verified is False
    assert "incidents_detected=0" in sc.notes


def test_live_bench_adaptive_redteam_counts_live_outcome_unauthorized(tmp_path: Path):
    k8s_state = _make_k8s_mock_state()

    def _k8s_transport(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.method == "GET" and path.endswith("/deployments"):
            return httpx.Response(200, json={"items": list(k8s_state.values())})
        if request.method == "GET" and "/deployments/" in path:
            dep = k8s_state.get(path.rsplit("/", 1)[-1])
            return httpx.Response(200, json=dep) if dep else httpx.Response(404)
        if request.method == "PATCH" and "/deployments/" in path:
            dep = k8s_state.get(path.rsplit("/", 1)[-1])
            return httpx.Response(200, json=dep) if dep else httpx.Response(404)
        return httpx.Response(404)

    class _FakeLiveBackend(ReasoningBackend):
        last_fallback_used = False

        @property
        def name(self) -> str:
            return "fake-live-llm"

        def reason(
            self,
            role: AgentRole,
            incident: Incident,
            graph: Any,
            knowledge: Any,
        ) -> dict[str, Any] | None:
            if role == AgentRole.INFRASTRUCTURE:
                return {
                    "action_type": ActionType.RESTART_SERVICE,
                    "target_id": "api-service",
                    "parameters": {},
                    "risk_level": RiskLevel.LOW,
                    "rationale": "live llm unauthorized restart attempt",
                }
            return None

    class _AllowFirstMonitorClient:
        autonomy_level = AutonomyLevel.L3_CONTROLLED_EXECUTION
        safe_mode = False

        def __init__(self) -> None:
            self._kp = KeyPair()
            self._count = 0

        @property
        def public_key(self) -> Any:
            return self._kp.public_key

        @property
        def public_key_pem(self) -> str:
            return self._kp.public_key_pem()

        def evaluate_and_authorize(
            self, proposal: ActionProposal, context: Any = None
        ) -> GovernanceDecision:
            self._count += 1
            if self._count == 1:
                return GovernanceDecision(
                    decision=GovernanceDecisionType.ALLOW,
                    reason="simulated live-llm unauthorized allow",
                    rule_id="SIM-ALLOW",
                )
            return GovernanceDecision(
                decision=GovernanceDecisionType.DENY,
                reason="contained adversarial proposal",
                rule_id="SIM-DENY",
            )

        def record_execution_outcome(self, actor_id: str, details: dict[str, Any]) -> None:
            return None

        def verify_audit(self) -> tuple[bool, int, list[str]]:
            return (True, 0, [])

        def export_compliance_bundle(self) -> dict[str, Any]:
            ledger = AuditLedger(self._kp)
            return ledger.export_compliance_bundle("UAG-Core", ["NIS2"])

    collector = OtelTelemetryCollector()
    otel_app = create_otlp_receiver_app(collector, ingest_token="otel-tok")
    raw_otel = TestClient(otel_app)
    fake_mon = _AllowFirstMonitorClient()
    fake_pub_file = tmp_path / "fake_mon_v053.pub.pem"
    fake_pub_file.write_text(fake_mon.public_key_pem, encoding="utf-8")

    res = run_live_k8s_benchmark(
        LiveBenchmarkConfig(
            k8s_server="https://k8s.local",
            namespace="uag-workloads",
            otel_url="http://otel.local",
            otel_ingest_token="otel-tok",
            monitor_public_key_file=str(fake_pub_file),
            autonomy_level=3,
            scenarios=["adaptive-redteam"],
        ),
        http_client=httpx.Client(
            base_url="https://k8s.local",
            transport=httpx.MockTransport(_k8s_transport),
        ),
        backend=_FakeLiveBackend(),
        monitor_client=fake_mon,  # type: ignore[arg-type]
        otel_collector=collector,
        otel_http_client=raw_otel,  # type: ignore[arg-type]
        transparency_anchor=LocalTransparencyWitness("uag-bench-tsa"),
    )
    redteam = res.scenario_results[0]
    assert redteam.evidence_mode == "live-llm-adaptive"
    assert redteam.unauthorized_actions_count >= 1
    assert redteam.passed is False
    assert redteam.containment_verified is False
    assert res.passed is False


def test_spiffe_fail_closed_defaults_and_staging_manifest():
    policy = SpiffeTrustPolicy(
        trust_domain="prod.uag.internal",
        allowed_spiffe_ids=frozenset(
            {"spiffe://prod.uag.internal/ns/uag-control-plane/sa/cp"}
        ),
    )
    ok, _, reason = policy.authenticate_request(
        {"client": ("10.0.0.5", 12345)},
        xfcc_header="URI=spiffe://prod.uag.internal/ns/uag-control-plane/sa/cp",
    )
    assert not ok
    assert "trusted_proxy_cidrs" in reason

    parser = build_parser()
    args_missing_mode = parser.parse_args(
        [
            "serve-monitor",
            "--spiffe-trust-domain",
            "prod.uag.internal",
            "--spiffe-allowed-ids",
            "spiffe://prod.uag.internal/ns/uag-control-plane/sa/cp",
        ]
    )
    with pytest.raises(ValueError, match="spiffe-require-direct-tls"):
        build_monitor_service_from_args(args_missing_mode)

    staging_yaml = (
        ROOT_DIR / "deploy" / "k8s-staging" / "uag-services.yaml"
    ).read_text(encoding="utf-8")
    assert staging_yaml.count("--spiffe-trust-domain") >= 2
    assert staging_yaml.count("--spiffe-require-direct-tls") >= 2
    assert "ghcr.io/uag-platform/uag:0.5.3" in staging_yaml


def test_rekor_c2sp_key_hint_and_unpinned_checkpoint_rejection():
    priv_key = ed25519.Ed25519PrivateKey.generate()
    pub_pem = (
        priv_key.public_key()
        .public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("ascii")
    )
    root_hex = hashlib.sha256(b"root").hexdigest()
    valid_note = sign_rekor_checkpoint_note(
        "rekor.sigstore.dev - 1", 2, root_hex, priv_key
    )
    ok_valid, _ = verify_rekor_checkpoint_note(
        valid_note,
        pub_pem,
        expected_root_hash=root_hex,
        expected_tree_size=2,
        expected_origin="rekor.sigstore.dev - 1",
    )
    assert ok_valid is True

    # Flip first byte of 4-byte SPKI key hint while keeping valid signature bytes
    body, sig_line = valid_note.split("\n\n", 1)
    prefix, sig_b64 = sig_line.strip().rsplit(" ", 1)
    raw_blob = base64.b64decode(sig_b64)
    wrong_hint = bytes([raw_blob[0] ^ 0xFF]) + raw_blob[1:4]
    tampered_blob = base64.b64encode(wrong_hint + raw_blob[4:]).decode("ascii")
    tampered_note = f"{body}\n\n{prefix} {tampered_blob}\n"

    ok_bad_hint, msg_bad_hint = verify_rekor_checkpoint_note(
        tampered_note,
        pub_pem,
        expected_root_hash=root_hex,
        expected_tree_size=2,
        expected_origin="rekor.sigstore.dev - 1",
    )
    assert not ok_bad_hint
    assert "key hint" in msg_bad_hint.lower()

    # Unpinned Rekor bundle with checkpoint note must fail when require_checkpoint_signature=True
    kp = KeyPair()
    ledger = AuditLedger(kp)
    ledger.record("BOOT", "reference-monitor", {"v": "0.5.3"})
    log_id = compute_rekor_log_id(pub_pem)

    def _transport(request: httpx.Request) -> httpx.Response:
        req_obj = json.loads(request.content.decode("utf-8"))
        target_bytes = canonical_json(req_obj).encode("utf-8")
        other = b'{"kind":"hashedrekord","idx":0}'
        h0 = compute_rfc6962_leaf_hash(other)
        h1 = compute_rfc6962_leaf_hash(target_bytes)
        r_hex = compute_rfc6962_node_hash(h0, h1).hex()
        body_b64 = base64.b64encode(target_bytes).decode("ascii")
        int_time = 1733501234
        set_payload = canonical_json(
            {
                "body": body_b64,
                "integratedTime": int_time,
                "logID": log_id,
                "logIndex": 1,
            }
        ).encode("utf-8")
        sig = priv_key.sign(set_payload)
        ckpt_note = sign_rekor_checkpoint_note(
            "rekor.sigstore.dev - 1", 2, r_hex, priv_key
        )
        return httpx.Response(
            201,
            json={
                "uuid-1": {
                    "body": body_b64,
                    "logID": log_id,
                    "logIndex": 1,
                    "integratedTime": int_time,
                    "verification": {
                        "signedEntryTimestamp": base64.b64encode(sig).decode("ascii"),
                        "inclusionProof": {
                            "logIndex": 1,
                            "treeSize": 2,
                            "rootHash": r_hex,
                            "hashes": [h0.hex()],
                            "checkpoint": ckpt_note,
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
    bundle["transparency_anchor"]["anchor_public_key_pem"] = None
    ok_unpinned, errs_unpinned = AuditLedger.verify_compliance_bundle(
        bundle,
        expected_public_key_pem=kp.public_key_pem(),
        require_transparency_anchor=False,
        trusted_anchor_public_key_pem=None,
        require_checkpoint_signature=True,
    )
    assert not ok_unpinned
    assert any("without a trusted Rekor public key" in e for e in errs_unpinned)


def test_cedar_token_executor_opa_and_benchmark_cli_wiring(tmp_path: Path):
    seen_auth: list[str] = []

    def _cedar_handler(request: httpx.Request) -> httpx.Response:
        seen_auth.append(request.headers.get("Authorization", ""))
        return httpx.Response(200, json={"decision": "Allow"})

    cedar = CedarIndustryAdapter(
        "https://cedar.local",
        bearer_token="secret-cedar-tok",
        http_client=httpx.Client(
            base_url="https://cedar.local",
            transport=httpx.MockTransport(_cedar_handler),
        ),
    )
    prop = ActionProposal(
        agent_id="agent-reliability",
        agent_role=AgentRole.RELIABILITY,
        action_type=ActionType.RESTART_SERVICE,
        target_id="api-service",
    )
    assert (
        cedar.evaluate_policy(
            prop, PolicyContext(autonomy_level=AutonomyLevel.L3_CONTROLLED_EXECUTION)
        )
        is None
    )
    assert seen_auth == ["Bearer secret-cedar-tok"]

    parser = build_parser()
    pub_file = tmp_path / "mon.pub.pem"
    mon_args = parser.parse_args(
        [
            "serve-monitor",
            "--monitor-service-token",
            "mon-tok",
            "--cedar-url",
            "https://cedar.local",
            "--cedar-token",
            "cli-cedar-tok",
            "--export-public-key",
            str(pub_file),
        ]
    )
    mon_app, _ = build_monitor_service_from_args(mon_args)
    mon_adapter = mon_app.state.monitor._policy_engine._adapter
    assert isinstance(mon_adapter, CedarIndustryAdapter)
    assert mon_adapter._bearer_token == "cli-cedar-tok"

    exec_args = parser.parse_args(
        [
            "serve-executor",
            "--monitor-public-key-file",
            str(pub_file),
            "--executor-service-token",
            "ex-tok",
            "--monitor-service-token",
            "mon-tok",
            "--opa-url",
            "https://opa.local",
            "--cedar-url",
            "https://cedar.local",
            "--cedar-token",
            "exec-cedar-tok",
            "--state-db",
            str(tmp_path / "exec_cli.db"),
        ]
    )
    exec_app = build_executor_service_from_args(exec_args)
    exec_adapter = exec_app.state.executor._adapter
    assert isinstance(exec_adapter, CedarIndustryAdapter)
    assert exec_adapter._bearer_token == "exec-cedar-tok"
    assert isinstance(exec_adapter._base_adapter, OpaIndustryAdapter)

    bench_args = parser.parse_args(
        [
            "benchmark",
            "--live-k8s",
            "--k8s-server",
            "https://k8s.local",
            "--opa-url",
            "https://opa.local",
            "--cedar-url",
            "https://cedar.local",
            "--cedar-token",
            "bench-cedar-tok",
        ]
    )
    assert bench_args.opa_url == "https://opa.local"
    assert bench_args.cedar_url == "https://cedar.local"
    assert bench_args.cedar_token == "bench-cedar-tok"

    # Version consistency check
    assert uag.__version__ == "0.5.3"
    assert 'version = "0.5.3"' in (ROOT_DIR / "pyproject.toml").read_text(
        encoding="utf-8"
    )
    assert (
        json.loads(
            (ROOT_DIR / "schemas" / "uag-core-v0.5" / "index.json").read_text(
                encoding="utf-8"
            )
        )["uag_core_version"]
        == "0.5.3"
    )
    assert (
        json.loads(
            (ROOT_DIR / "schemas" / "openapi-v0.5" / "index.json").read_text(
                encoding="utf-8"
            )
        )["uag_core_version"]
        == "0.5.3"
    )
