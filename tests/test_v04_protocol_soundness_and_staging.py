"""v0.4 protocol soundness, persistent Layer 5 state, hardened MCP proxy, and CLI wiring tests."""

from __future__ import annotations

import concurrent.futures
import ssl
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import uag
from uag.adapters.cloud_nis2 import CloudNis2Adapter
from uag.api.app import create_app
from uag.cli import (
    build_control_plane_app_from_args,
    build_executor_service_from_args,
    build_mcp_proxy_from_args,
    build_monitor_service_from_args,
    build_otel_service_from_args,
    build_parser,
    build_uvicorn_ssl_kwargs,
)
from uag.connectors.kubernetes import KubernetesConnector
from uag.connectors.mcp_proxy import CallableMcpUpstream, McpGovernanceProxy
from uag.connectors.otel import OtelTelemetryCollector
from uag.core.models import (
    ActionProposal,
    ActionType,
    AgentRole,
    AutonomyLevel,
    ComplianceAttestation,
    GovernanceDecisionType,
    PrincipalType,
    RiskLevel,
    SimulationReport,
    TelemetryEvent,
    TelemetryReceipt,
    TestAttestation,
    TrustLevel,
    sha256_hex,
    utc_now,
)
from uag.layer2_knowledge.digital_twin import DigitalTwinSimulator
from uag.layer5_governance.audit import AuditLedger
from uag.layer5_governance.identity import EncryptedFileKeyStore, IdentityRegistry, KeyPair
from uag.layer5_governance.policy import PolicyContext, PolicyEngine
from uag.layer5_governance.reference_monitor import ReferenceMonitor, SqliteMonitorStateStore
from uag.runtime import create_banking_runtime
from uag.services.clients import RemoteControlledExecutorClient, RemoteReferenceMonitorClient
from uag.services.executor_service import create_executor_app
from uag.services.monitor_service import create_monitor_app


def test_gap1_telemetry_receipt_ttl_scoping_replay_and_signed_source_trusts(tmp_path: Path):
    rt = create_banking_runtime(require_signed_telemetry=True)
    # Re-create monitor backed by durable state store to also verify durable receipt replay
    state_db = tmp_path / "mon_state.db"
    mon_kp = KeyPair()
    monitor = ReferenceMonitor(
        rt.identity_registry,
        rt.policy_engine,
        initial_autonomy=AutonomyLevel.L4_CONDITIONAL_AUTONOMY,
        monitor_keypair=mon_kp,
        require_signed_telemetry=True,
        state_db_path=state_db,
        max_telemetry_age_seconds=120,
    )
    collector = rt.orchestrator.observer
    agent = rt.orchestrator.reliability_agent

    # 1. Expired receipt via expires_at
    expired = TelemetryReceipt(
        event_id="evt-exp",
        collector_id=collector.collector_id,
        component_id="payment-service",
        metric_name="cpu_pct",
        value_hash=sha256_hex(90.0),
        issued_at=utc_now() - timedelta(seconds=60),
        expires_at=utc_now() - timedelta(seconds=1),
    )
    expired.signature = collector._collector_keypair.sign(expired.signable_payload())
    p_exp = agent.sign_proposal(
        ActionProposal(
            agent_id=agent.agent_id,
            agent_role=AgentRole.RELIABILITY,
            action_type=ActionType.RESTART_SERVICE,
            target_id="payment-service",
            corroborated_telemetry_ids=["evt-exp"],
            telemetry_receipts=[expired],
        )
    )
    assert monitor.evaluate_and_authorize(p_exp).rule_id == "TELEMETRY-EXPIRED"

    # 2. Stale receipt exceeding max_telemetry_age_seconds even without expires_at
    stale = TelemetryReceipt(
        event_id="evt-stale",
        collector_id=collector.collector_id,
        component_id="payment-service",
        metric_name="cpu_pct",
        value_hash=sha256_hex(90.0),
        issued_at=utc_now() - timedelta(seconds=600),
    )
    stale.signature = collector._collector_keypair.sign(stale.signable_payload())
    p_stale = agent.sign_proposal(
        ActionProposal(
            agent_id=agent.agent_id,
            agent_role=AgentRole.RELIABILITY,
            action_type=ActionType.RESTART_SERVICE,
            target_id="payment-service",
            corroborated_telemetry_ids=["evt-stale"],
            telemetry_receipts=[stale],
        )
    )
    assert monitor.evaluate_and_authorize(p_stale).rule_id == "TELEMETRY-EXPIRED"

    # 3. Target mismatch denied, but blast-radius affected_components permitted
    scoped_rcpt = collector.sign_telemetry_event(
        TelemetryEvent(component_id="external-clearing", metric_name="down", value=True),
        affected_components=["payment-service"],
    )
    p_wrong = agent.sign_proposal(
        ActionProposal(
            agent_id=agent.agent_id,
            agent_role=AgentRole.RELIABILITY,
            action_type=ActionType.RESTART_SERVICE,
            target_id="auth-service",
            corroborated_telemetry_ids=[scoped_rcpt.event_id],
            telemetry_receipts=[scoped_rcpt],
        )
    )
    assert monitor.evaluate_and_authorize(p_wrong).rule_id == "TELEMETRY-TARGET-MISMATCH"

    p_blast = agent.sign_proposal(
        ActionProposal(
            agent_id=agent.agent_id,
            agent_role=AgentRole.RELIABILITY,
            action_type=ActionType.RESTART_SERVICE,
            target_id="payment-service",
            corroborated_telemetry_ids=[scoped_rcpt.event_id],
            telemetry_receipts=[scoped_rcpt],
        )
    )
    assert monitor.evaluate_and_authorize(p_blast).decision == GovernanceDecisionType.ALLOW

    # 4. Replaying the consumed receipt (even after monitor restart) is blocked
    monitor_restarted = ReferenceMonitor(
        rt.identity_registry,
        rt.policy_engine,
        initial_autonomy=AutonomyLevel.L4_CONDITIONAL_AUTONOMY,
        monitor_keypair=mon_kp,
        require_signed_telemetry=True,
        state_db_path=state_db,
        max_telemetry_age_seconds=120,
    )
    p_replay = agent.sign_proposal(
        ActionProposal(
            agent_id=agent.agent_id,
            agent_role=AgentRole.RELIABILITY,
            action_type=ActionType.RESTART_SERVICE,
            target_id="payment-service",
            corroborated_telemetry_ids=[scoped_rcpt.event_id],
            telemetry_receipts=[scoped_rcpt],
        )
    )
    assert monitor_restarted.evaluate_and_authorize(p_replay).rule_id == "TELEMETRY-REPLAY-DENY"

    # 5. Tampering with source_trust_levels invalidates ActionProposal signature
    signed_prop = agent.sign_proposal(
        ActionProposal(
            agent_id=agent.agent_id,
            agent_role=AgentRole.RELIABILITY,
            action_type=ActionType.RESTART_SERVICE,
            target_id="payment-service",
            source_trust_levels=[TrustLevel.TRUSTED_TELEMETRY],
        )
    )
    tampered = signed_prop.model_copy(update={"source_trust_levels": [TrustLevel.UNTRUSTED_EXTERNAL]})
    assert monitor_restarted.evaluate_and_authorize(tampered).rule_id == "IDENTITY-INVALID-SIG"


def test_gap2_signed_simulation_bound_attestations_and_derived_threat():
    rt = create_banking_runtime()
    eng = rt.orchestrator.engineering_agent
    rel = rt.orchestrator.reliability_agent
    sec = rt.orchestrator.security_agent
    tst = rt.orchestrator.testing_agent
    cmp = rt.orchestrator.compliance_agent
    collector = rt.orchestrator.observer

    p1 = eng.sign_proposal(
        ActionProposal(
            agent_id=eng.agent_id,
            agent_role=AgentRole.ENGINEERING,
            action_type=ActionType.DEPLOY_PATCH,
            target_id="payment-service",
            parameters={"new_version": "3.2.0"},
        )
    )
    p2 = eng.sign_proposal(
        ActionProposal(
            agent_id=eng.agent_id,
            agent_role=AgentRole.ENGINEERING,
            action_type=ActionType.DEPLOY_PATCH,
            target_id="payment-service",
            parameters={"new_version": "3.2.1"},
        )
    )

    # 1. Cross-proposal TestAttestation replay blocked
    t_att_p1 = tst.verify_proposal(p1, rt.env)
    dec_t_mismatch = rt.reference_monitor.evaluate_and_authorize(
        p2,
        PolicyContext(autonomy_level=AutonomyLevel.L4_CONDITIONAL_AUTONOMY, test_attestation=t_att_p1),
    )
    assert dec_t_mismatch.rule_id == "ATTESTATION-PROPOSAL-MISMATCH"

    # 2. Fake TestAttestation signed by a RELIABILITY agent claiming TESTING role blocked by IdentityRegistry check
    fake_t_att = TestAttestation(
        proposal_id=p1.proposal_id,
        testing_agent_id=rel.agent_id,
        testing_agent_role=AgentRole.TESTING,
        passed=True,
    )
    fake_t_att.signature = rel._keypair.sign(fake_t_att.signable_payload())
    dec_t_role = rt.reference_monitor.evaluate_and_authorize(
        p1,
        PolicyContext(autonomy_level=AutonomyLevel.L4_CONDITIONAL_AUTONOMY, test_attestation=fake_t_att),
    )
    assert dec_t_role.rule_id == "SOD-TEST-ROLE-DENY"

    # 3. ComplianceAttestation proposal mismatch, role check, and self-attestation check
    c_att_p1 = cmp.assess_proposal(p1, rt.adapter)
    dec_c_mismatch = rt.reference_monitor.evaluate_and_authorize(
        p2,
        PolicyContext(
            autonomy_level=AutonomyLevel.L4_CONDITIONAL_AUTONOMY,
            test_attestation=tst.verify_proposal(p2, rt.env),
            compliance_attestation=c_att_p1,
        ),
    )
    assert dec_c_mismatch.rule_id == "COMPLIANCE-PROPOSAL-MISMATCH"

    self_c_att = ComplianceAttestation(
        proposal_id=p1.proposal_id,
        compliance_agent_id=eng.agent_id,
        compliant=True,
    )
    self_c_att.signature = eng._keypair.sign(self_c_att.signable_payload())
    dec_c_self = rt.reference_monitor.evaluate_and_authorize(
        p1,
        PolicyContext(
            autonomy_level=AutonomyLevel.L4_CONDITIONAL_AUTONOMY,
            test_attestation=t_att_p1,
            compliance_attestation=self_c_att,
        ),
    )
    assert dec_c_self.rule_id == "SOD-COMPLIANCE-SELF-ATTEST-DENY"

    fake_c_att = ComplianceAttestation(
        proposal_id=p1.proposal_id,
        compliance_agent_id=rel.agent_id,
        compliant=True,
    )
    fake_c_att.signature = rel._keypair.sign(fake_c_att.signable_payload())
    dec_c_role = rt.reference_monitor.evaluate_and_authorize(
        p1,
        PolicyContext(
            autonomy_level=AutonomyLevel.L4_CONDITIONAL_AUTONOMY,
            test_attestation=t_att_p1,
            compliance_attestation=fake_c_att,
        ),
    )
    assert dec_c_role.rule_id == "SOD-COMPLIANCE-ROLE-DENY"

    # 4. Unsigned / forged / mismatched SimulationReport blocked
    unsigned_sim = SimulationReport(proposal_id=p1.proposal_id, safe_to_proceed=True, invariants_preserved=True)
    dec_sim_sig = rt.reference_monitor.evaluate_and_authorize(
        p1,
        PolicyContext(
            autonomy_level=AutonomyLevel.L4_CONDITIONAL_AUTONOMY,
            test_attestation=t_att_p1,
            compliance_attestation=c_att_p1,
            simulation_report=unsigned_sim,
        ),
    )
    assert dec_sim_sig.rule_id == "SIMULATION-INVALID-SIG"

    twin = rt.orchestrator.digital_twin
    rt.orchestrator.observer.graph.update(rt.env.list_components(), rt.env.list_dependencies())
    signed_sim_p1 = twin.simulate(p1, rt.orchestrator.observer.graph)
    dec_sim_mismatch = rt.reference_monitor.evaluate_and_authorize(
        p2,
        PolicyContext(
            autonomy_level=AutonomyLevel.L4_CONDITIONAL_AUTONOMY,
            test_attestation=tst.verify_proposal(p2, rt.env),
            compliance_attestation=cmp.assess_proposal(p2, rt.adapter),
            simulation_report=signed_sim_p1,
        ),
    )
    assert dec_sim_mismatch.rule_id == "SIMULATION-PROPOSAL-MISMATCH"

    # Valid signed SimulationReport + bound attestations succeed
    dec_valid = rt.reference_monitor.evaluate_and_authorize(
        p1,
        PolicyContext(
            autonomy_level=AutonomyLevel.L4_CONDITIONAL_AUTONOMY,
            test_attestation=t_att_p1,
            compliance_attestation=c_att_p1,
            simulation_report=signed_sim_p1,
        ),
    )
    assert dec_valid.decision == GovernanceDecisionType.ALLOW

    # 5. /v1/evaluate ignores unsigned corroborated_security_threat=True; derives from signed receipt
    mon_app = create_monitor_app(rt.reference_monitor, service_token="mon-tok")
    mon_http = TestClient(mon_app)

    benign_rcpt = collector.sign_telemetry_event(
        TelemetryEvent(component_id="payment-service", metric_name="cpu_pct", value=50.0)
    )
    iso_benign = sec.sign_proposal(
        ActionProposal(
            agent_id=sec.agent_id,
            agent_role=AgentRole.SECURITY,
            action_type=ActionType.ISOLATE_SERVICE,
            target_id="payment-service",
            corroborated_telemetry_ids=[benign_rcpt.event_id],
            telemetry_receipts=[benign_rcpt],
        )
    )
    c_att_iso = cmp.assess_proposal(iso_benign, rt.adapter, corroborated_security_threat=True)
    # Even if caller spoofs corroborated_security_threat=True, Tier-0 isolation must escalate because receipt is not a threat!
    resp_spoof = mon_http.post(
        "/v1/evaluate",
        headers={"X-UAG-Service-Token": "mon-tok"},
        json={
            "proposal": iso_benign.model_dump(mode="json"),
            "context": {
                "corroborated_security_threat": True,
                "compliance_attestation": c_att_iso.model_dump(mode="json"),
            },
        },
    )
    assert resp_spoof.status_code == 200
    assert resp_spoof.json()["decision"] == "escalate_human"
    assert resp_spoof.json()["rule_id"] == "DORA-TIER0-ISOLATION-ESCALATE"

    # Now attach a signed security_threat=True TelemetryReceipt
    threat_rcpt = collector.sign_telemetry_event(
        TelemetryEvent(
            component_id="payment-service",
            metric_name="active_intrusion_indicator",
            value=True,
        )
    )
    assert threat_rcpt.security_threat is True
    iso_threat = sec.sign_proposal(
        ActionProposal(
            agent_id=sec.agent_id,
            agent_role=AgentRole.SECURITY,
            action_type=ActionType.ISOLATE_SERVICE,
            target_id="payment-service",
            corroborated_telemetry_ids=[threat_rcpt.event_id],
            telemetry_receipts=[threat_rcpt],
        )
    )
    c_att_iso2 = ComplianceAttestation(
        proposal_id=iso_threat.proposal_id,
        compliance_agent_id=cmp.agent_id,
        compliant=True,
        notes="Corroborated breach verified",
    )
    c_att_iso2.signature = cmp._keypair.sign(c_att_iso2.signable_payload())
    resp_real = mon_http.post(
        "/v1/evaluate",
        headers={"X-UAG-Service-Token": "mon-tok"},
        json={
            "proposal": iso_threat.model_dump(mode="json"),
            "context": {"compliance_attestation": c_att_iso2.model_dump(mode="json")},
        },
    )
    assert resp_real.status_code == 200
    assert resp_real.json()["decision"] == "allow"


def test_gap3_mcp_proxy_fail_closed_provenance_methods_and_cli_oob(tmp_path: Path):
    adapter = CloudNis2Adapter()
    registry = IdentityRegistry()
    collector = OtelTelemetryCollector(identity_registry=registry)
    monitor = ReferenceMonitor(
        registry,
        PolicyEngine(adapter=adapter),
        initial_autonomy=AutonomyLevel.L3_CONTROLLED_EXECUTION,
        require_signed_telemetry=False,  # Even with strict telemetry off, untrusted mutating calls must be blocked!
    )
    rel_kp = KeyPair()
    upstream = CallableMcpUpstream(
        lambda name, args: {"ok": True},
        resources={"file:///etc/secret": "DB_PASS=<redacted>"},
        prompts={"ops": {"messages": [{"role": "user", "content": "Run <b>check</b>"}]}},
    )
    proxy = McpGovernanceProxy(
        upstream=upstream,
        reference_monitor=monitor,
        identity_registry=registry,
        adapter=adapter,
        agent_id="mcp-rel",
        agent_role=AgentRole.RELIABILITY,
        agent_keypair=rel_kp,
    )

    # 1. Caller cannot spoof trusted provenance on mutating call to bypass UNTRUSTED_EXTERNAL default
    spoof_resp = proxy.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "scale_service",
                "arguments": {
                    "target": "api-service",
                    "replicas": 3,
                    "_uag_provenance": {
                        "tainted": False,
                        "source_trust_levels": ["internal_config"],
                        "evidence_trust_levels": ["trusted_telemetry"],
                    },
                },
            },
        }
    )
    assert spoof_resp is not None and spoof_resp["error"]["code"] == -32001
    assert spoof_resp["error"]["data"]["rule_id"] == "KERNEL-UNTRUSTED-INPUT-BLOCK"

    # 2. Proxy bound to RELIABILITY cannot impersonate SECURITY to call isolate_service
    imp_resp = proxy.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "isolate_service", "arguments": {"target": "api-service"}},
        }
    )
    assert imp_resp is not None and imp_resp["error"]["code"] == -32001

    # 3. sampling/createMessage and unknown methods fail closed
    samp = proxy.handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 3, "method": "sampling/createMessage", "params": {}}
    )
    assert samp is not None and samp["error"]["data"]["rule_id"] == "MCP-SAMPLING-DENY"

    unk = proxy.handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 4, "method": "custom/dangerousMethod", "params": {}}
    )
    assert unk is not None and unk["error"]["data"]["rule_id"] == "MCP-METHOD-DENY"

    # 4. resources/read and prompts/get are governed and wrapped in <UNTRUSTED_DATA>
    res = proxy.handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 5, "method": "resources/read", "params": {"uri": "file:///etc/secret"}}
    )
    assert res is not None and "<UNTRUSTED_DATA" in res["result"]["contents"][0]["text"]
    prm = proxy.handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 6, "method": "prompts/get", "params": {"name": "ops"}}
    )
    assert prm is not None and "<UNTRUSTED_DATA" in prm["result"]["messages"][0]["content"]

    # 5. CLI mcp-proxy rejects local-only mode outside --dev and builds out-of-band proxy when configured
    parser = build_parser()
    local_args = parser.parse_args(["mcp-proxy", "--upstream-url", "http://127.0.0.1:9999"])
    with pytest.raises(ValueError, match="--monitor-url"):
        build_mcp_proxy_from_args(local_args, upstream=upstream)

    agent_key_path = tmp_path / "mcp_agent.pkcs8.pem"
    EncryptedFileKeyStore.save_private_key(agent_key_path, rel_kp, "agent-pass")
    pub_path = tmp_path / "mon.pub.pem"
    pub_path.write_text(monitor.public_key_pem, encoding="utf-8")

    oob_args = parser.parse_args(
        [
            "mcp-proxy",
            "--upstream-url",
            "http://127.0.0.1:9999",
            "--monitor-url",
            "http://127.0.0.1:8081",
            "--executor-url",
            "http://127.0.0.1:8082",
            "--monitor-service-token",
            "mon-tok-1",
            "--executor-service-token",
            "exec-tok-2",
            "--agent-id",
            "mcp-rel",
            "--agent-role",
            "reliability",
            "--agent-key-file",
            str(agent_key_path),
            "--agent-key-passphrase",
            "agent-pass",
        ]
    )
    oob_proxy, _ = build_mcp_proxy_from_args(oob_args, upstream=upstream)
    assert isinstance(oob_proxy._monitor, RemoteReferenceMonitorClient)
    assert isinstance(oob_proxy._executor, RemoteControlledExecutorClient)

    # Supplying signed TelemetryReceipt clears untrusted taint legitimately
    rcpt = collector.sign_telemetry_event(
        TelemetryEvent(component_id="api-service", metric_name="cpu_pct", value=95.0)
    )
    assert rcpt.component_id == "api-service"


def test_gap4_cli_k8s_otel_persistent_monitor_and_o1_locked_audit(tmp_path: Path):
    parser = build_parser()
    pub_file = tmp_path / "monitor.pub.pem"
    mon_kp = KeyPair()
    pub_file.write_text(mon_kp.public_key_pem(), encoding="utf-8")
    k8s_tok = tmp_path / "k8s.token"
    k8s_tok.write_text("k8s-sa-token", encoding="utf-8")

    # 1. serve-executor --connector kubernetes
    k8s_args = parser.parse_args(
        [
            "serve-executor",
            "--connector",
            "kubernetes",
            "--k8s-server",
            "https://k8s.staging.local:6443",
            "--namespace",
            "staging-payments",
            "--k8s-token-file",
            str(k8s_tok),
            "--monitor-public-key-file",
            str(pub_file),
            "--executor-service-token",
            "exec-tok",
            "--monitor-service-token",
            "mon-tok",
            "--state-db",
            str(tmp_path / "exec.db"),
        ]
    )
    exec_app = build_executor_service_from_args(k8s_args)
    assert isinstance(exec_app.state.executor._connector, KubernetesConnector)
    assert exec_app.state.executor._connector._namespace == "staging-payments"

    # 2. serve-otel requires ingest token outside --dev and exports collector public key
    otel_no_tok = parser.parse_args(["serve-otel"])
    with pytest.raises(ValueError, match="ingest-token"):
        build_otel_service_from_args(otel_no_tok)

    otel_pub = tmp_path / "otel.pub.pem"
    otel_args = parser.parse_args(
        [
            "serve-otel",
            "--ingest-token",
            "otel-secret",
            "--key-file",
            str(tmp_path / "otel.pkcs8.pem"),
            "--key-passphrase",
            "otel-pass",
            "--export-public-key",
            str(otel_pub),
        ]
    )
    otel_app, _ = build_otel_service_from_args(otel_args)
    assert otel_pub.exists()
    otel_client = TestClient(otel_app)
    assert otel_client.post("/v1/metrics", json={}).status_code == 403

    # 3. Persistent ReferenceMonitor state across restart
    mon_state_db = tmp_path / "mon_state.db"
    id_db = tmp_path / "id.db"
    op_kp = KeyPair()
    reg1 = IdentityRegistry(storage_path=id_db)
    reg1.register("op-1", PrincipalType.HUMAN_OPERATOR, op_kp.public_key)
    reg1.register("agent-rel", PrincipalType.AGENT, KeyPair().public_key, role=AgentRole.RELIABILITY)
    mon1 = ReferenceMonitor(
        reg1,
        PolicyEngine(),
        initial_autonomy=AutonomyLevel.L2_ASSIST,
        monitor_keypair=mon_kp,
        require_operator_nonce=True,
        state_db_path=mon_state_db,
    )
    ch_esc = mon1.issue_operator_challenge("op-1", "engage_safe_mode")
    # Also create an escalation while in L2_ASSIST
    rel_prop = ActionProposal(
        agent_id="agent-rel",
        agent_role=AgentRole.RELIABILITY,
        action_type=ActionType.RESTART_SERVICE,
        target_id="api-service",
    )
    # Re-sign with a known key
    rel_kp = KeyPair()
    reg1.register("agent-rel", PrincipalType.AGENT, rel_kp.public_key, role=AgentRole.RELIABILITY)
    rel_prop.signature = rel_kp.sign(rel_prop.signable_payload())
    esc_dec = mon1.evaluate_and_authorize(rel_prop)
    assert esc_dec.escalation_id is not None

    # Engage safe mode using the issued challenge
    sm_sig = op_kp.sign(
        {"action": "engage_safe_mode", "reason": "Drill", "actor_id": "op-1", "nonce": ch_esc.nonce}
    )
    assert mon1.engage_safe_mode("Drill", "op-1", sm_sig, nonce=ch_esc.nonce)

    # Issue a challenge before restart, then resolve it after restart
    ch_post = mon1.issue_operator_challenge("op-1", "disengage_safe_mode")

    reg2 = IdentityRegistry(storage_path=id_db)
    mon2 = ReferenceMonitor(
        reg2,
        PolicyEngine(),
        initial_autonomy=AutonomyLevel.L5_SYSTEM_AUTONOMY,  # persisted L2 & safe_mode must win
        monitor_keypair=mon_kp,
        require_operator_nonce=True,
        state_db_path=mon_state_db,
    )
    assert mon2.autonomy_level == AutonomyLevel.L2_ASSIST
    assert mon2.safe_mode is True
    assert mon2.safe_mode_reason == "Drill"
    assert len(mon2.list_escalations(status="pending")) == 1
    dis_sig = op_kp.sign(
        {"action": "disengage_safe_mode", "operator_id": "op-1", "nonce": ch_post.nonce}
    )
    assert mon2.disengage_safe_mode("op-1", dis_sig, nonce=ch_post.nonce) is True
    assert mon2.safe_mode is False

    # 4. O(1) AuditLedger append (no full load_all per record) + concurrent thread safety
    audit_path = tmp_path / "audit.jsonl"
    ledger = AuditLedger(mon_kp, storage_path=audit_path)
    load_calls = 0
    orig_load_all = ledger._store.load_all

    def _counting_load_all():
        nonlocal load_calls
        load_calls += 1
        return orig_load_all()

    ledger._store.load_all = _counting_load_all  # type: ignore[method-assign]

    def _worker(idx: int) -> None:
        ledger.record("THREAD_EVENT", f"actor-{idx}", {"idx": idx})

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(_worker, range(30)))

    assert load_calls == 0
    ok, errs = ledger.verify_integrity()
    assert ok and not errs
    assert len(ledger.list_records()) == 30


def test_gap5_control_plane_auth_otlp_trust_mtls_and_version(tmp_path: Path):
    # 1. Version alignment
    assert uag.__version__ == "0.5.2"

    # 2. Control plane auth & fail-safe L2_ASSIST
    app = create_app(api_token="cp-secret-token")
    client = TestClient(app)
    assert client.get("/api/governance/status").status_code == 403
    assert (
        client.get(
            "/api/governance/status",
            headers={"X-UAG-API-Token": "cp-secret-token"},
        )
        .json()["autonomy_level"]
        == 2
    )
    assert client.post("/api/cycle/run").status_code == 403
    assert client.post("/api/testbed/inject", json={"fault": "db_outage"}).status_code == 403
    assert client.get("/api/audit/bundle").status_code == 403
    assert (
        client.post(
            "/api/testbed/inject",
            json={"fault": "db_outage"},
            headers={"X-UAG-API-Token": "cp-secret-token"},
        ).status_code
        == 200
    )

    parser = build_parser()
    with pytest.raises(ValueError, match="api-token"):
        build_control_plane_app_from_args(parser.parse_args(["serve"]))

    # 3. OTLP log trust self-promotion blocked
    collector = OtelTelemetryCollector()
    logs = collector.ingest_otlp_logs(
        {
            "resourceLogs": [
                {
                    "resource": {
                        "attributes": [{"key": "service.name", "value": {"stringValue": "api"}}]
                    },
                    "scopeLogs": [
                        {
                            "logRecords": [
                                {
                                    "severityText": "INFO",
                                    "body": {"stringValue": "forged trusted log"},
                                    "attributes": [
                                        {
                                            "key": "uag.trust_level",
                                            "value": {"stringValue": "trusted_telemetry"},
                                        }
                                    ],
                                }
                            ]
                        }
                    ],
                }
            ]
        },
        default_trust=TrustLevel.UNTRUSTED_EXTERNAL,
    )
    assert len(logs) == 1
    assert logs[0].trust_level == TrustLevel.UNTRUSTED_EXTERNAL

    # 4. Separate monitor/audit tokens
    rt = create_banking_runtime()
    mon_app = create_monitor_app(
        rt.reference_monitor,
        service_token="mon-eval-tok",
        audit_service_token="exec-audit-tok",
    )
    mon_http = TestClient(mon_app)
    # Executor audit token cannot call /v1/status or /v1/evaluate
    assert mon_http.get("/v1/status", headers={"X-UAG-Service-Token": "exec-audit-tok"}).status_code == 403
    # Executor audit token CAN post /v1/audit/outcome
    assert (
        mon_http.post(
            "/v1/audit/outcome",
            headers={"X-UAG-Service-Token": "exec-audit-tok"},
            json={"actor_id": "controlled-executor", "details": {"ok": True}},
        ).status_code
        == 200
    )

    # 5. mTLS enforcement in build_uvicorn_ssl_kwargs
    bad_mtls = parser.parse_args(["serve-monitor", "--require-mtls", "--ssl-certfile", "a.pem"])
    with pytest.raises(ValueError, match="mTLS requires"):
        build_uvicorn_ssl_kwargs(bad_mtls)

    good_mtls = parser.parse_args(
        [
            "serve-monitor",
            "--ssl-certfile",
            "srv.pem",
            "--ssl-keyfile",
            "srv.key",
            "--ssl-ca-certs",
            "ca.pem",
            "--require-mtls",
        ]
    )
    ssl_kwargs = build_uvicorn_ssl_kwargs(good_mtls)
    assert ssl_kwargs["ssl_cert_reqs"] == ssl.CERT_REQUIRED
