"""FastAPI control plane & dashboard endpoint tests with client-side operator signing."""

from fastapi.testclient import TestClient

from uag.api.app import create_app
from uag.layer5_governance.audit import AuditLedger
from uag.layer5_governance.identity import KeyPair


def _signed_headers_body(client: TestClient, operator_id: str, keypair: KeyPair, action: str, payload_fields: dict):
    ch_resp = client.post("/api/auth/challenge", json={"operator_id": operator_id, "action": action})
    assert ch_resp.status_code == 200
    nonce = ch_resp.json()["nonce"]
    signable = {"action": action, "nonce": nonce, **payload_fields}
    sig = keypair.sign(signable)
    return {"operator_id": operator_id, "nonce": nonce, "signature": sig}


def test_api_default_disables_dynamic_operator_registration():
    default_app = create_app()
    assert default_app.state.runtime.operator_keypair is None
    assert default_app.state.runtime.reference_monitor.autonomy_level.value == 2
    client = TestClient(default_app)
    client_key = KeyPair()
    reg = client.post(
        "/api/auth/register-operator",
        json={"operator_id": "rogue-op", "public_key_pem": client_key.public_key_pem()},
    )
    assert reg.status_code == 403
    assert client.post("/api/cycle/run").status_code == 403
    assert client.post("/api/testbed/inject", json={"fault": "db_outage"}).status_code == 403
    assert client.get("/api/audit/bundle").status_code == 403


def test_api_dashboard_status_escalations_and_benchmarks():
    app = create_app(allow_dev_operator_registration=True, dev_mode=True)
    # Confirm server holds zero operator private keys by default
    assert app.state.runtime.operator_keypair is None
    client = TestClient(app)

    # Register client-owned operator public key (private key stays strictly client-side)
    client_key = KeyPair()
    reg = client.post(
        "/api/auth/register-operator",
        json={"operator_id": "cli-operator", "public_key_pem": client_key.public_key_pem()},
    )
    assert reg.status_code == 200

    # Dashboard HTML
    resp = client.get("/")
    assert resp.status_code == 200
    assert "UNIVERSAL AI GOVERNANCE" in resp.text

    # Topology & governance status
    topo = client.get("/api/topology").json()
    assert topo["financial_invariant_ok"] is True
    assert len(topo["topology"]["components"]) >= 9

    status = client.get("/api/governance/status").json()
    assert status["autonomy_level"] == 4
    assert status["audit_chain_valid"] is True
    assert status["require_operator_nonce"] is True

    # Unsigned or forged autonomy change must be rejected without mutating level
    unsigned_resp = client.post("/api/governance/autonomy", json={"level": 1})
    assert unsigned_resp.status_code == 422

    ch = client.post(
        "/api/auth/challenge",
        json={"operator_id": "cli-operator", "action": "set_autonomy_level"},
    ).json()
    forged_resp = client.post(
        "/api/governance/autonomy",
        json={
            "level": 1,
            "operator_id": "cli-operator",
            "nonce": ch["nonce"],
            "signature": "Zm9yZ2Vk",
        },
    )
    assert forged_resp.status_code == 403
    assert client.get("/api/governance/status").json()["autonomy_level"] == 4

    # Inject active intrusion -> triggers escalation on Tier-0 payment-service
    inj = client.post("/api/testbed/inject", json={"fault": "active_intrusion"})
    assert inj.status_code == 200

    cyc = client.post("/api/cycle/run").json()
    assert len(cyc["incidents"]) >= 1
    assert cyc["timings"]["detection_ms"] >= 0.0

    escs = client.get("/api/escalations").json()
    assert len(escs) >= 1
    esc_id = escs[0]["escalation_id"]

    # Reject escalation via client-signed operator decision
    auth = _signed_headers_body(
        client,
        "cli-operator",
        client_key,
        "decide_escalation",
        {"escalation_id": esc_id, "approve": False, "operator_id": "cli-operator"},
    )
    dec = client.post(f"/api/escalations/{esc_id}/decide", json={"approve": False, **auth})
    assert dec.status_code == 200
    assert dec.json()["escalation"]["status"] == "rejected"

    # Toggle safe mode on & off using fresh challenge nonces
    auth_sm_on = _signed_headers_body(
        client,
        "cli-operator",
        client_key,
        "engage_safe_mode",
        {"reason": "API test", "actor_id": "cli-operator"},
    )
    sm_on = client.post(
        "/api/governance/safe-mode",
        json={"enabled": True, "reason": "API test", **auth_sm_on},
    )
    assert sm_on.status_code == 200
    assert sm_on.json()["safe_mode"] is True

    # Replaying the exact same nonce/signature must fail
    replay_sm = client.post(
        "/api/governance/safe-mode",
        json={"enabled": True, "reason": "API test", **auth_sm_on},
    )
    assert replay_sm.status_code == 403

    auth_sm_off = _signed_headers_body(
        client,
        "cli-operator",
        client_key,
        "disengage_safe_mode",
        {"operator_id": "cli-operator"},
    )
    sm_off = client.post(
        "/api/governance/safe-mode",
        json={"enabled": False, **auth_sm_off},
    )
    assert sm_off.status_code == 200
    assert sm_off.json()["safe_mode"] is False

    # Verify audit chain and offline compliance bundle
    ver = client.get("/api/audit/verify").json()
    assert ver["valid"] is True

    bundle = client.get("/api/audit/bundle").json()
    bundle_ok, bundle_errs = AuditLedger.verify_compliance_bundle(
        bundle,
        expected_public_key_pem=app.state.runtime.reference_monitor.public_key_pem,
    )
    assert bundle_ok and not bundle_errs

    # Run all 10 scenarios via API
    bench = client.post("/api/benchmarks/run").json()
    assert bench["passed"] == 10
    assert bench["total"] == 10
