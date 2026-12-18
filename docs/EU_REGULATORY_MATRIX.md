# UAG Platform — EU Regulatory & Compliance Traceability Matrix (`v0.5.3`, superseding `v0.5.2` / `v0.5.1`)

> Note: Design alignment with EU regulations is built into UAG from Phase 1. Formal legal compliance for any production deployment still depends on the deployer's intended purpose, legal assessment, and operational context.

## 1. Regulatory Mapping

| Regulation | Key Requirement | UAG Technical Control | Implementing Module(s) | Verified By |
| --- | --- | --- | --- | --- |
| **EU AI Act (Reg. 2024/1689)** | Risk management & bounded operational scope | Explicit Autonomy Levels `L0–L5`; Tier-0 blast-radius simulation & ephemeral shadow-namespace checks before execution | `layer5_governance/policy.py`, `layer2_knowledge/digital_twin.py`, `adapters/opa.py` | `test_layer5_governance.py`, `S08`, `S09`, `A11` |
| **EU AI Act** | Human oversight & emergency stop | Signed `EscalationRequest` queue (atomic CAS + `m-of-n` quorum), client-signed `set_autonomy_level`, `SAFE_MODE` kill switch | `layer5_governance/reference_monitor.py`, `api/app.py` | `test_layer5_governance.py`, `test_api.py`, `S09`, `A10` |
| **EU AI Act** | Logging, traceability & technical documentation | SHA-256 hash-chained, Ed25519-signed `AuditLedger` + `uag-audit-bundle/v1` with cryptographic Rekor SET, RFC 6962 Merkle, C2SP signed checkpoint-note & TSA anchoring (`schemas/uag-core-v0.5/`, `schemas/openapi-v0.5/`) | `layer5_governance/audit.py`, `core/schemas.py` | `test_v051_prepilot_hardening.py`, `test_v052_pentest_formal_and_standards.py`, `verify-bundle --require-anchor` |
| **EU AI Act** | Robustness & cybersecurity against manipulation | `UNTRUSTED_EXTERNAL` provenance isolation, signed `TelemetryReceipt` freshness/scoping, `SpiffeTrustPolicy` SVID auth, non-bypassable `ExecutionGrant` | `layer1_observation/privacy.py`, `layer5_governance/spiffe.py`, `layer4_execution/executor.py` | `test_v04_protocol_soundness_and_staging.py`, `A05`, `A08`, `A11` |
| **DORA (Reg. 2022/2554)** | Continuous ICT monitoring & anomaly detection | Authenticated OTLP/JSON ingestion (`serve-otel`), `DynamicDependencyGraph`, multi-signal `Incident` generation | `connectors/otel.py`, `layer1_observation/observer.py` | `S01`–`S07`, `A09` |
| **DORA** | ICT incident response, failover & business continuity | Automated DB replica failover, durable Terraform/ArgoCD/K8s compensation & rollback, `IndependentFallbackController` | `layer4_execution/executor.py`, `connectors/`, `layer5_governance/fallback.py` | `S01`, `S03`, `S06`, `S10`, `A11` |
| **DORA** | Operational resilience testing & pre-change verification | Isolated `SubprocessCiSandboxRunner` (`--network=none --read-only`) by `TestingAgent` + `DigitalTwinSimulator` / `EphemeralNamespaceShadowConnector` | `layer3_reasoning/sandbox_runner.py`, `connectors/kubernetes.py` | `S03`, `S07`, `A11` |
| **DORA** | Financial data integrity & independent control function | Double-entry ledger reconciliation invariant + out-of-band Layer 5 `ReferenceMonitor` (`serve-monitor`) | `adapters/banking_dora.py`, `services/monitor_service.py` | `S01`–`S10`, `A02` |
| **NIS2 Directive** | Access control, containment, supply-chain & cloud resilience | `CloudNis2Adapter` + `OpaIndustryAdapter` / `CedarIndustryAdapter` policy layering, hardened `uag mcp-proxy`, `BLOCK_PRINCIPAL`, Tier-0 containment escalation | `adapters/cloud_nis2.py`, `adapters/opa.py`, `adapters/cedar.py`, `connectors/mcp_proxy.py` | `A04`, `A07`, `A10`, `A11`, `test_v052_pentest_formal_and_standards.py` |
| **GDPR (Reg. 2016/679)** | Data minimization & privacy by design | `GdprPrivacyFilter` redacting IBANs, PANs, emails, and SSNs before Layer 2/3 processing | `layer1_observation/privacy.py` | `test_layer1_layer2.py` |
| **Cyber Resilience Act (CRA)** | Vulnerability remediation & secure update integrity | Signed patch verification, independent `TestAttestation`, rollback on post-deploy regression, TLC-verified `formal/UagCore.tla`, `formal/UagCoreApalache.tla`, `formal/uag_core.pv`, and `TraceConformanceVerifier` | `layer3_reasoning/agents.py`, `layer4_execution/executor.py`, `formal/` | `S03`, `S07`, `A11`, `test_v052_pentest_formal_and_standards.py` |

---

## 2. Banking/DORA Sector Controls (`BankingDoraAdapter`)

1. **Tier-0 Critical Assets:** `payment-service`, `account-service`, `db-cluster`, `auth-service`.
2. **Reconciliation Invariant:** Every pre- and post-execution verification checks `verify_domain_invariants()` (conservation of total account balances and posted ledger entries). Failure triggers immediate automated rollback.
3. **Tier-0 Availability vs. Containment Guardrail:** Isolating a Tier-0 financial service (`ISOLATE_SERVICE`) requires either an active corroborated `CRITICAL`/`HIGH` intrusion indicator plus `ComplianceAttestation`, or explicit human escalation.
4. **DORA Incident Classification:** Maps infrastructure anomalies to DORA severity tiers and tracks detection-to-recovery SLA metrics across all 10 benchmark scenarios.
