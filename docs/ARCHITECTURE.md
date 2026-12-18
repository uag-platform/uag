# UAG Platform — Architecture Specification (`v0.5.3`, superseding `v0.5.2` / `v0.5.1`)

## 1. Purpose & Design Philosophy

The **Universal AI Governance (UAG) Platform** provides an autonomous, regulatory-aware governance layer for critical digital infrastructures. Its central architectural principle is **bounded autonomy through separation of intelligence and authority**:

- **AI reasons, diagnoses, and proposes**, but never holds unrestricted credentials or direct execution access.
- **Deterministic controls authorize, constrain, and audit** every operation independently of AI reasoning.
- **Universal engine, specialized adapters**: core observation, knowledge modeling, multi-agent coordination, controlled execution, and security enforcement are industry-agnostic; sector rules (e.g., `BankingDoraAdapter`, `CloudNis2Adapter`, and fail-closed Rego policy layering via `OpaIndustryAdapter`) plug in through the `IndustryAdapter` interface.

---

## 2. Five-Layer Technical Architecture

```
+-----------------------------------------------------------------------+
|                    Independent Human Oversight                        |
|   Autonomy Level (L0-L5) · Escalation Decisions · Emergency Kill      |
+-----------------------------------+-----------------------------------+
                                    | Operator-signed commands
+-----------------------------------v-----------------------------------+
|  LAYER 5: Independent Security & Governance                           |
|  - ReferenceMonitor (Ed25519 grants, single-use nonces, TTL, SQLite)  |
|  - PolicyEngine + OpaIndustryAdapter / CedarIndustryAdapter (Rego/Cedar)|
|  - AuditLedger (SHA-256 hash chain + Rekor SET/Merkle & TSA anchor)  |
|  - SpiffeTrustPolicy (X.509 SVID / XFCC) & FallbackController         |
+--------+--------------------------------------------------+-----------+
         | Grants (public key verified)                     | Policy + Audit
+--------v--------------------------+   +-------------------v-----------+
|  LAYER 4: Controlled Execution    |   |  LAYER 3: AI Reasoning        |
|  - ControlledExecutor             |   |  - 8 Specialized Agents       |
|  - Verifies ReferenceMonitor sig  |   |  - ConflictArbitrator         |
|  - Pre-snapshot + post-verify     |   |  - Pluggable LLM / Heuristic  |
|  - Automatic rollback on failure  |   |  - GovernanceOrchestrator     |
+--------+--------------------------+   +--------+----------------------+
         | Narrowly scoped ops                   | Simulation & Memory
+--------v--------------------------+   +--------v----------------------+
|  Governed Infrastructure /        |   |  LAYER 2: System Intelligence |
|  Industry Testbed                 |   |  - KnowledgeStore             |
|  (Banking: Payment, Account, DB,  |   |  - DigitalTwinSimulator       |
|   Auth, Gateway, Clearing, etc.)  |   |  - Blast-radius & invariant   |
+--------+--------------------------+   +--------^----------------------+
         | Telemetry, logs, alerts               | Dependency graph &
         |                                       | sanitized incidents
+--------v---------------------------------------+----------------------+
|  LAYER 1: Infrastructure Observation                                  |
|  - InfrastructureObserver                                             |
|  - GdprPrivacyFilter (PII redaction + prompt-injection quarantine)    |
|  - DynamicDependencyGraph (live service topology & blast radius)      |
+-----------------------------------------------------------------------+
```

### Layer Responsibilities

1. **Layer 1 — Infrastructure Observation (`uag.layer1_observation`)**
   - Polls component state, metrics, logs, and security alerts via `InfrastructureConnector`.
   - Applies `GdprPrivacyFilter` to redact PII (IBANs, cards, emails, SSNs) before operational memory or AI models see raw text.
   - Tags `UNTRUSTED_EXTERNAL` records and scans for prompt-injection phrases (`injection_detected=True`), preventing untrusted log text from acting as instructions.
   - Updates `DynamicDependencyGraph` and synthesizes structured `Incident` objects.

2. **Layer 2 — System Intelligence & Knowledge (`uag.layer2_knowledge`)**
   - `KnowledgeStore` maintains incident history, known CVEs, last-known-good component versions/configs, architectural notes, and versioned playbooks.
   - `DigitalTwinSimulator` clones live topology and simulates proposed operations (`blast_radius`, service availability, latency, and domain invariants) prior to authorization.

3. **Layer 3 — AI Reasoning & Orchestration (`uag.layer3_reasoning`)**
   - Coordinates eight mutually untrusted specialized agents:
     - `InfrastructureAgent`: resource saturation and topology capacity.
     - `ReliabilityAgent`: service availability, dependency routing, database failover.
     - `SecurityAgent`: unauthorized access containment, vulnerability response.
     - `EngineeringAgent`: code patches and regression remediation.
     - `TestingAgent`: independent sandbox test verification (`TestAttestation`), wired to `SubprocessCiSandboxRunner` (`--ci-sandbox-cmd`, `--ci-sandbox-image` with `--network=none --read-only`) or connector shadow tests.
     - `ComplianceAgent`: EU regulatory & sector policy verification (`ComplianceAttestation`).
     - `RecoveryAgent`: rollback and backup restoration.
     - `ArchitectureAgent`: cross-component dependency and structural resilience assessment.
   - `ConflictArbitrator` resolves competing proposals on the same/coupled components using a deterministic priority hierarchy:
     `INTEGRITY_AND_SAFETY > COMPLIANCE > SECURITY_CONTAINMENT > AVAILABILITY > OPTIMIZATION`.

4. **Layer 4 — Controlled Execution (`uag.layer4_execution`, `uag.services.executor_service`)**
   - `ControlledExecutor` runs out-of-band (`uag serve-executor`) holding **only** the `ReferenceMonitor` public key—never its private signing key and never direct policy bypasses.
   - Every operation requires a valid, unexpired, single-use `ExecutionGrant` whose `params_hash` matches the submitted `ActionProposal`, persisted in `SqliteExecutionStateStore`.
   - Supports pluggable live infrastructure connectors (`--connector kubernetes | mcp | terraform | argocd | simulated-banking`):
     - `KubernetesConnector`: rollout polling (`--k8s-poll-rollout`), server-side `?dryRun=All`, and `EphemeralNamespaceShadowConnector` (`--k8s-shadow-mode ephemeral-namespace`, `--k8s-shadow-ttl`, cloning referenced ConfigMaps/Services and GC-ing expired shadow namespaces).
     - `TerraformConnector`: durable prior-variable state file (`--tf-state-file`), `-lock-timeout`, `terraform.tfstate` compensation fallback, and `destroy` blocked by default.
     - `ArgoCdConnector`: `dryRun=true` sync shadows, bounded `wait_for_sync` convergence polling (`--argocd-poll-sync`), and history rollback.
     - `McpToolConnector` & `McpGovernanceProxy` (`uag mcp-proxy`): mediates MCP `tools/call`, `resources/read`, and `prompts/get` behind Layer 5 grants with `<UNTRUSTED_DATA>` wrapping.

5. **Layer 5 — Independent Security & Governance (`uag.layer5_governance`, `uag.services.monitor_service`)**
   - Out-of-band `ReferenceMonitor` (`uag serve-monitor`) mediates every change request with atomic SQLite WAL CAS escalations and transactional batch receipt consumption (`SqliteMonitorStateStore`), mTLS (`--require-mtls`) with `TlsPeerCertH11Protocol` ASGI peer-cert extraction, separated service tokens, and optional `SpiffeTrustPolicy` (`--spiffe-trust-domain`, `--spiffe-ca-cert`, `--spiffe-allowed-ids`, `--spiffe-require-direct-tls`, `--spiffe-trusted-proxy-cidr`, `SpiffeBundleWatcher` CA hot-reload).
   - `PolicyEngine` enforces immutable kernel invariants, autonomy level gates (`L0–L5`), RBAC/ABAC, separation of duties (`proposer != tester != compliance`), and layered `IndustryAdapter` / `OpaIndustryAdapter` / `CedarIndustryAdapter` policies.
   - `AuditLedger` records every decision, grant, execution, rollback, escalation, and fallback event in an O(1) locked, append-only, SHA-256 hash-chained, Ed25519-signed log with external transparency anchoring (`LocalTransparencyWitness` and Sigstore `RekorTransparencyAnchor` verified via canonical SET signature, RFC 6962 Merkle `inclusionProof`, and C2SP signed checkpoint-note verification).
   - `IndependentFallbackController` monitors AI liveness and compromise indicators; on failure, activates `SAFE_MODE` and executes static deterministic recovery playbooks independently of Layer 3.
   - Formal safety invariants are specified in `formal/UagCore.tla` (`416,840` distinct states checked via TLC with `0` violations), Apalache Snowcat-typed `formal/UagCoreApalache.tla`, ProVerif Dolev-Yao `formal/uag_core.pv`, and runtime Python-to-TLA+ `TraceConformanceVerifier` (`uag.formal.trace_conformance`); canonical Draft 2020-12 JSON Schemas (`schemas/uag-core-v0.5/`) and OpenAPI 3.1.0 service specs (`schemas/openapi-v0.5/`) are published alongside the codebase.

---

## 3. Autonomy Levels (L0–L5)

| Level | Name | Operational Authority | Permitted Actions |
| --- | --- | --- | --- |
| `0` | Observe | Read-only monitoring | `OBSERVE` |
| `1` | Analyze | Diagnostics & incident classification | `OBSERVE` |
| `2` | Assist | Prepare proposals & simulations; human executes/approves | `OBSERVE` (writes escalate) |
| `3` | Controlled Execution | Execute predefined bounded operational playbooks | `RESTART_SERVICE`, `FAILOVER_DATABASE`, `SCALE_SERVICE`, `BLOCK_PRINCIPAL`, `APPLY_CONFIG`, `ROLLBACK_DEPLOYMENT`, `RESTORE_BACKUP`, `ROTATE_CREDENTIALS`, bounded `ISOLATE_SERVICE` |
| `4` | Conditional Autonomy | Target engineering level: autonomous code patching & rollout within strict verification gates | L3 actions + `DEPLOY_PATCH` (requires independent `TestAttestation` + passing `SimulationReport` + `ComplianceAttestation`) |
| `5` | System-Wide Autonomy | Cross-ecosystem optimization (research target; still subject to immutable kernel & human oversight) | Full bounded orchestration (never bypasses Layer 5) |

---

## 4. Universal Engine vs. Industry Adapters

The core layers contain **zero banking-specific rules**. Sector requirements live in `uag.adapters`:
- `IndustryAdapter` defines:
  - `tier0_components`: critical assets requiring heightened protection/escalation.
  - `evaluate_policy(proposal, context)`: sector-specific authorization rules.
  - `verify_domain_invariants(connector)`: domain safety checks (e.g., double-entry financial ledger reconciliation).

This enables adding Energy, Healthcare, Industrial OT, or Cloud (`CloudNis2Adapter`) adapters—and layering external Rego or AWS Cedar policies via `OpaIndustryAdapter` (`--opa-url`) or `CedarIndustryAdapter` (`--cedar-url`)—without altering the universal governance kernel.
