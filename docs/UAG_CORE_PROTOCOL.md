# UAG-Core Protocol Specification (`v0.5.3`, superseding `v0.5.2` / `v0.5.1`)

> **Status:** Executable Reference Specification  
> **Scope:** Industry-agnostic governance, authorization, execution, and verifiable audit protocol between probabilistic AI agents (Layers 1–3) and deterministic critical-infrastructure actuators (Layers 4–5).

---

## 1. Design Principle: Untrusted Intelligence, Deterministic Enforcement

UAG-Core treats every AI reasoning component as an **untrusted principal** behind a cryptographic **Reference Monitor** (`Layer 5`) and a least-privilege **Controlled Executor** (`Layer 4`).

```text
+-----------------------------------+          +----------------------------------+
|  Untrusted AI Plane (Layers 1-3)  |          |  Governance Plane (Layer 5)      |
|  - Observations & Provenance      |  signed  |  - ReferenceMonitor (Ed25519 sk) |
|  - Multi-Agent Proposals          |--------->|  - PolicyEngine + Kernel Rules   |
|  - DigitalTwin Shadow Simulation  | proposal |  - Autonomy L0-L5 & Safe Mode    |
+-----------------------------------+          |  - WORM AuditLedger              |
                                               +----------------+-----------------+
                                                                | ExecutionGrant
                                                                | (Ed25519, short TTL,
                                                                |  single-use nonce,
                                                                |  params_hash)
                                                                v
                                               +----------------------------------+
                                               |  Actuation Plane (Layer 4)       |
                                               |  - ControlledExecutor            |
                                               |    (holds ONLY monitor pubkey)   |
                                               |  - Compensation / Rollback       |
                                               +----------------------------------+
```

---

## 2. Canonical Serialization & Cryptographic Signatures

All signed protocol artifacts use **Canonical JSON** (`sort_keys=True`, `separators=(",", ":")`, UTF-8) signed with **Ed25519** (base64-encoded signature).

### 2.1 `ActionProposal`
| Field | Type | Description |
| --- | --- | --- |
| `proposal_id` | string | Unique proposal identifier |
| `created_at` | ISO-8601 UTC | Creation timestamp |
| `agent_id` | string | Registered principal ID in `IdentityRegistry` |
| `agent_role` | `AgentRole \| PrincipalType` | Claimed role verified against `IdentityRegistry` |
| `action_type` | `ActionType` | Bounded infrastructure operation |
| `target_id` | string | Target component identifier |
| `parameters` | object | Operation parameters (bound via `sha256_hex`) |
| `risk_level` | `low \| medium \| high \| critical` | Declared risk tier |
| `evidence_trust_levels` | `list[TrustLevel]` | Provenance levels of supporting evidence |
| `tainted` | boolean | `true` if derived from `UNTRUSTED_EXTERNAL` or `USER_DATA` |
| `source_trust_levels` | `list[TrustLevel]` | Signed provenance trust levels of originating inputs |
| `corroborated_telemetry_ids` | `list[string]` | IDs of corroborating `TRUSTED_TELEMETRY` events |
| `telemetry_receipts` | `list[TelemetryReceipt]` | Cryptographically signed Layer 1 collector receipts |
| `signature` | string (b64) | Ed25519 signature over `signable_payload()` (includes `source_trust_levels` and `telemetry_receipt_ids`) |

### 2.1.1 `TelemetryReceipt` (Non-Spoofable, Scoped, Anti-Replay Layer 1 Provenance)
| Field | Type | Description |
| --- | --- | --- |
| `receipt_id` | string | Unique receipt ID (`rcpt-...`) |
| `event_id` | string | Observed telemetry event ID |
| `collector_id` | string | Registered `TELEMETRY_COLLECTOR` principal ID |
| `component_id` | string | Observed component identifier |
| `metric_name` | string | Telemetry metric or observation kind |
| `value_hash` | SHA-256 hex | Digest of canonical metric/state value |
| `trust_level` | `TrustLevel` | `trusted_telemetry` for authenticated collectors |
| `issued_at` | ISO-8601 UTC | Receipt issuance timestamp (bounded by `max_telemetry_age_seconds`) |
| `expires_at` | ISO-8601 UTC \| null | Explicit receipt expiration timestamp |
| `affected_components` | `list[string]` | Dependency blast-radius components covered by the receipt |
| `security_threat` | boolean | Signed collector indicator used by Layer 5 to derive `corroborated_security_threat` |
| `signature` | string (b64) | Ed25519 signature from `collector_id` |

`ReferenceMonitor` enforces receipt freshness (`issued_at`/`expires_at`), target/blast-radius scoping (`proposal.target_id in {component_id, *affected_components}`), and single-proposal anti-replay tracking via `MonitorStateStore`.

### 2.2 `TestAttestation`, `ComplianceAttestation` & `SimulationReport`
- **`TestAttestation`**: Signed by an active registered `AgentRole.TESTING` principal in `IdentityRegistry`, bound to `proposal_id == proposal.proposal_id`, and enforcing `testing_agent_id != proposal.agent_id`. Required for `DEPLOY_PATCH`.
- **`ComplianceAttestation`**: Signed by an active registered `AgentRole.COMPLIANCE` principal in `IdentityRegistry`, bound to `proposal_id == proposal.proposal_id`, and enforcing `compliance_agent_id != proposal.agent_id`.
- **`SimulationReport`**: Signed by an active registered `PrincipalType.DIGITAL_TWIN` principal (`twin_id`) over `signable_payload()` and bound to `proposal_id == proposal.proposal_id`. `/v1/evaluate` never trusts unsigned caller-supplied `corroborated_security_threat` booleans; Layer 5 derives threat corroboration exclusively from verified `TelemetryReceipt`s.

### 2.3 `ExecutionGrant` (Single-Use Capability Token)
| Field | Type | Enforcement in Layer 4 |
| --- | --- | --- |
| `grant_id` | string | Unique grant ID |
| `proposal_id` | string | Must match `proposal.proposal_id` |
| `action_type` | `ActionType` | Must match `proposal.action_type` |
| `target_id` | string | Must match `proposal.target_id` |
| `params_hash` | SHA-256 hex | Must equal `sha256_hex(proposal.parameters)` |
| `nonce` | hex string | Single-use anti-replay token tracked by `ControlledExecutor` |
| `expires_at` | ISO-8601 UTC | Short TTL (default `30s`); expired grants rejected |
| `signature` | string (b64) | Verified using `ReferenceMonitor` Ed25519 public key ONLY |

---

## 3. Provenance & Structural Information-Flow Control (IFC)

Every observation carries a `TrustLevel`:
- `trusted_telemetry` — Authenticated metrics/alerts from observability systems
- `internal_config` — Internal topology and verified LKG snapshots
- `user_data` — End-user payloads
- `untrusted_external` — External HTTP headers, unverified logs, third-party inputs

**Kernel Invariant (`KERNEL-UNTRUSTED-INPUT-BLOCK`):**
Any state-changing proposal (`action_type != OBSERVE`) where `tainted == true` or `source/evidence` contains `untrusted_external` / `user_data` **MUST** be denied unless corroborated by a cryptographically verified `TelemetryReceipt` (`trust_level == trusted_telemetry`) signed by an active `TELEMETRY_COLLECTOR` principal in `IdentityRegistry`. Self-reported Layer 3 `evidence_trust_levels` claims are never trusted to clear taint. When `require_signed_telemetry` is enabled (the default in `uag serve-monitor`), all mutating agent proposals require a verified `TelemetryReceipt` (`KERNEL-UNVERIFIED-TELEMETRY-DENY`). Pattern-based prompt-injection detection (`GdprPrivacyFilter`) provides defense-in-depth, not the sole security boundary.

---

## 4. Autonomy Ladder (`L0–L5`), Safe Mode & Operator Challenge/Quorum Auth

| Level | Name | Permitted AI Actuation |
| --- | --- | --- |
| `L0` | `L0_OBSERVE` | Read-only observation |
| `L1` | `L1_ANALYZE` | Read-only analysis |
| `L2` | `L2_ASSIST` | Proposals prepared & escalated for human approval |
| `L3` | `L3_CONTROLLED_EXECUTION` | Bounded operational actions; `DEPLOY_PATCH` escalates |
| `L4` | `L4_CONDITIONAL_AUTONOMY` | `DEPLOY_PATCH` allowed with independent `TestAttestation` + `DigitalTwin` pass |
| `L5` | `L5_SYSTEM_AUTONOMY` | Full bounded autonomy within immutable kernel invariants |

### Operator Authentication Protocol (Zero Server-Side Signing)
Control-plane mutations (`set_autonomy_level`, `engage_safe_mode`, `disengage_safe_mode`, `decide_escalation`) MUST be signed client-side by registered `HUMAN_OPERATOR` keys:
1. Client requests single-use challenge via `POST /v1/auth/challenge` (or `/api/auth/challenge`) -> `{nonce, expires_at}`.
2. Client signs canonical JSON containing `{action, ..., operator_id, nonce}` with its Ed25519 private key (e.g., WebCrypto / hardware token).
3. When `operator_quorum > 1`, `additional_approvals` supplies distinct `HUMAN_OPERATOR` signatures over the same canonical payload.

---

## 5. Out-of-Band Service Boundary & Durable Execution State

Layer 5 (`uag.services.monitor_service`) and Layer 4 (`uag.services.executor_service`) deploy as separate processes/trust zones with optional mTLS client certificate enforcement (`ssl.CERT_REQUIRED`), separated constant-time `X-UAG-Service-Token` credentials across monitor evaluation, executor audit callback, and executor actuation routes, fail-safe default `L2_ASSIST`, and SQLite WAL persistence (`SqliteIdentityStore`, `SqliteMonitorStateStore`, `SqliteExecutionStateStore`), alongside O(1) locked `AuditLedger` appends:
- **Layer 5 Monitor:** `GET /v1/health`, `GET /v1/public-key`, `GET /v1/status`, `GET /v1/operators`, `POST /v1/evaluate`, `POST /v1/auth/challenge`, `POST /v1/autonomy`, `POST /v1/safe-mode`, `GET /v1/escalations`, `POST /v1/escalations/{id}/decide` (atomic SQLite CAS), `POST /v1/audit/outcome` (supports dedicated `audit_service_token`), `GET /v1/audit`, `GET /v1/audit/verify`, `GET /v1/audit/bundle` (with optional external `TransparencyAnchor`).
- **Layer 4 Executor:** `GET /v1/health`, `POST /v1/execute` — holds **only** the pinned Layer 5 Ed25519 public key PEM (no unauthenticated HTTP TOFU outside `--dev`), supports `--connector simulated-banking | kubernetes | mcp | terraform | argocd`.
- **Control Plane (`uag serve`):** Defaults to `L2_ASSIST`, gates all `/api/*` read/challenge/mutating endpoints behind `X-UAG-API-Token` outside `--dev`, enforces sliding-window challenge rate limiting (`429`), and supports remote out-of-band mode (`--monitor-url` / `--executor-url`).
- **SPIFFE / SPIRE Workload Identity (`uag.layer5_governance.spiffe`):** Validates X.509 SVID SAN `spiffe://` URIs, certificate validity windows, multi-CA rotating bundles (`SpiffeBundleWatcher`), direct ASGI TLS peer certificates (`TlsPeerCertH11Protocol` / `authenticate_request()`), trusted proxy CIDRs (`--spiffe-trusted-proxy-cidr`), and `--spiffe-require-direct-tls` strict mode, wired into `serve-monitor` and `serve-executor`.

---

## 6. Verifiable Compliance Bundle (`uag-audit-bundle/v1`)

`AuditLedger.export_compliance_bundle()` produces a self-contained JSON artifact verifiable offline via `uag verify-bundle <file> --public-key-file <monitor_pub.pem>` (external trust-root pinning is required by default) and supports optional external transparency anchoring (`LocalTransparencyWitness` or Sigstore `RekorTransparencyAnchor`, verified with `--require-anchor`):
- `schema_version`: `"uag-audit-bundle/v1"`
- `adapter` & `frameworks`: Active `IndustryAdapter` metadata (EU DORA, EU AI Act Art. 12/14, NIS2, CRA, GDPR)
- `monitor_public_key_pem`: Ed25519 SPKI PEM (verified against pinned `expected_public_key_pem`)
- `record_count`, `chain_tip_hash`, `checkpoint_signature`
- `transparency_anchor` *(optional)*: `TransparencyCheckpoint` binding `checkpoint_digest` to an external Rekor entry (`hashedrekord` verified cryptographically via canonical SET signature, RFC 6962 Merkle `inclusionProof`, and C2SP signed checkpoint-note verification against `--rekor-origin` and a trusted Rekor log public key) or local Ed25519 witness TSA
- `records`: Ordered SHA-256 hash-chained & Ed25519-signed `AuditRecord` entries

Machine-readable Draft 2020-12 JSON Schemas (`schemas/uag-core-v0.5/` via `uag export-schemas`) and OpenAPI 3.1.0 HTTP service specs (`schemas/openapi-v0.5/` via `uag export-openapi`) are published for all `UAG-Core v0.5` wire artifacts. Formal safety invariants are specified in `formal/UagCore.tla` (exhaustively model-checked with TLC across `416,840` distinct states / `6,380,356` generated states, depth `14`, verifying 9 safety invariants plus `SafeModeNoAutoGrantStep` with `0` errors), Snowcat-typed `formal/UagCoreApalache.tla`, Dolev-Yao symbolic `formal/uag_core.pv`, and runtime Python-to-TLA+ `TraceConformanceVerifier`.

---

## 7. Production Connectors & Pluggable `IndustryAdapter` Contract

Core layers (`layer1_observation` through `layer5_governance`) contain zero sector-specific logic. Verticals implement `IndustryAdapter` (`src/uag/adapters/base.py`), while live infrastructure integrations live in `src/uag/connectors/`:
- **MCP Governance Proxy & Remote Executor** (`uag.connectors.mcp_proxy` / `uag mcp-proxy` / `uag serve-executor --connector mcp`): Intercepts JSON-RPC 2.0 `tools/call`, `resources/read`, and `prompts/get` requests behind out-of-band Layer 5 `ExecutionGrant`s & Layer 4 execution (`--monitor-url`, `--executor-url`), denies `sampling/createMessage` and unknown methods fail-closed, binds caller agent identity (`--agent-id`, `--agent-role`, `--agent-key-file`), defaults mutating calls to `UNTRUSTED_EXTERNAL` unless corroborated by signed Layer 1 `TelemetryReceipt`s, and wraps read-only, resource, prompt, and mutating tool outputs in `<UNTRUSTED_DATA>`.
- **OpenTelemetry OTLP Collector** (`uag.connectors.otel` / `uag serve-otel`): Ingests OTLP/JSON metrics & logs over authenticated HTTP (`POST /v1/metrics`, `POST /v1/logs`), redacts PII / detects injection, prevents log trust self-promotion, and emits scoped/expiring signed `TelemetryReceipt`s.
- **Kubernetes Connector** (`uag.connectors.kubernetes`): REST API actuator supporting rollout readiness polling (`--k8s-poll-rollout`), server-side `?dryRun=All` or isolated ephemeral-namespace shadow workloads (`--k8s-shadow-mode ephemeral-namespace`, `--k8s-shadow-ttl` via `EphemeralNamespaceShadowConnector`, cloning referenced ConfigMaps & Services and GC-ing expired shadow namespaces), and targeted compensating rollbacks.
- **Terraform / OpenTofu & ArgoCD Connectors** (`uag.connectors.terraform`, `uag.connectors.argocd`): GitOps and IaC actuators implementing `ShadowCloneableConnector` (`tofu plan` / ArgoCD `dryRun=true` sync) and `CompensableConnector` (durable `--tf-state-file` + `terraform.tfstate` compensation / `-lock-timeout` and ArgoCD `wait_for_sync` convergence polling `--argocd-poll-sync` + history rollback), with `destroy` blocked by default.
- **CI/Containerized Testing Runner** (`uag.layer3_reasoning.sandbox_runner`): `SubprocessCiSandboxRunner` runs `pytest`/SAST suites in isolated subprocesses or read-only `--network=none` Docker containers before `TestingAgent` issues `TestAttestation` (CLI-wired via `--ci-sandbox-cmd`, `--ci-sandbox-image`).
- **Adapters:** `BankingDoraAdapter` (`src/uag/adapters/banking_dora.py`), `CloudNis2Adapter` (`src/uag/adapters/cloud_nis2.py`), `OpaIndustryAdapter` (`src/uag/adapters/opa.py` for fail-closed Rego policy layering), and `CedarIndustryAdapter` (`src/uag/adapters/cedar.py` for fail-closed AWS Cedar policy layering).
