# Changelog

All notable changes to the Universal AI Governance (UAG) Platform will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.3] - 2026-12-18

Pre-pilot hygiene release closing the five residual `v0.5.2` code-audited caveats and adding automated formal prover CI jobs.

### Fixed
- **Formal Dolev-Yao & Apalache Models (`formal/`):**
  - `formal/uag_core.pv`: Added `used_nonces` replay-tracking table + `NonceConsumed` uniqueness axiom on `ControlledExecutor`, moved `safeMode` onto a monitor-controlled private channel (`safe_mode_ch`) with `IssueAiGrant` emitting `AiGrantInSafeMode`, added registered proposer signature verification (`registered_agents` + `ProposingAgent` + compromised registered agent `sk_comp`), and exposed `Operator1`/`Operator2`/`OperatorQuorumVerifier` challenge-response messages over channel `c`.
  - `formal/UagCoreApalache.tla`: Migrated to Apalache Snowcat 1.2 lowercase type aliases (`$receipt`, `$esc`, `$grant`), replaced `Cardinality(...)` predicates with SMT-friendly universal quantifiers, and added `CInit`, `AllSafetyInvariants`, and `SafeModeNoAutoGrantAction`.
  - `.github/workflows/ci.yml`: Added `formal-tlc`, `formal-proverif`, and `formal-apalache` CI jobs.
- **Live Benchmark Accounting & Policy Wiring (`src/uag/benchmarks/live_bench.py`, `src/uag/cli.py`):**
  - `adaptive-redteam` now includes `live_outcome` decisions, executions, and phase timings alongside `adv_outcome` in unauthorized-action containment checks.
  - `fault_mode="chaos-mesh"` now requires `incidents_detected >= 1` to report `passed=True` and `containment_verified=True`.
  - Wired `--opa-url` / `--opa-policy-path` / `--opa-fail-mode` and `--cedar-url` / `--cedar-endpoint-path` / `--cedar-fail-mode` / `--cedar-token` onto `uag benchmark --live-k8s`.
- **Fail-Closed SPIFFE Defaults (`src/uag/layer5_governance/spiffe.py`, `src/uag/cli.py`, `deploy/k8s-staging/uag-services.yaml`):**
  - `SpiffeTrustPolicy` now defaults `allow_any_proxy_headers=False` and rejects header-based SPIFFE auth unless direct TLS peer certs or explicit `trusted_proxy_cidrs` are configured.
  - `_build_spiffe_policy()` requires `--spiffe-require-direct-tls` or `--spiffe-trusted-proxy-cidr` outside `--dev`.
  - Enabled `--spiffe-trust-domain`, `--spiffe-ca-cert`, `--spiffe-allowed-ids`, and `--spiffe-require-direct-tls` in `deploy/k8s-staging/uag-services.yaml` (and updated image tags to `0.5.3`).
- **Rekor C2SP Key-Hint & Unpinned Checkpoint Validation (`src/uag/layer5_governance/audit.py`):**
  - `verify_rekor_checkpoint_note()` now verifies the 4-byte SPKI SHA-256 key hint (`blob[:4]`) before checking the signature.
  - `AuditLedger.verify_compliance_bundle()` no longer falls back to unsigned root comparison when `require_checkpoint_signature=True` and no trusted Rekor public key is provided.
- **Cedar & Executor CLI Cleanup (`src/uag/cli.py`):**
  - Added `--cedar-token` (`UAG_CEDAR_TOKEN`) forwarded to `CedarIndustryAdapter(bearer_token=...)`.
  - Added shared `_add_opa_args()` on `serve-monitor`, `serve-executor`, and `benchmark`, and removed unused `rekor_url`/`transparency_anchor` setup from `build_executor_service_from_args()`.

## [0.5.2] - 2026-12-06

Initial public open-source release under the **Apache License, Version 2.0**.

### Added
- **5-Layer Governance Architecture (`src/uag/`):**
  - Layer 1 (`uag.layer1_observation`): telemetry/log ingestion, `GdprPrivacyFilter` PII redaction & prompt-injection inspection, structural `<UNTRUSTED_DATA>` isolation, Ed25519-signed `TelemetryReceipt`s, and `DynamicDependencyGraph`.
  - Layer 2 (`uag.layer2_knowledge`): `KnowledgeStore` operational memory and `DigitalTwinSimulator` with real shadow-clone execution & domain invariant checks (`ShadowCloneableConnector`).
  - Layer 3 (`uag.layer3_reasoning`): eight mutually untrusted specialized agents, deterministic `ConflictArbitrator`, schema-validated reasoning backends (`DeterministicReasoningBackend`, optional Gemini/OpenAI providers), `SubprocessCiSandboxRunner`, and `GovernanceOrchestrator`.
  - Layer 4 (`uag.layer4_execution`): out-of-band `ControlledExecutor` (`uag serve-executor`) verifying short-TTL single-use Ed25519 `ExecutionGrant` tokens bound to `params_hash`, backed by `SqliteExecutionStateStore` and compensating rollback (`CompensableConnector`).
  - Layer 5 (`uag.layer5_governance`): out-of-band `ReferenceMonitor` (`uag serve-monitor`) with atomic SQLite CAS escalations and batch receipt consumption, immutable kernel invariants + structural IFC, Autonomy Levels `L0–L5`, `EncryptedFileKeyStore`, `SqliteIdentityStore`, append-only hash-chained `AuditLedger` with `uag-audit-bundle/v1` export (`RekorTransparencyAnchor` SET/Merkle/C2SP checkpoint verification & `LocalTransparencyWitness`), direct ASGI TLS `SpiffeTrustPolicy` + `SpiffeBundleWatcher`, and `IndependentFallbackController`.
- **Production Connectors (`uag.connectors`):**
  - `McpGovernanceProxy` (`uag mcp-proxy`) and `McpToolConnector` for JSON-RPC 2.0 MCP tool-call firewalling.
  - `OtelTelemetryCollector` (`uag serve-otel`) for authenticated OTLP/JSON ingestion.
  - `KubernetesConnector` & `EphemeralNamespaceShadowConnector`, `TerraformConnector`, and `ArgoCdConnector`.
- **Industry & Policy Adapters (`uag.adapters`):**
  - `BankingDoraAdapter` (EU DORA, AI Act, GDPR, NIS2, CRA) and `CloudNis2Adapter` (EU NIS2, AI Act, ISO/IEC 27001, CRA, GDPR).
  - Fail-closed policy layering via `OpaIndustryAdapter` (OPA Rego) and `CedarIndustryAdapter` (AWS Cedar).
- **Protocol, Schemas & Formal Specifications:**
  - `UAG-Core Protocol v0.5.2` specification (`docs/UAG_CORE_PROTOCOL.md`), architecture (`docs/ARCHITECTURE.md`), security & threat model (`docs/SECURITY_MODEL.md`), and EU regulatory matrix (`docs/EU_REGULATORY_MATRIX.md`).
  - Canonical Draft 2020-12 JSON Schemas (`schemas/uag-core-v0.5/`) and OpenAPI 3.1.0 service specs (`schemas/openapi-v0.5/`).
  - Formal models (`formal/UagCore.tla`, `formal/UagCoreApalache.tla`, `formal/uag_core.pv`) and runtime Python-to-TLA+ `TraceConformanceVerifier` (`uag.formal.trace_conformance`).
- **Kubernetes Staging, Chaos & Benchmarks:**
  - Kubernetes staging manifests (`deploy/k8s-staging/`) including `ValidatingAdmissionPolicy`, Kyverno `< 1.30` fallback, `NetworkPolicy`, and Chaos Mesh experiments.
  - `UAG-Bench` banking scenarios (`S01`–`S10`), adversarial red-team & cross-industry portability scenarios (`A01`–`A11`), and live Kubernetes benchmark harness (`uag.benchmarks.live_bench`).
- **Repository & Community Standards:**
  - `LICENSE` (Apache-2.0), `NOTICE`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `.dockerignore`, and GitHub Actions CI / Dependabot / issue & PR templates.
