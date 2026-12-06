# Changelog

All notable changes to the Universal AI Governance (UAG) Platform will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
