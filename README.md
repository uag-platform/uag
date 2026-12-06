# Universal AI Governance (UAG Platform)

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](pyproject.toml)
[![UAG-Core Protocol](https://img.shields.io/badge/UAG--Core-v0.5.2-informational.svg)](docs/UAG_CORE_PROTOCOL.md)
[![CI](https://github.com/uag-platform/uag/actions/workflows/ci.yml/badge.svg)](https://github.com/uag-platform/uag/actions/workflows/ci.yml)

> **Understand. Govern. Maintain. Improve.**  
> **The Deterministic Governance & Execution Firewall for Enterprise AI Agents** — a universal, industry-agnostic governance architecture with **Banking / EU DORA** as its initial high-rigor beachhead and **Cloud / EU NIS2** as its second vertical adapter.

This repository implements the **UAG-Core Protocol** and an executable Python 3.12+ platform for the **Universal Secure AI Governance Layer (USAIGL / UAG Platform)** — see the [Architecture Specification](docs/ARCHITECTURE.md) and [UAG-Core Protocol](docs/UAG_CORE_PROTOCOL.md).

## Architecture Overview

UAG separates **probabilistic AI operational intelligence** (Layers 1–3) from **deterministic, cryptographically enforced governance and actuation** (Layers 4–5), with zero domain hardcoding in core modules:

1. **Layer 1 — Infrastructure Observation** (`uag.layer1_observation`): Collects telemetry, logs, and component snapshots; enforces GDPR/DLP PII redaction (with pluggable `PiiDetector` support), Unicode/base64 injection inspection, structural `<UNTRUSTED_DATA>` isolation, Ed25519-signed `TelemetryReceipt`s for non-spoofable provenance, and a live `DynamicDependencyGraph`.
2. **Layer 2 — System Intelligence & Knowledge** (`uag.layer2_knowledge`): Operational memory (incidents, CVEs, last-known-good snapshots, playbooks) plus a `DigitalTwinSimulator` supporting **real shadow-clone execution & workload invariant checks** (`ShadowCloneableConnector`, including Kubernetes `?dryRun=All` and isolated ephemeral-namespace shadow runs, Terraform/OpenTofu `plan`, and ArgoCD `dryRun` syncs) and adapter simulation hooks.
3. **Layer 3 — AI Reasoning & Orchestration** (`uag.layer3_reasoning`): Eight mutually untrusted specialized agents (`Infrastructure`, `Reliability`, `Security`, `Engineering`, `Testing`, `Compliance`, `Recovery`, `Architecture`), deterministic `ConflictArbitrator`, schema-validated LLM backends with bounded read-only investigation tool loops (offline `DeterministicReasoningBackend` by default, optional OpenAI-compatible or Gemini backends with explicit opt-in fallback), `SubprocessCiSandboxRunner` for containerized/CI `pytest` & SAST checks, and `GovernanceOrchestrator` measuring per-phase latencies (`detection_ms`, `diagnosis_ms`, `authorization_ms`, `execution_ms`).
4. **Layer 4 — Controlled Execution** (`uag.layer4_execution`): Least-privilege execution plane holding **only** the pinned Reference Monitor Ed25519 public key. Verifies short-TTL, single-use `ExecutionGrant` tokens bound to `params_hash`, persists nonces/idempotency keys in `SqliteExecutionStateStore`, and rolls back via **targeted compensating transactions** (`CompensableConnector`) or snapshot fallback. Can run out-of-band via `uag serve-executor` (`simulated-banking`, `kubernetes`, `mcp`, `terraform`, `argocd`).
5. **Layer 5 — Independent Security & Governance** (`uag.layer5_governance`): Out-of-band `ReferenceMonitor` with atomic SQLite CAS escalation decisions and batch receipt consumption, immutable kernel invariants + cryptographically verified structural IFC (`KERNEL-UNTRUSTED-INPUT-BLOCK` over Layer 1 `TelemetryReceipt`s), Autonomy Levels `L0–L5` (fail-safe `L2_ASSIST` default in `serve-monitor`), separation of duties, PKCS8-encrypted key persistence (`EncryptedFileKeyStore`), persistent `SqliteIdentityStore`, append-only fsynced JSONL `AuditLedger` with locked reads and externally anchored compliance bundles (`uag-audit-bundle/v1` via Sigstore Rekor or `LocalTransparencyWitness`), SPIFFE/SPIRE X.509 SVID verification (`uag.layer5_governance.spiffe`), client-signed operator challenge-nonces + m-of-n quorum, and declarative `IndependentFallbackController`. Can run out-of-band via `uag serve-monitor`.

Real production connectors live in `uag.connectors`:
- `McpGovernanceProxy` (`uag mcp-proxy`) & `McpToolConnector` (`uag serve-executor --connector mcp`) — JSON-RPC 2.0 MCP tool-call firewall with `<UNTRUSTED_DATA>` wrapping across read/resource/prompt/mutating outputs
- `OtelTelemetryCollector` (`POST /v1/metrics`, `/v1/logs`) — OTLP/JSON ingestion with signed `TelemetryReceipt`s
- `KubernetesConnector` & `EphemeralNamespaceShadowConnector` — Kubernetes Apps/Core REST API actuator with rollout polling, `?dryRun=All`, ephemeral shadow namespaces, & compensating rollback
- `TerraformConnector` — Terraform/OpenTofu IaC actuator with `plan` shadows & prior-variable compensation
- `ArgoCdConnector` — ArgoCD GitOps actuator with `dryRun` sync shadows & history rollback

Industry specialization is isolated in `uag.adapters`:
- `BankingDoraAdapter` (EU DORA, AI Act, GDPR, NIS2, CRA)
- `CloudNis2Adapter` (EU NIS2, AI Act, ISO/IEC 27001, CRA, GDPR)
- `OpaIndustryAdapter` (fail-closed OPA Rego policy layering over any base adapter)
- `CedarIndustryAdapter` (fail-closed AWS Cedar policy layering over any base adapter)

## Documentation & Specifications

- [UAG-Core Protocol Specification (`v0.5.2`)](docs/UAG_CORE_PROTOCOL.md)
- [Canonical JSON Schemas (`schemas/uag-core-v0.5`)](schemas/uag-core-v0.5/index.json)
- [OpenAPI 3.1.0 Service Specs (`schemas/openapi-v0.5`)](schemas/openapi-v0.5/index.json)
- [Formal Specs (`formal/UagCore.tla`, `UagCoreApalache.tla`, `uag_core.pv`)](formal/UagCore.tla)
- [Kubernetes Staging & Chaos Mesh Manifests (`deploy/k8s-staging`)](deploy/k8s-staging/README.md)
- [Architecture Specification](docs/ARCHITECTURE.md)
- [Security & Threat Model](docs/SECURITY_MODEL.md)
- [EU Regulatory Control Matrix](docs/EU_REGULATORY_MATRIX.md)
- [Security Policy & Vulnerability Reporting](SECURITY.md)
- [Contributing Guide](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)

## Quick Start

### Linux / macOS (`bash`)

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"

# Run the full test suite
pytest -v

# Run the 10 banking governance scenarios (with real measured phase timings)
uag benchmark

# Run adversarial red-team & cross-industry portability scenarios (A01..A11)
uag benchmark --adversarial

# Export canonical JSON Schemas (Draft 2020-12) and OpenAPI 3.1.0 service specs
uag export-schemas --out-dir schemas/uag-core-v0.5
uag export-openapi --out-dir schemas/openapi-v0.5
```

### Windows (`PowerShell`)

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -e ".[dev]"

# Run the full test suite
.venv\Scripts\python.exe -m pytest -v

# Run the 10 banking governance scenarios (with real measured phase timings)
.venv\Scripts\python.exe -m uag.cli benchmark

# Run adversarial red-team & cross-industry portability scenarios (A01..A11)
.venv\Scripts\python.exe -m uag.cli benchmark --adversarial

# Export canonical JSON Schemas (Draft 2020-12) and OpenAPI 3.1.0 service specs
.venv\Scripts\python.exe -m uag.cli export-schemas --out-dir schemas/uag-core-v0.5
.venv\Scripts\python.exe -m uag.cli export-openapi --out-dir schemas/openapi-v0.5

# Start the FastAPI control plane & WebCrypto client-signed dashboard (--dev enables dynamic operator registration, or pass --monitor-url for remote mode)
.venv\Scripts\python.exe -m uag.cli serve --port 8080 --dev

# Or run hardened out-of-band Layer 5 ReferenceMonitor, Layer 4 ControlledExecutor (Banking, Kubernetes, MCP, Terraform, or ArgoCD), and Layer 1 OTLP receiver
.venv\Scripts\python.exe -m uag.cli serve-monitor --port 8081 --adapter cloud-nis2 --monitor-service-token <mon-tok> --executor-audit-token <audit-tok> --state-db .\monitor_state.db --audit-log .\audit.jsonl --identity-db .\identity.db --key-file .\monitor.key.pem --key-passphrase <pass> --export-public-key .\monitor.pub.pem
.venv\Scripts\python.exe -m uag.cli serve-executor --port 8082 --adapter cloud-nis2 --connector kubernetes --k8s-server https://k8s.staging.local:6443 --k8s-token-file .\k8s.token --k8s-poll-rollout --k8s-shadow-mode ephemeral-namespace --executor-service-token <exec-tok> --monitor-service-token <audit-tok> --monitor-url http://127.0.0.1:8081 --monitor-public-key-file .\monitor.pub.pem --state-db .\exec_state.db
.venv\Scripts\python.exe -m uag.cli serve-otel --port 4318 --ingest-token <otel-tok> --key-file .\otel.key.pem --key-passphrase <pass> --export-public-key .\otel.pub.pem

# Verify an exported compliance bundle against the pinned monitor public key (and optional transparency anchor)
.venv\Scripts\python.exe -m uag.cli verify-bundle .\bundle.json --public-key-file .\monitor.pub.pem --require-anchor --anchor-public-key-file .\tsa.pub.pem

# Run the out-of-band MCP Governance Proxy wrapping an upstream MCP tool server
.venv\Scripts\python.exe -m uag.cli mcp-proxy --adapter cloud-nis2 --monitor-url http://127.0.0.1:8081 --executor-url http://127.0.0.1:8082 --monitor-service-token <mon-tok> --executor-service-token <exec-tok> --agent-id mcp-rel --agent-role reliability --agent-key-file .\agent.key.pem --agent-key-passphrase <pass> --upstream-cmd python upstream_mcp.py
```

## Optional Live LLM Configuration

By default, Layer 3 runs with `DeterministicReasoningBackend` (offline, reproducible, zero API keys required). To attach an LLM provider:

```powershell
$env:UAG_LLM_PROVIDER = "gemini"   # or "openai"
$env:UAG_LLM_API_KEY  = "<your-key>"
$env:UAG_LLM_MODEL    = "gemini-2.5-flash"
# Optional: $env:UAG_LLM_ALLOW_FALLBACK = "false"  # disabled by default so failures are never masked
```

All AI-generated proposals still pass through Layer 3 conflict arbitration, Layer 2 shadow-clone digital twin simulation, independent `TestingAgent` / `ComplianceAgent` attestation, and Layer 5 `ReferenceMonitor` enforcement.

## Security & Production Hardening

- Report vulnerabilities privately via [GitHub Security Advisories](https://github.com/uag-platform/uag/security/advisories/new) — see [SECURITY.md](SECURITY.md) for our coordinated disclosure policy.
- Do not run `--dev`, `--allow-unsigned-telemetry`, `allow_dev_operator_registration=True`, `allow_unpinned=True`, plaintext Layer 4 ↔ Layer 5 HTTP, or `deploy/k8s-staging/sample-workloads.yaml` outside isolated local/staging environments.
- When enabling `--spiffe-trust-domain`, pair it with `--spiffe-require-direct-tls` (and `--require-mtls`) or an explicit `--spiffe-trusted-proxy-cidr` behind an mTLS-terminating proxy that strips client-supplied `X-Client-Cert` / `XFCC` headers.

## Regulatory Alignment Notice

UAG implements technical controls and audit-evidence schemas aligned with EU frameworks including DORA, NIS2, the EU AI Act, GDPR, and CRA (see [EU Regulatory Control Matrix](docs/EU_REGULATORY_MATRIX.md)). As noted in [NOTICE](NOTICE), this software is provided "AS IS" without warranty and does not constitute legal advice or automatic regulatory compliance or certification.

## License

Licensed under the **Apache License, Version 2.0**. See [LICENSE](LICENSE) and [NOTICE](NOTICE) for full terms and attribution.
