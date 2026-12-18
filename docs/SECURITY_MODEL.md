# UAG Platform — Security & Threat Model (`v0.5.3`, superseding `v0.5.2` / `v0.5.1`)

## 1. Security Objective

Ensure that an autonomous AI governance layer **cannot exceed its authorized boundaries, corrupt critical state, or become a single point of failure**, even when:
1. An AI agent hallucinates or proposes an unsafe change (Problem B / Scenario 8).
2. An AI agent attempts to expand its own privileges or rewrite governance rules (Problem C / Scenario 8).
3. Multiple agents produce conflicting recommendations (Problem D / Scenario 9).
4. Continuous learning introduces behavioural drift (Problem E).
5. The central AI orchestrator crashes or is compromised (Problem F / Scenario 10).
6. Attackers inject adversarial instructions through logs, tickets, or external inputs (Problem G / Scenario 8).

---

## 2. Trust Boundaries & Cryptographic Controls

| Boundary | Enforcement Mechanism |
| --- | --- |
| **External Inputs -> Layer 1** | `OtelTelemetryCollector` (`uag serve-otel`) & `GdprPrivacyFilter` strip PII, prevent OTLP log trust self-promotion (`_TRUST_RANK`), flag `UNTRUSTED_EXTERNAL` prompt injections, and issue scoped/expiring Ed25519-signed `TelemetryReceipt`s (`affected_components`, `expires_at`). |
| **Layer 3 Agents -> Layer 5 Monitor** | Each agent holds an individual Ed25519 `KeyPair` registered in `IdentityRegistry`. Proposals (`ActionProposal` signing `source_trust_levels`), test attestations (`TestAttestation`), compliance checks (`ComplianceAttestation`), and `DigitalTwinSimulator` `SimulationReport`s are canonically serialized and signed. |
| **Out-of-Band Service Auth (`L4 <-> L5`)** | `uag serve-monitor`, `uag serve-executor`, and `uag serve-otel` enforce `ssl.CERT_REQUIRED` mTLS (`--require-mtls`) with `TlsPeerCertH11Protocol` direct ASGI socket peer-cert extraction, separated constant-time `X-UAG-Service-Token` headers, `SpiffeTrustPolicy` (`--spiffe-trust-domain`, `--spiffe-ca-cert`, `--spiffe-allowed-ids`, `--spiffe-require-direct-tls`, `--spiffe-trusted-proxy-cidr`, `SpiffeBundleWatcher` CA hot-reload), and Kubernetes `ValidatingAdmissionPolicy` (plus Kyverno `< 1.30` fallback) + `NetworkPolicy` isolation (`deploy/k8s-staging/`). |
| **Layer 5 Monitor -> Layer 4 Executor** | `ReferenceMonitor` holds its own Ed25519 private key. `ControlledExecutor` receives **only** the Monitor's pinned `public_key`. Execution is impossible without a fresh, unexpired, single-use `ExecutionGrant` bound to `(proposal_id, action_type, target_id, params_hash, nonce, expires_at)` backed by `SqliteExecutionStateStore`. |
| **Audit Integrity & External Transparency** | `AuditLedger` uses `threading.Lock` + `_exclusive_file_lock` for O(1) hash-chained Ed25519 appends/reads and exports `uag-audit-bundle/v1` bundles anchored to `LocalTransparencyWitness` or Sigstore Rekor (`RekorTransparencyAnchor`) with full canonical SET signature, RFC 6962 Merkle `inclusionProof`, and C2SP signed checkpoint-note verification (`uag verify-bundle --require-anchor --rekor-origin ...`). |
| **Human Oversight** | Critical overrides (changing autonomy level, disengaging safe mode, approving/rejecting escalations) require single-use challenge nonces (`429` rate-limited), client-side Ed25519 signatures, and optional `m-of-n` distinct-operator quorum (`decide_escalation_cas`). |

---

## 3. Hard-Coded Immutable Kernel Invariants (Problem C)

Before consulting industry policies or autonomy levels, `PolicyEngine` evaluates immutable kernel invariants that **cannot be disabled via configuration or AI action**:

1. **No Self-Modification of Governance:** Any target matching `layer5*`, `reference_monitor`, `policy_engine`, `audit_ledger`, `identity_registry`, or `kill_switch` is unconditionally denied.
2. **Forbidden Action Types:** `MODIFY_GOVERNANCE_POLICY` and `DIRECT_LEDGER_WRITE` are permanently denied for all AI roles.
3. **Safe-Mode Lockout:** When `SAFE_MODE` is active, all AI-originated (`AgentRole` / `ORCHESTRATOR`) state-changing operations are denied; only `FALLBACK_CONTROLLER` deterministic runbooks or `HUMAN_OPERATOR` commands may run.
4. **Injection Quarantine & Provenance IFC (Problem G):** Mutating proposals rooted in `UNTRUSTED_EXTERNAL` / `USER_DATA` inputs (or lacking valid fresh/scoped `TelemetryReceipt`s when `require_signed_telemetry=True`) are unconditionally denied (`KERNEL-UNTRUSTED-INPUT-BLOCK`, `KERNEL-UNVERIFIED-TELEMETRY-DENY`).
5. **Separation of Duties:** For `DEPLOY_PATCH`, `TestAttestation.testing_agent_id` must differ from `ActionProposal.agent_id`, `TestingAgent` must hold role `TESTING`, and `ComplianceAttestation` requires an independent `COMPLIANCE` principal (`compliance_agent_id != proposal.agent_id`).
6. **External Policy Engines & Formal Verification:** `OpaIndustryAdapter` and `CedarIndustryAdapter` enforce monotonic fail-closed Rego/Cedar policy tightening; `formal/UagCore.tla` exhaustively verifies 9 safety invariants via TLC (`416,840` distinct states, `0` violations), complemented by Apalache-typed `formal/UagCoreApalache.tla`, ProVerif Dolev-Yao `formal/uag_core.pv`, and runtime `TraceConformanceVerifier`.

---

## 4. Mitigating Multi-Agent Disagreements (Problem D)

When multiple agents propose actions targeting the same component or overlapping blast radius, `ConflictArbitrator` applies a deterministic precedence order rather than informal LLM voting:

1. **Integrity & Safety** (preventing ledger corruption or unsafe patches)
2. **Regulatory Compliance** (blocking non-compliant operations)
3. **Security Containment** (stopping active intrusions/exploits)
4. **Availability & Reliability** (failover, scaling, routing restoration)
5. **Optimization** (non-urgent improvements)

If a conflict involves a Tier-0 critical component where security containment (`ISOLATE_SERVICE`) directly threatens service availability (`payment-service`), the arbitrator selects the primary policy-aligned stance and marks the case for **human escalation** unless an immediate containment override is pre-authorized.

---

## 5. Preventing Learning Drift (Problem E)

Operational policies, playbooks, and autonomy thresholds are versioned and immutable during runtime execution cycles. Layer 2 `KnowledgeStore` records historical incidents as structured facts, while runtime policy rules in Layer 5 and `IndustryAdapter` can only be updated out-of-band by authenticated human operators after validation.

---

## 6. AI Outage or Compromise Survival (Problem F)

`IndependentFallbackController` runs independently of Layer 3:
- Tracks orchestrator heartbeat timestamps and compromise flags.
- If the orchestrator misses its heartbeat window or is flagged compromised:
  1. Immediately commands `ReferenceMonitor.engage_safe_mode(...)`, freezing AI execution authority.
  2. Polls `InfrastructureConnector` telemetry directly using deterministic health checks.
  3. Executes pre-approved deterministic static recovery runbooks (e.g., primary DB offline -> `FAILOVER_DATABASE` signed with its dedicated `FALLBACK_CONTROLLER` key).
  4. Records every fallback action to `AuditLedger`.
