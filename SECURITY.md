# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.5.x` | Yes |
| `< 0.5.0` | No |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, pull requests, or discussions.**

Instead, please report them via GitHub Private Vulnerability Reporting:

- https://github.com/uag-platform/uag/security/advisories/new

Please include:
- A clear description of the vulnerability and the affected module, service, or protocol invariant (e.g., Layer 5 `ReferenceMonitor`, Layer 4 `ControlledExecutor`, `uag mcp-proxy`, `SpiffeTrustPolicy`, or formal specification).
- Steps to reproduce or a minimal proof-of-concept.
- Any relevant configuration flags, connector modes, or threat-model assumptions.

### Response Timeline

- **Acknowledgment:** Within 48 hours of submission.
- **Initial Assessment:** Within 7 days, including severity triage and remediation plan.
- **Coordinated Disclosure:** We aim to release fixes and coordinate public advisory disclosure with the reporter once a patch is verified.

## Production Hardening Reminders

Review [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) before deploying UAG beyond local development or staging:

- **Do not ship development/test flags in production:** Never enable `--dev`, `--allow-unsigned-telemetry`, `allow_dev_operator_registration=True`, `allow_unpinned=True`, or plaintext Layer 4 ↔ Layer 5 HTTP outside isolated local/staging environments.
- **Enforce mTLS for SPIFFE authentication:** Do not enable `--spiffe-trust-domain` without `--spiffe-require-direct-tls` (paired with `--require-mtls`) or an explicit `--spiffe-trusted-proxy-cidr` behind an mTLS-terminating Envoy/SPIRE proxy that strips client-supplied `X-Client-Cert` / `XFCC` headers.
- **Kubernetes admission parity (`< 1.30`):** Do not deploy `deploy/k8s-staging/` on Kubernetes clusters older than `1.30` (without `ValidatingAdmissionPolicy`) unless `deploy/k8s-staging/admission-fallback-kyverno.yaml` is applied.
- **Staging workloads:** Do not deploy `deploy/k8s-staging/sample-workloads.yaml` in production environments.
