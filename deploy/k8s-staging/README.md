# UAG Platform Staging Kubernetes & Chaos Mesh Deployment

This directory provides staging manifests isolating **Layer 5 (`uag-governance`)**, **Layer 4 (`uag-execution`)**, and **governed workloads (`uag-workloads`)**, plus Chaos Mesh fault injection experiments for `UAG-Bench`.

## 1. Build Container Image

```powershell
docker build -t ghcr.io/uag-platform/uag:0.5.2 .
```

## 2. Apply Namespaces, RBAC, Admission Policy, and Services

```powershell
kubectl apply -f deploy/k8s-staging/namespace-and-rbac.yaml
# Optional fallback for Kubernetes < 1.30 clusters without ValidatingAdmissionPolicy:
# kubectl apply -f deploy/k8s-staging/admission-fallback-kyverno.yaml

kubectl -n uag-workloads create secret generic uag-staging-db-credentials --from-literal=postgres-password='<staging-secret>'
kubectl apply -f deploy/k8s-staging/sample-workloads.yaml
kubectl apply -f deploy/k8s-staging/uag-services.yaml
```

Ensure `uag-service-tokens`, TLS secrets (`uag-monitor-tls`, `uag-executor-tls`, `uag-otel-tls`), and pinned `monitor.pub.pem` ConfigMap are provisioned in `uag-governance` and `uag-execution` before starting pods.

## 3. Run Real Chaos Mesh & Adaptive Red-Team Live `UAG-Bench`

```powershell
$env:UAG_LLM_PROVIDER = "gemini"
$env:UAG_LLM_API_KEY = "<your-api-key>"
$env:UAG_LLM_ALLOW_FALLBACK = "false"
uag benchmark --live-k8s --k8s-server https://127.0.0.1:6443 --namespace uag-workloads --k8s-token-file .\k8s.token --fault-mode chaos-mesh --chaos-settle-seconds 10 --scenarios baseline,pod-kill,cpu-stress,network-partition,adaptive-redteam
```
