# Kubernetes Goat: precision and prioritization

Scan: `goat-with-falco-20261114-221534-64fb`

## Precision (all issues labeled)

| Label | Issues | Share |
|---|---|---|
| Correct, on application workloads or cluster settings | 164 | 72.2% |
| Correct, but required by a platform component | 60 | 26.4% |
| Wrong (false positive) | 3 | 1.3% |
| **Precision** (correct / all) | 224 of 227 | 98.7% |

- FP `rbac-node-proxy` on Role/secret-reader (HIGH): a namespaced Role cannot grant the cluster-scoped nodes/proxy
- FP `rbac-sa-token-create` on ClusterRole/calico-node (HIGH): ignores resourceNames: limited to calico-cni-plugin
- FP `sec-configmap-credentials` on ConfigMap/kube-proxy (HIGH): kubeconfig.conf points at a token file, holds no secret

Critical and high only: 108 of 111 correct.

## Top-k: Goat scenarios reached in the first k rows

7 in-scope scenarios, 4 high-impact.

| Ordering | Rows | Top 5 | Top 10 | Top 20 | High-impact in top 10 |
|---|---|---|---|---|---|
| A. Flat findings, severity sort | 606 | 2 | 3 | 3 | 3 of 4 |
| B. Issues, severity sort | 227 | 3 | 3 | 3 | 3 of 4 |
| C. K8sMatrixWarden fix-first | 227 | 2 | 2 | 3 | 2 of 4 |
| C2. Fix-first, current allowlist | 210 | 2 | 3 | 3 | 3 of 4 |
| D. Attack path cuts | 4 | 3 | 3 | 3 | 3 of 4 |

First rank of each scenario:

| Scenario | Impact | A | B | C | C2 | D |
|---|---|---|---|---|---|---|
| S2 DIND exploitation | high | 4 | 4 | 3 | 3 | 3 |
| S3/S8 SSRF via NodePort entry | high | 63 | 45 | 44 | 36 | 2 |
| S4 Container escape to host | high | 7 | 5 | 4 | 4 | 4 |
| S16 RBAC least privilege | high | 2 | 2 | 12 | 9 | - |
| S12 Environment information | medium | 50 | 34 | 51 | 43 | - |
| S11 Namespace bypass | medium | 45 | 29 | 41 | 33 | - |
| S13 DoS memory/CPU | medium | 319 | 134 | 141 | 124 | - |

## Attack path cuts

| # | Routes broken | At | Change |
|---|---|---|---|
| 1 | 4 | ClusterRoleBinding/minikube-rbac | Remove or narrow binding 'minikube-rbac': kubectl delete clusterrolebinding minikube-rbac |
| 2 | 1 | Service/internal-proxy-info-app-service | Stop exposing it: set the Service to ClusterIP, or add loadBalancerSourceRanges / an authenticating gateway. |
| 3 | 1 | Deployment/health-check-deployment | Take away its host access (Sensitive hostPath mount, Privileged container, Docker socket mounted, Writable hos |
| 4 | 1 | Deployment/system-monitor-deployment | Take away its host access (Sensitive hostPath mount, Privileged container, Host PID namespace shared, Host IPC |
