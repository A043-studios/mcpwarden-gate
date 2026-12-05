# Deploying mcpwarden on Kubernetes (Helm)

## Prerequisites

- `kubectl` configured for your cluster
- Helm 3.x (`helm version`)
- A `gateway.toml` policy file (copy from `gateway.toml.example` and edit)

## Quick start

### 1. Create the config

```sh
kubectl create configmap mcpwarden-config --from-file=gateway.toml
```

### 2. Install

```sh
helm install mcpwarden ./helm/mcpwarden
```

### 3. Access the dashboard

```sh
kubectl port-forward svc/mcpwarden-mcpwarden-ui 8421:8421
```

Open <http://localhost:8421>. The admin token is printed in the UI pod logs on
first startup:

```sh
kubectl logs -l app.kubernetes.io/component=ui
```

## Upgrade

```sh
helm upgrade mcpwarden ./helm/mcpwarden
```

After editing `gateway.toml`, recreate the ConfigMap and restart the pods:

```sh
kubectl create configmap mcpwarden-config --from-file=gateway.toml \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl rollout restart deployment/mcpwarden-mcpwarden-gate \
                              deployment/mcpwarden-mcpwarden-ui
```

## Uninstall

```sh
helm uninstall mcpwarden
# The PVC (audit log) is NOT deleted automatically — remove manually if desired:
kubectl delete pvc mcpwarden-mcpwarden-audit
```

## Notable values

| Value | Default | Description |
|---|---|---|
| `gate.configMapName` | `mcpwarden-config` | ConfigMap holding `gateway.toml` |
| `gate.configMountPath` | `/etc/mcpwarden/gateway.toml` | Mount path inside the gate container |
| `ui.enabled` | `true` | Deploy the dashboard |
| `ui.service.type` | `ClusterIP` | Kubernetes service type (`LoadBalancer`, `NodePort`) |
| `ui.ingress.enabled` | `false` | Create an Ingress resource |
| `ui.ingress.host` | `mcpwarden.example.com` | Hostname for the Ingress |
| `ui.ingress.tls` | `false` | Enable TLS on the Ingress |
| `persistence.enabled` | `true` | Create a PVC for audit.jsonl |
| `persistence.size` | `1Gi` | PVC size |
| `persistence.storageClass` | `""` | Storage class (empty = cluster default) |
| `replicaCount` | `1` | Replica count (keep at 1; gate is stateful) |
| `imagePullSecrets` | `[]` | Secrets for private registries |

### Ingress example

```sh
helm upgrade mcpwarden ./helm/mcpwarden \
  --set ui.ingress.enabled=true \
  --set ui.ingress.host=mcpwarden.mycompany.com \
  --set ui.ingress.tls=true \
  --set ui.ingress.tlsSecretName=mcpwarden-tls
```

## Architecture note: the gate is stdio-based

`mcpwarden-gate` communicates over standard input/output, not over a TCP
socket. It is **not** a network service and should not be exposed behind a
Service or Ingress.

For production use, run the gate as a **sidecar container** inside the AI
agent pod:

```yaml
# Excerpt from your agent Deployment
containers:
  - name: ai-agent
    # ...
  - name: mcpwarden-gate
    image: ghcr.io/a043-studios/mcpwarden-gate:0.1.0
    # The agent writes to gate's stdin and reads from its stdout via a named
    # pipe or the MCP stdio transport.
```

Alternatively, use `kubectl exec` for ad-hoc invocations:

```sh
kubectl exec -it deployment/mcpwarden-mcpwarden-gate -- \
  mcpwarden-gate run --policy /etc/mcpwarden/gateway.toml
```
