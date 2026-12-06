# Kubernetes deployment

mcpwarden-gate supports two deployment patterns in Kubernetes: **standalone** and **sidecar**.
Choose based on your latency requirements and cluster topology.

---

## Standalone deployment

The gateway runs as its own pod (or Deployment). MCP clients in other pods connect to it over the ClusterIP service.

**When to use:** multiple agent pods sharing a single gateway, or when you want to manage the gateway lifecycle independently.

```
agent-pod ──HTTP──▶ mcpwarden-gate-svc:4433 ──▶ MCP servers
```

### Install

```bash
helm install mcpwarden-gate ./helm/mcpwarden-gate \
  --namespace mcpwarden \
  --create-namespace
```

### Upgrade

```bash
helm upgrade mcpwarden-gate ./helm/mcpwarden-gate \
  --namespace mcpwarden \
  --set gateway.logLevel=debug
```

### Port-forward for local access

```bash
# Gateway API
kubectl port-forward -n mcpwarden svc/mcpwarden-gate-mcpwarden-gate 4433:4433

# Dashboard (if ui.enabled=true)
kubectl port-forward -n mcpwarden svc/mcpwarden-gate-mcpwarden-gate 4434:4434
```

---

## Sidecar deployment

mcpwarden-gate runs as a sidecar container inside the agent pod. The agent and the gateway share `localhost`, eliminating network hops and removing the need for a ClusterIP service.

**When to use:** latency-sensitive agents, or when you want per-pod policy isolation.

```
┌─────────────────────────────────────────────┐
│  agent-pod                                  │
│                                             │
│  agent-container ──localhost:4433──▶        │
│                        mcpwarden-gate       │
│                        mcpwarden-ui         │
└─────────────────────────────────────────────┘
```

### Minimal sidecar Pod spec

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: my-agent
  namespace: default
spec:
  containers:
    # Your AI agent
    - name: agent
      image: my-org/my-agent:latest
      env:
        - name: MCP_GATEWAY_URL
          value: "http://localhost:4433"

    # mcpwarden-gate sidecar
    - name: mcpwarden-gate
      image: ghcr.io/a043-studios/mcpwarden-gate:1.1.1
      ports:
        - name: gateway
          containerPort: 4433
      livenessProbe:
        httpGet:
          path: /health
          port: 4433
        initialDelaySeconds: 10
        periodSeconds: 30
      readinessProbe:
        httpGet:
          path: /health
          port: 4433
        initialDelaySeconds: 5
        periodSeconds: 10
      volumeMounts:
        - name: gateway-config
          mountPath: /etc/mcpwarden/gateway.toml
          subPath: gateway.toml
          readOnly: true
        - name: audit-data
          mountPath: /data
      resources:
        requests:
          cpu: 100m
          memory: 128Mi
        limits:
          cpu: 500m
          memory: 256Mi

    # mcpwarden-ui sidecar (optional — dashboard)
    - name: mcpwarden-ui
      image: ghcr.io/a043-studios/mcpwarden-gate-ui:1.1.1
      ports:
        - name: ui
          containerPort: 4434
      livenessProbe:
        httpGet:
          path: /health
          port: 4434
        initialDelaySeconds: 10
        periodSeconds: 30
      readinessProbe:
        httpGet:
          path: /health
          port: 4434
        initialDelaySeconds: 5
        periodSeconds: 10
      volumeMounts:
        - name: gateway-config
          mountPath: /etc/mcpwarden/gateway.toml
          subPath: gateway.toml
          readOnly: true
        - name: audit-data
          mountPath: /data

  volumes:
    - name: gateway-config
      configMap:
        name: my-agent-gateway-config
    - name: audit-data
      emptyDir: {}
```

Create the ConfigMap from your `gateway.toml`:

```bash
kubectl create configmap my-agent-gateway-config \
  --from-file=gateway.toml=./gateway.toml \
  --namespace default
```

---

## Configuration reference

| Value | Default | Description |
|---|---|---|
| `replicaCount` | `1` | Number of replicas (keep at 1 — audit log is single-writer) |
| `image.repository` | `ghcr.io/a043-studios/mcpwarden-gate` | Container image |
| `image.tag` | `""` (uses `appVersion`) | Image tag override |
| `service.port` | `4433` | Gateway API port |
| `ui.enabled` | `true` | Deploy the dashboard sidecar |
| `ui.port` | `4434` | Dashboard port |
| `gateway.logLevel` | `info` | Log verbosity (`debug`, `info`, `warn`, `error`) |
| `gateway.auditLog` | `/data/audit.jsonl` | Audit log path inside the container |
| `gateway.piiDetectionEnabled` | `true` | Scan tool arguments for PII |
| `gateway.piiAction` | `log` | PII action: `log` or `block` |
| `gateway.costTrackingEnabled` | `true` | Track token usage and estimated cost |
| `persistence.enabled` | `true` | Create a PVC for the audit log |
| `persistence.size` | `1Gi` | PVC size |
| `persistence.storageClass` | `""` | StorageClass (empty = cluster default) |

---

## Checking logs

```bash
# Gateway decisions
kubectl logs -n <namespace> <pod-name> -c mcpwarden-gate

# Dashboard
kubectl logs -n <namespace> <pod-name> -c mcpwarden-ui

# Follow audit log
kubectl exec -n <namespace> <pod-name> -c mcpwarden-gate -- tail -f /data/audit.jsonl
```
