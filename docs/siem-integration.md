# SIEM Integration

mcpwarden-gate can forward every audit log event in real time to Splunk HEC,
Elasticsearch, or any generic JSON webhook.  Forwarding is **opt-in**, always
runs in a background daemon thread, and uses a 5-second timeout.  Network
errors are silently swallowed — a misconfigured or unreachable SIEM target
never blocks the gateway or loses a local audit row.

---

## Configuration

Add any or all of the following keys to `[gateway]` in `gateway.toml`:

```toml
# Splunk HEC
splunk_hec_url   = "https://splunk.yourcompany.example:8088"
splunk_hec_token = "YOUR-HEC-TOKEN"
splunk_index     = "mcpwarden"          # optional; omit to use the default index

# Elasticsearch
elastic_url      = "https://elastic.yourcompany.example:9200"
elastic_index    = "mcpwarden-gate"     # default: "mcpwarden-gate"
elastic_api_key  = "YOUR-API-KEY"       # optional; omit for open clusters

# Generic JSON webhook
siem_webhook_url    = "https://your-siem.example/ingest"
siem_webhook_secret = "your-hmac-secret"   # optional; enables HMAC signature
```

All fields default to `""` (disabled).  Any combination can be active at once.

---

## Event schema

Each forwarded event is the audit record dict produced by the gateway,
augmented with:

| Field        | Type    | Description                                   |
|--------------|---------|-----------------------------------------------|
| `event`      | string  | Event kind, e.g. `call_allowed`, `session_start` |
| `ts`         | float   | Unix timestamp (seconds, three decimal places) |
| `session_id` | string  | 16-character hex session identifier           |

Additional fields depend on the event kind (see `docs/SPEC-report.md`).

Example:

```json
{
  "event": "call_allowed",
  "ts": 1700000000.123,
  "session_id": "a1b2c3d4e5f60718",
  "tool": "filesystem.read_file",
  "profile": "default",
  "labels": ["D"],
  "labels_before": ["D"]
}
```

---

## Splunk HEC setup

1. In Splunk Web, go to **Settings → Data Inputs → HTTP Event Collector**.
2. Create a new token; note the token value.
3. Set `splunk_hec_url` to your Splunk instance's HEC endpoint
   (e.g. `https://splunk.yourcompany.example:8088`).
4. Set `splunk_hec_token` to the token value.
5. Optionally set `splunk_index` to route events to a specific index.

The gateway posts to `<splunk_hec_url>/services/collector/event` with the
`Authorization: Splunk <token>` header.  The HEC payload wraps the audit
event under the `event` key and sets `sourcetype = _json`.

---

## Elasticsearch ingest pipeline

1. Create an index (or use the default `mcpwarden-gate`):
   ```
   PUT /mcpwarden-gate
   ```
2. Optionally create an API key with write permissions:
   ```
   POST /_security/api_key
   { "name": "mcpwarden-gate-ingest", "role_descriptors": {
       "ingest": { "indices": [{"names": ["mcpwarden-gate"], "privileges": ["write","create_index"]}] }
   }}
   ```
3. Set `elastic_url` to your Elasticsearch endpoint and `elastic_api_key` to
   the encoded API key value.

Events are posted to `<elastic_url>/<elastic_index>/_doc` as JSON.

---

## Generic webhook

The webhook receives a `POST` request with:
- `Content-Type: application/json`
- Body: the raw audit event JSON (UTF-8)
- If `siem_webhook_secret` is set: `X-Mcpwarden-Signature: sha256=<hmac>`
  where `<hmac>` is `HMAC-SHA256(key=secret, msg=body)` in hex.

Verify the signature on the receiving end:

```python
import hashlib, hmac

def verify(body: bytes, secret: str, header: str) -> bool:
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, header)
```

---

## Dashboard

The **SIEM** page in the mcpwarden-ui dashboard (`#/siem`) shows the
configuration status of each target (Configured / Not configured) and a
copy-ready `gateway.toml` snippet for each one.

---

## Security notes

- Credential values (`splunk_hec_token`, `elastic_api_key`,
  `siem_webhook_secret`) are **never** logged or included in error output.
- TLS certificate verification uses the system trust store.  For custom CA
  certificates, configure them at the OS level (not in `gateway.toml`).
- The 5-second per-event timeout prevents slow SIEM targets from accumulating
  threads under load.
