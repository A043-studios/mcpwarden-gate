"""SIEM integration — real-time audit log forwarding to Splunk HEC, Elasticsearch,
and a generic JSON webhook.

All forwarding is non-blocking (daemon thread per event, 5 s timeout) and
exceptions are silently swallowed so a misconfigured target never blocks the
gateway.

Credentials (tokens, API keys, secrets) are NEVER logged or included in
error output.

Usage::

    forwarders = build_forwarders(policy)   # empty list if nothing configured
    # on each audit event:
    for fwd in forwarders:
        fwd.forward(event_dict)
"""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
import urllib.request


class SiemForwarder:
    """Base class: forward an audit event to a remote SIEM target.

    ``forward()`` is non-blocking: it spawns a daemon thread and returns
    immediately.  All network I/O happens in that thread with a 5 s timeout.
    Any exception is swallowed.
    """

    def __init__(self) -> None:
        self.forwarded: int = 0   # count of successfully delivered events

    def forward(self, event: dict) -> None:
        """Enqueue *event* for delivery; returns immediately."""
        t = threading.Thread(target=self._send_safe, args=(event,), daemon=True)
        t.start()

    def _send_safe(self, event: dict) -> None:
        try:
            self._send(event)
            self.forwarded += 1          # GIL makes += effectively atomic in CPython
        except Exception:
            pass

    def _send(self, event: dict) -> None:   # pragma: no cover
        raise NotImplementedError


class SplunkHecForwarder(SiemForwarder):
    """Forward to Splunk HTTP Event Collector (HEC).

    Posts to ``<url>/services/collector/event`` with a Splunk token.
    """

    def __init__(
        self,
        url: str,
        token: str,
        index: str = "",
        source: str = "mcpwarden-gate",
        sourcetype: str = "_json",
    ) -> None:
        super().__init__()
        self.url = url
        self.token = token
        self.index = index
        self.source = source
        self.sourcetype = sourcetype

    def _send(self, event: dict) -> None:
        if not self.url:
            return
        payload: dict = {
            "event": event,
            "source": self.source,
            "sourcetype": self.sourcetype,
        }
        if self.index:
            payload["index"] = self.index
        if "ts" in event:
            payload["time"] = event["ts"]
        data = json.dumps(payload, ensure_ascii=False).encode()
        endpoint = self.url.rstrip("/") + "/services/collector/event"
        req = urllib.request.Request(
            endpoint,
            data=data,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Splunk {self.token}",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5):  # noqa: S310
            pass


class ElasticForwarder(SiemForwarder):
    """Forward to Elasticsearch via the ``_doc`` index API."""

    def __init__(
        self,
        url: str,
        index: str = "mcpwarden-gate",
        api_key: str = "",
    ) -> None:
        super().__init__()
        self.url = url
        self.index = index
        self.api_key = api_key

    def _send(self, event: dict) -> None:
        if not self.url:
            return
        data = json.dumps(event, ensure_ascii=False).encode()
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"ApiKey {self.api_key}"
        endpoint = f"{self.url.rstrip('/')}/{self.index}/_doc"
        req = urllib.request.Request(
            endpoint,
            data=data,
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5):  # noqa: S310
            pass


class WebhookForwarder(SiemForwarder):
    """Forward to a generic JSON webhook.

    When *secret* is set, adds an ``X-Mcpwarden-Signature: sha256=<hmac>``
    header computed over the JSON body.
    """

    def __init__(self, url: str, secret: str = "") -> None:
        super().__init__()
        self.url = url
        self.secret = secret

    def _send(self, event: dict) -> None:
        if not self.url:
            return
        data = json.dumps(event, ensure_ascii=False).encode()
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self.secret:
            sig = hmac.new(
                self.secret.encode(), data, hashlib.sha256
            ).hexdigest()
            headers["X-Mcpwarden-Signature"] = f"sha256={sig}"
        req = urllib.request.Request(
            self.url,
            data=data,
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5):  # noqa: S310
            pass


def build_forwarders(config) -> list[SiemForwarder]:
    """Return a list of configured SIEM forwarders from *config* (a ``Policy``).

    Returns an empty list when no SIEM targets are configured.
    Credentials are read but never logged.
    """
    forwarders: list[SiemForwarder] = []
    if getattr(config, "splunk_hec_url", ""):
        forwarders.append(
            SplunkHecForwarder(
                url=config.splunk_hec_url,
                token=config.splunk_hec_token,
                index=config.splunk_index,
            )
        )
    if getattr(config, "elastic_url", ""):
        forwarders.append(
            ElasticForwarder(
                url=config.elastic_url,
                index=config.elastic_index,
                api_key=config.elastic_api_key,
            )
        )
    if getattr(config, "siem_webhook_url", ""):
        forwarders.append(
            WebhookForwarder(
                url=config.siem_webhook_url,
                secret=config.siem_webhook_secret,
            )
        )
    return forwarders
