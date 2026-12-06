"""Optional OpenTelemetry instrumentation for mcpwarden-gate.

Import is guarded: if opentelemetry is not installed, all calls are no-ops.
"""
from __future__ import annotations
import time
from typing import TYPE_CHECKING

try:
    from opentelemetry import trace, metrics
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor
    from opentelemetry.sdk.metrics import MeterProvider
    from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    from opentelemetry.exporter.otlp.proto.http.metric_exporter import OTLPMetricExporter
    from opentelemetry.sdk.resources import Resource
    _OTEL_AVAILABLE = True
except ImportError:
    _OTEL_AVAILABLE = False

_initialized = False
_tracer = None
_calls_counter = None
_blocks_counter = None
_sessions_updown = None


def setup(endpoint: str, service_name: str) -> bool:
    """Initialize OTEL providers. Returns True on success, False if unavailable."""
    global _initialized, _tracer, _calls_counter, _blocks_counter, _sessions_updown
    if not _OTEL_AVAILABLE or not endpoint:
        return False
    try:
        resource = Resource.create({"service.name": service_name or "mcpwarden-gate"})

        tracer_provider = TracerProvider(resource=resource)
        span_exporter = OTLPSpanExporter(endpoint=f"{endpoint.rstrip('/')}/v1/traces")
        tracer_provider.add_span_processor(BatchSpanProcessor(span_exporter))
        trace.set_tracer_provider(tracer_provider)

        metric_exporter = OTLPMetricExporter(endpoint=f"{endpoint.rstrip('/')}/v1/metrics")
        reader = PeriodicExportingMetricReader(metric_exporter)
        meter_provider = MeterProvider(resource=resource, metric_readers=[reader])
        metrics.set_meter_provider(meter_provider)

        _tracer = trace.get_tracer("mcpwarden-gate")
        meter = metrics.get_meter("mcpwarden-gate")
        _calls_counter = meter.create_counter("mcpwarden.calls.total")
        _blocks_counter = meter.create_counter("mcpwarden.blocks.total")
        _sessions_updown = meter.create_up_down_counter("mcpwarden.sessions.active")
        _initialized = True
        return True
    except Exception:
        return False


def record_call(
    tool: str,
    session: str,
    decision: str,
    control: str | None,
    latency_ms: float,
) -> None:
    """Create a span and increment call/block counters."""
    if not _initialized:
        return
    try:
        with _tracer.start_as_current_span("mcpwarden.tool_call") as span:
            span.set_attribute("mcpwarden.tool", tool)
            span.set_attribute("mcpwarden.session", session)
            span.set_attribute("mcpwarden.decision", decision)
            if control:
                span.set_attribute("mcpwarden.control", control)
            span.set_attribute("mcpwarden.latency_ms", latency_ms)
        _calls_counter.add(1, {"decision": decision, "tool": tool})
        if decision == "blocked" and control:
            _blocks_counter.add(1, {"control": control})
    except Exception:
        pass


def record_session_start(session: str) -> None:
    """Increment active sessions gauge."""
    if not _initialized:
        return
    try:
        _sessions_updown.add(1, {"session": session})
    except Exception:
        pass


def record_session_end(session: str) -> None:
    """Decrement active sessions gauge."""
    if not _initialized:
        return
    try:
        _sessions_updown.add(-1, {"session": session})
    except Exception:
        pass
