"""Zero-dependency Prometheus text exporter and optional OpenTelemetry GenAI/MCP tracing bridge."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any


def _escape_prom_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def render_prometheus_metrics(
    metrics: dict[str, Any],
    *,
    latency_buckets: dict[str, int] | None = None,
    latency_sum_ms: float = 0.0,
    latency_count: int = 0,
) -> str:
    """Render gateway metrics in standard Prometheus text exposition format (version 0.0.4)."""
    lines: list[str] = [
        "# HELP agent_ipi_guard_requests_total Total MCP JSON-RPC requests processed by the security gateway.",
        "# TYPE agent_ipi_guard_requests_total counter",
        f"agent_ipi_guard_requests_total {int(metrics.get('total_requests', 0))}",
        "# HELP agent_ipi_guard_tool_calls_total Total MCP tools/call invocations evaluated.",
        "# TYPE agent_ipi_guard_tool_calls_total counter",
        f'agent_ipi_guard_tool_calls_total{{outcome="allowed"}} {int(metrics.get("allowed_calls", 0))}',
        f'agent_ipi_guard_tool_calls_total{{outcome="blocked"}} {int(metrics.get("blocked_calls", 0))}',
        f'agent_ipi_guard_tool_calls_total{{outcome="audit_would_block"}} {int(metrics.get("audit_would_block_calls", 0))}',
        f'agent_ipi_guard_tool_calls_total{{outcome="approval_required"}} {int(metrics.get("approval_required_calls", 0))}',
        "# HELP agent_ipi_guard_active_sessions Current number of active isolated security sessions.",
        "# TYPE agent_ipi_guard_active_sessions gauge",
        f"agent_ipi_guard_active_sessions {int(metrics.get('active_sessions', 0))}",
        "# HELP agent_ipi_guard_evicted_sessions_total Total sessions evicted via TTL or LRU bounds.",
        "# TYPE agent_ipi_guard_evicted_sessions_total counter",
        f"agent_ipi_guard_evicted_sessions_total {int(metrics.get('evicted_sessions', 0))}",
        "# HELP agent_ipi_guard_supply_chain_quarantined_total Total MCP tools quarantined for poisoning or rug-pull.",
        "# TYPE agent_ipi_guard_supply_chain_quarantined_total counter",
        f"agent_ipi_guard_supply_chain_quarantined_total {int(metrics.get('supply_chain_quarantined', 0))}",
        "# HELP agent_ipi_guard_pending_approvals Current pending Human-in-the-Loop approval tickets.",
        "# TYPE agent_ipi_guard_pending_approvals gauge",
        f"agent_ipi_guard_pending_approvals {int(metrics.get('pending_approvals', 0))}",
        "# HELP agent_ipi_guard_uptime_seconds Gateway process uptime in seconds.",
        "# TYPE agent_ipi_guard_uptime_seconds gauge",
        f"agent_ipi_guard_uptime_seconds {float(metrics.get('uptime_sec', 0.0)):.3f}",
    ]

    by_layer = metrics.get("blocked_by_layer") or {}
    if isinstance(by_layer, dict) and by_layer:
        lines.append("# HELP agent_ipi_guard_blocks_by_layer_total Total tool calls blocked grouped by enforcing security layer.")
        lines.append("# TYPE agent_ipi_guard_blocks_by_layer_total counter")
        for layer, count in sorted(by_layer.items()):
            lines.append(f'agent_ipi_guard_blocks_by_layer_total{{layer="{_escape_prom_label(str(layer))}"}} {int(count)}')

    if latency_buckets:
        lines.append("# HELP agent_ipi_guard_rpc_latency_ms MCP RPC handling latency histogram in milliseconds.")
        lines.append("# TYPE agent_ipi_guard_rpc_latency_ms histogram")
        for le_key, cnt in latency_buckets.items():
            lines.append(f'agent_ipi_guard_rpc_latency_ms_bucket{{le="{_escape_prom_label(str(le_key))}"}} {int(cnt)}')
        lines.append(f"agent_ipi_guard_rpc_latency_ms_sum {latency_sum_ms:.3f}")
        lines.append(f"agent_ipi_guard_rpc_latency_ms_count {int(latency_count)}")

    return "\n".join(lines) + "\n"


class OtelGuardTracer:
    """
    Optional OpenTelemetry GenAI/MCP span emitter (`pip install 'agent-ipi-guard[otel]'`).
    Gracefully operates as a zero-overhead no-op when `opentelemetry` is not installed.
    """

    def __init__(self, service_name: str = "agent-ipi-guard", *, enabled: bool = True):
        self.service_name = service_name
        self._tracer: Any = None
        self.enabled = False
        if enabled:
            try:
                from opentelemetry import trace

                self._tracer = trace.get_tracer(service_name)
                self.enabled = True
            except ImportError:
                self.enabled = False

    @contextmanager
    def start_mcp_span(self, name: str, attributes: dict[str, Any] | None = None) -> Iterator[Any]:
        if not self.enabled or self._tracer is None:
            yield None
            return
        with self._tracer.start_as_current_span(name) as span:
            if attributes:
                for k, v in attributes.items():
                    if v is not None:
                        span.set_attribute(str(k), v if isinstance(v, (bool, int, float, str)) else str(v))
            yield span
