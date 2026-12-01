# Stage 1: Build React + TypeScript Control Plane UI
FROM node:22-slim AS frontend-builder
WORKDIR /app/frontend
RUN corepack enable && corepack prepare pnpm@12.21.0 --activate
COPY frontend/package.json frontend/pnpm-lock.yaml frontend/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY frontend/ ./
RUN pnpm build

# Stage 2: Production Python Runtime (MCP Gateway + Unified Control Plane)
FROM python:3.12-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    IPI_GUARD_HOME=/app

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY src/ ./src/
COPY --from=frontend-builder /app/src/agent_ipi_guard/server/static ./src/agent_ipi_guard/server/static
COPY config/ ./config/
COPY datasets/ ./datasets/
COPY models/l3_neural_intent_v1.npz ./models/l3_neural_intent_v1.npz
COPY samples/ ./samples/

RUN pip install --no-cache-dir ".[all]" \
    && useradd --create-home --shell /bin/bash ipiguard \
    && mkdir -p /app/logs /app/eval_results \
    && chown -R ipiguard:ipiguard /app

USER ipiguard
EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/health', timeout=3)"

ENTRYPOINT ["ipi-guard"]
CMD ["ui", "--host", "0.0.0.0", "--port", "8765", "--no-open", "--siem-log", "/app/logs/siem_audit.jsonl"]
