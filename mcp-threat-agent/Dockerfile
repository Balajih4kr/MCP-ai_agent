# ────────────────────────────────────────────────────────────────────────────
# Dockerfile – MCP Threat Detection Agent
# Multi-stage: builder + slim runtime image
# ────────────────────────────────────────────────────────────────────────────

# Stage 1 – dependency builder
FROM python:3.11-slim AS builder

WORKDIR /build
COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

# Stage 2 – runtime
FROM python:3.11-slim

LABEL maintainer="security-team@example.com"
LABEL description="MCP Context-Aware Threat Detection Agent"
LABEL version="1.0.0"

# System packages needed at runtime
RUN apt-get update && apt-get install -y --no-install-recommends \
    iptables \
    iproute2 \
    procps \
    && rm -rf /var/lib/apt/lists/*

# Non-root user (agent requires CAP_NET_ADMIN for iptables only)
RUN groupadd --gid 1001 mcpagent \
 && useradd  --uid 1001 --gid 1001 --no-create-home mcpagent

# Copy installed Python packages
COPY --from=builder /install /usr/local

# App code
WORKDIR /app
COPY . .

# Runtime dirs
RUN mkdir -p /var/lib/mcp-agent /var/log \
 && chown -R mcpagent:mcpagent /app /var/lib/mcp-agent

# Required capability for iptables
# (set on host via docker run --cap-add=NET_ADMIN)

USER mcpagent

EXPOSE 8000 8080

HEALTHCHECK --interval=30s --timeout=10s --start-period=15s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/api/v1/health')" || exit 1

CMD ["python", "main.py"]
