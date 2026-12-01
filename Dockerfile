# syntax=docker/dockerfile:1
# PCI DSS compliance assistant MCP server over stdio.
# The image contains code only: no PCI SSC documents, no dataset, no embedding model. Mount the folder that
# pci-dss-mcp-build wrote (or data/processed in a clone) read-only at run time, and for audit_directory the project
# to scan. See README.md.

FROM python:3.11-slim AS build
COPY --from=ghcr.io/astral-sh/uv:0.12.19 /uv /bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never UV_PROJECT_ENVIRONMENT=/opt/venv
WORKDIR /src
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-install-project --no-editable
COPY README.md LICENSE NOTICE ./
COPY src ./src
RUN uv sync --locked --no-editable

FROM python:3.11-slim
RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin appuser \
    && mkdir -p /app/data/processed /workspace
COPY --from=build /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PCI_DSS_DATA_PATH=/app/data/processed/pci_dss_v4_0_1.json
WORKDIR /app
# Non-root, as PCI DSS 2.2 expects of our own image.
USER appuser
ENTRYPOINT ["pci-dss-mcp"]
