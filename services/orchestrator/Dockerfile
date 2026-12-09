# VIGÍA orchestrator image. Build context: repository root.
# Targets: runtime (no dev deps) | test (adds pytest/ruff/mypy, used by the `testrunner` service).
FROM ghcr.io/astral-sh/uv:0.13.13@sha256:b22461f453ec935bce4a4c3f81f6a0b108868936a28d19ba268187a561bb27af AS uv

FROM python:3.12.16-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS base
COPY --from=uv /uv /uvx /bin/
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PROJECT_ENVIRONMENT=/opt/venv \
    UV_PYTHON_DOWNLOADS=never \
    PATH="/opt/venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
WORKDIR /app
RUN groupadd --system --gid 10001 vigia && useradd --system --uid 10001 --gid vigia --no-create-home vigia

FROM base AS runtime
COPY pyproject.toml uv.lock .python-version ./
COPY services/orchestrator/pyproject.toml services/orchestrator/pyproject.toml
RUN uv sync --frozen --no-dev --no-install-workspace
COPY services/orchestrator/src services/orchestrator/src
COPY config config
COPY db db
RUN uv sync --frozen --no-dev
USER vigia

FROM base AS test
COPY pyproject.toml uv.lock .python-version ./
COPY services/orchestrator/pyproject.toml services/orchestrator/pyproject.toml
RUN uv sync --frozen --no-install-workspace
COPY services/orchestrator/src services/orchestrator/src
COPY config config
COPY db db
COPY tests tests
COPY experiments experiments
COPY docker-compose.yml docker-compose.yml
RUN uv sync --frozen
ENV VIGIA_IN_STACK=1
USER vigia
CMD ["pytest", "-p", "no:cacheprovider"]
