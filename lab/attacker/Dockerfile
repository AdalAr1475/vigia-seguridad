# Attack emulator. Lives only on lab_edge (internal) and may only target the gateway (D-012, INV-9).
FROM python:3.12.16-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN apt-get update \
 && apt-get install -y --no-install-recommends curl \
 && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir httpx==0.29.0
WORKDIR /attacker
COPY scripts ./scripts
RUN useradd --system --uid 10020 attacker
USER attacker
CMD ["sleep", "infinity"]
