# VIGÍA scanner: Semgrep CE, CodeQL CLI, Syft and Grype behind a small internal HTTP API (network `tools` only).
# Every tool is pinned by version and verified by SHA-256 (or by git commit for the Semgrep rules). Nothing is downloaded
# at run time: rules, query packs and the Grype database are local (the DB comes from `make sync-grype-db`, D-014 style).
FROM python:3.12.16-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS fetch
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl git zstd \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /fetch

ARG CODEQL_VERSION=2.27.6
ARG CODEQL_SHA256=ebdb5704296af9751b378a03b24fe1f7ede5727455905bb64a9a82939beb1b4b
RUN curl -fsSL -o codeql.tar.zst \
      "https://github.com/github/codeql-action/releases/download/codeql-bundle-v${CODEQL_VERSION}/codeql-bundle-linux64.tar.zst" \
 && echo "${CODEQL_SHA256}  codeql.tar.zst" | sha256sum -c - \
 && mkdir -p /opt && tar --zstd -xf codeql.tar.zst -C /opt && rm codeql.tar.zst

ARG SYFT_VERSION=1.57.2
ARG SYFT_SHA256=ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b
RUN curl -fsSL -o syft.tgz \
      "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_linux_amd64.tar.gz" \
 && echo "${SYFT_SHA256}  syft.tgz" | sha256sum -c - \
 && tar -xzf syft.tgz syft && install -m 0755 syft /usr/local/bin/syft && rm -f syft syft.tgz

ARG GRYPE_VERSION=0.122.1
ARG GRYPE_SHA256=f1ba7e2917ee1395618de20a98da0aa7c0fb1788927797651047c50502a37538
RUN curl -fsSL -o grype.tgz \
      "https://github.com/anchore/grype/releases/download/v${GRYPE_VERSION}/grype_${GRYPE_VERSION}_linux_amd64.tar.gz" \
 && echo "${GRYPE_SHA256}  grype.tgz" | sha256sum -c - \
 && tar -xzf grype.tgz grype && install -m 0755 grype /usr/local/bin/grype && rm -f grype grype.tgz

# Semgrep community rules (Semgrep Rules License v1.0: research/internal use; not redistributed in this repo).
ARG SEMGREP_RULES_COMMIT=8eb1ac1eaf0926a8b0434a68552f74edcda40db4
RUN git init -q semgrep-rules && cd semgrep-rules \
 && git fetch -q --depth 1 https://github.com/semgrep/semgrep-rules.git "${SEMGREP_RULES_COMMIT}" \
 && git checkout -q FETCH_HEAD && test "$(git rev-parse HEAD)" = "${SEMGREP_RULES_COMMIT}" \
 && mkdir -p /opt/semgrep-rules \
 && cp -r python javascript typescript php generic LICENSE /opt/semgrep-rules/ \
 && echo "${SEMGREP_RULES_COMMIT}" > /opt/semgrep-rules/COMMIT \
 # keep only rule files: the repository stores test targets next to the rules
 && find /opt/semgrep-rules -type f ! -name '*.yaml' ! -name '*.yml' ! -name LICENSE ! -name COMMIT -delete \
 && find /opt/semgrep-rules -type f \( -name '*.test.yaml' -o -name '*.test.yml' \) -delete

FROM python:3.12.16-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
ARG SEMGREP_VERSION=1.188.0
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    SEMGREP_SEND_METRICS=off SEMGREP_ENABLE_VERSION_CHECK=0 \
    SYFT_CHECK_FOR_APP_UPDATE=false GRYPE_CHECK_FOR_APP_UPDATE=false \
    GRYPE_DB_AUTO_UPDATE=false GRYPE_DB_VALIDATE_AGE=false GRYPE_DB_CACHE_DIR=/grype-db \
    PATH="/opt/codeql:$PATH" HOME=/work
RUN pip install --no-cache-dir "semgrep==${SEMGREP_VERSION}"
COPY --from=fetch /opt/codeql /opt/codeql
COPY --from=fetch /opt/semgrep-rules /opt/semgrep-rules
COPY --from=fetch /usr/local/bin/syft /usr/local/bin/grype /usr/local/bin/
COPY scanner_api.py /app/scanner_api.py
RUN useradd --system --uid 10030 --create-home --home-dir /work scanner && mkdir -p /grype-db && chown scanner /grype-db
USER scanner
WORKDIR /work
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=3s --retries=12 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=2)"
CMD ["python", "/app/scanner_api.py"]
