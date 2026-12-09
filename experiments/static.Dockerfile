# syntax=docker/dockerfile:1
FROM vigia-scanner:local AS rules
USER root
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*
ARG RULESET=8eb1ac1eaf0926a8b0434a68552f74edcda40db4
RUN git init /tmp/rules && cd /tmp/rules \
    && git fetch --depth 1 https://github.com/semgrep/semgrep-rules.git "$RULESET" \
    && git checkout -q FETCH_HEAD && test "$(git rev-parse HEAD)" = "$RULESET" \
    && test "$(cat /opt/semgrep-rules/COMMIT)" = "$RULESET" \
    && find c -type f ! -name '*.yaml' ! -name '*.yml' -delete \
    && find c -type f \( -name '*.test.yaml' -o -name '*.test.yml' \) -delete

FROM vigia-scanner:local
USER root
RUN pip install --no-cache-dir pyyaml==6.0.3
COPY --from=rules /tmp/rules/c /opt/semgrep-rules/c
# This non-root uid owns the precompiled plans in the pinned CodeQL archive.
USER 1001:1001
ENV HOME=/tmp

