# catalog-sync: only stdlib + PyYAML run with Internet access (profile sync, network egress).
FROM python:3.12.16-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
RUN pip install --no-cache-dir pyyaml==6.0.4 \
 && groupadd --system --gid 10030 catalog && useradd --system --uid 10030 --gid catalog --no-create-home catalog
COPY sync.py /app/sync.py
USER catalog
ENTRYPOINT ["python", "/app/sync.py"]
