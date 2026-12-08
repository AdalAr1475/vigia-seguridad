# vulnapp — intentionally vulnerable lab target. Runs only on the internal network lab_target.
# VARIANT=app (30 seeded vulnerabilities, default) | fixed (paired corrected version, D3). See ground_truth.yaml.
FROM python:3.12.16-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
ARG VARIANT=app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 VULNAPP_DB=/srv/data/store.db VULNAPP_STORAGE=/srv/data/files
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY ${VARIANT} ./app
RUN useradd --system --uid 10010 vulnapp && mkdir -p /srv/data/files && chown -R vulnapp /srv/data
USER vulnapp
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=3s --retries=10 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)"
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
