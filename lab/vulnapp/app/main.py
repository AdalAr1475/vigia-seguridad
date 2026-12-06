"""vulnapp — intentionally vulnerable lab service (isolated network lab_target only).

F1: skeleton with health check and JSON request logging. F2 adds the 30 seeded vulnerabilities in 8 CWE
(and their fixed counterparts, tag `fixed`).
"""

from __future__ import annotations

import json
import logging
import sys
import time

from fastapi import FastAPI, Request, Response

logging.basicConfig(level=logging.INFO, stream=sys.stdout, format="%(message)s")
log = logging.getLogger("vulnapp")

app = FastAPI(title="vulnapp", docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def access_log(request: Request, call_next):  # type: ignore[no-untyped-def]
    started = time.time()
    response: Response = await call_next(request)
    log.info(
        json.dumps(
            {
                "ts": started,
                "app": "vulnapp",
                "c-ip": request.headers.get("x-real-ip", request.client.host if request.client else ""),
                "request_id": request.headers.get("x-request-id", ""),
                "cs-method": request.method,
                "cs-uri-stem": request.url.path,
                "cs-uri-query": request.url.query,
                "sc-status": response.status_code,
                "cs-user-agent": request.headers.get("user-agent", ""),
            }
        )
    )
    return response


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}
