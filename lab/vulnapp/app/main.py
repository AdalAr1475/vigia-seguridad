"""vulnapp — intentionally vulnerable lab service (isolated network lab_target only).

Small internal "store" API used as the D3 target. Its ground truth lives outside the code
(lab/vulnapp/ground_truth.yaml) so that neither the scanners nor the adjudicator can read it.
"""

from __future__ import annotations

import json
import logging
import sys
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response

from app import comments, data, db, files, integrations, net, orders, pages, products, reports, session, users

logging.basicConfig(level=logging.INFO, stream=sys.stdout, format="%(message)s")
log = logging.getLogger("vulnapp")



@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    db.init_db()
    files.init_storage()
    yield


app = FastAPI(title="vulnapp", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)

for module in (users, products, orders, pages, comments, files, reports, net, integrations, data, session):
    app.include_router(module.router)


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
