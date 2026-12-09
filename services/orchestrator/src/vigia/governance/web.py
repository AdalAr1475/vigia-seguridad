"""Local analyst console; all decisions are submitted explicitly by authenticated POST."""

import hashlib
import html
import json
import secrets
from pathlib import Path
from typing import Annotated
from urllib.parse import parse_qs
from uuid import UUID

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from starlette.concurrency import run_in_threadpool

from vigia.broker.__main__ import _db
from vigia.governance.audit import canonical, sign
from vigia.governance.console import review
from vigia.governance.policy import proposal

auth = HTTPBasic()


def password() -> str:
    return hashlib.sha256(bytes.fromhex(sign("approval", b"vigia-console-local-password-v1"))).hexdigest()


def operator(credentials: Annotated[HTTPBasicCredentials, Depends(auth)]) -> str:
    if not (
        secrets.compare_digest(credentials.username, "analyst")
        and secrets.compare_digest(credentials.password, password())
    ):
        raise HTTPException(401, "Credenciales incorrectas", headers={"WWW-Authenticate": "Basic"})
    return "analyst"


app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, dependencies=[Depends(operator)])


@app.get("/htmx.js")
def htmx() -> FileResponse:
    return FileResponse(Path(__file__).parent / "static" / "htmx-2.0.4.min.js", media_type="text/javascript")


def page(title: str, body: str) -> HTMLResponse:
    return HTMLResponse(
        "<!doctype html><html lang=es><meta charset=utf-8><title>"
        + title
        + '</title><script defer src="/htmx.js"></script><main><h1>'
        + title
        + "</h1>"
        + body
        + "</main></html>",
        headers={
            "Cache-Control": "no-store",
            "X-Frame-Options": "DENY",
            "Content-Security-Policy": (
                "default-src 'none'; script-src 'self'; connect-src 'self'; "
                "form-action 'self'; frame-ancestors 'none'"
            ),
        },
    )


@app.get("/")
def index() -> HTMLResponse:
    with _db() as conn:
        rows = conn.execute(
            "SELECT id,playbook_id,status FROM actions WHERE status IN "
            "('pending_human','approved','executed') ORDER BY created_at"
        ).fetchall()
    return page(
        "Acciones",
        '<ul hx-get="/" hx-trigger="every 15s" hx-select="ul" hx-swap="outerHTML">'
        + "".join(f'<li><a href="/actions/{i}">{html.escape(pb)}</a> {html.escape(st)}</li>' for i, pb, st in rows)
        + "</ul>",
    )


@app.get("/actions/{action_id}")
def show(action_id: UUID) -> HTMLResponse:
    with _db() as conn:
        try:
            snapshot, status = proposal(conn, action_id)
        except ValueError as exc:
            raise HTTPException(404, "Acción desconocida") from exc
        evidence = conn.execute(
            """SELECT e.id,left(e.content,4096) FROM incident_alerts ia JOIN alerts a
            ON a.id=ia.alert_id JOIN evidence e ON e.id=a.raw_evidence_id
            WHERE ia.incident_id=%s ORDER BY a.ts DESC LIMIT 20""",
            (snapshot["incident_id"],),
        ).fetchall()
    preview = hashlib.sha256(canonical(snapshot)).hexdigest()
    token = sign("approval", canonical(["form", preview, status]))
    ops = ["reject"] if status == "pending_human" else []
    if snapshot["playbook_id"] == "pb-pause-container":
        if status == "pending_human":
            ops.append("pause")
        elif status == "executed":
            ops.append("unpause")
    form = (
        f'<form method="post"><input type=hidden name=preview value="{preview}">'
        f'<input type=hidden name=token value="{token}"><input type=hidden name=status value="{status}">'
        "<label>Justificación <input required maxlength=1024 name=reason></label>"
        + "".join(
            f'<button name=operation value="{op}">{label}</button>'
            for op, label in [("pause", "Aprobar pausa"), ("unpause", "Reanudar"), ("reject", "Rechazar")]
            if op in ops
        )
        + "</form>"
    )
    return page(
        "Revisión de acción",
        "<pre>"
        + html.escape(json.dumps(snapshot, indent=2))
        + "</pre><p>"
        + html.escape(status)
        + "</p>"
        + "".join(
            "<details><summary>" + html.escape(i) + "</summary><pre>" + html.escape(content) + "</pre></details>"
            for i, content in evidence
        )
        + (form if ops else ""),
    )


@app.post("/actions/{action_id}")
async def submit(action_id: UUID, request: Request) -> RedirectResponse:
    if request.headers.get("content-type", "").split(";")[0] != "application/x-www-form-urlencoded":
        raise HTTPException(415)
    if int(request.headers.get("content-length") or 0) not in range(1, 8193):
        raise HTTPException(413)
    data = parse_qs((await request.body()).decode(), max_num_fields=5)
    try:
        preview, status, token, operation, reason = (
            data[k][0] for k in ("preview", "status", "token", "operation", "reason")
        )
        if not secrets.compare_digest(token, sign("approval", canonical(["form", preview, status]))):
            raise HTTPException(403)
        if operation not in {"pause", "unpause", "reject"} or len(reason) > 1024:
            raise HTTPException(400)
        await run_in_threadpool(review, action_id, operation, "analyst", reason, preview)
    except (KeyError, ValueError) as exc:
        raise HTTPException(409, "Actualice la acción y revise la decisión") from exc
    return RedirectResponse(f"/actions/{action_id}", status_code=303)
