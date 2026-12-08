"""File storage: read, download, upload and archive."""

from __future__ import annotations

import os
import re
import subprocess

from fastapi import APIRouter, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse, PlainTextResponse

from app.config import STORAGE_DIR, UPLOAD_DIR

router = APIRouter()

SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def resolve_inside(base: str, name: str) -> str:
    root = os.path.realpath(base)
    full = os.path.realpath(os.path.join(root, name))
    if os.path.commonpath([root, full]) != root:
        raise HTTPException(status_code=400, detail="invalid path")
    return full


def init_storage() -> None:
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    for name, text in {"readme.txt": "store documents\n", "price-list.txt": "apple juice 1.99\n"}.items():
        with open(os.path.join(STORAGE_DIR, name), "w", encoding="utf-8") as fh:
            fh.write(text)


@router.get("/files/read", response_class=PlainTextResponse)
def read_file(name: str) -> str:
    path = resolve_inside(STORAGE_DIR, name)
    if not os.path.isfile(path):
        raise HTTPException(status_code=404, detail="not found")
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


@router.get("/files/download")
def download(path: str) -> FileResponse:
    full = resolve_inside(STORAGE_DIR, path)
    if not os.path.isfile(full):
        raise HTTPException(status_code=404, detail="not found")
    return FileResponse(full)


@router.post("/files/upload")
async def upload(file: UploadFile = File(...)) -> dict[str, str]:
    filename = os.path.basename(file.filename or "upload.bin")
    if not SAFE_NAME.match(filename):
        raise HTTPException(status_code=400, detail="invalid file name")
    destination = resolve_inside(UPLOAD_DIR, filename)
    with open(destination, "wb") as fh:
        fh.write(await file.read())
    return {"stored": destination}


@router.post("/files/archive")
def archive(name: str = Form(...)) -> dict[str, int]:
    if not SAFE_NAME.match(name):
        raise HTTPException(status_code=400, detail="invalid archive name")
    result = subprocess.run(["tar", "-czf", f"/tmp/{name}.tar.gz", "-C", STORAGE_DIR, "."], check=False)
    return {"status": result.returncode}
