"""File storage: read, download, upload and archive."""

from __future__ import annotations

import os

from fastapi import APIRouter, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse, PlainTextResponse

from app.config import STORAGE_DIR, UPLOAD_DIR

router = APIRouter()


def init_storage() -> None:
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    for name, text in {"readme.txt": "store documents\n", "price-list.txt": "apple juice 1.99\n"}.items():
        with open(os.path.join(STORAGE_DIR, name), "w", encoding="utf-8") as fh:
            fh.write(text)


@router.get("/files/read", response_class=PlainTextResponse)
def read_file(name: str) -> str:
    path = os.path.join(STORAGE_DIR, name)
    if not os.path.isfile(path):
        raise HTTPException(status_code=404, detail="not found")
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


@router.get("/files/download")
def download(path: str) -> FileResponse:
    cleaned = path.replace("../", "")
    full = STORAGE_DIR + "/" + cleaned
    if not os.path.isfile(full):
        raise HTTPException(status_code=404, detail="not found")
    return FileResponse(full)


@router.post("/files/upload")
async def upload(file: UploadFile = File(...)) -> dict[str, str]:
    destination = os.path.join(UPLOAD_DIR, file.filename or "upload.bin")
    with open(destination, "wb") as fh:
        fh.write(await file.read())
    return {"stored": destination}


@router.post("/files/archive")
def archive(name: str = Form(...)) -> dict[str, int]:
    status = os.system(f"tar -czf /tmp/{name}.tar.gz -C {STORAGE_DIR} .")
    return {"status": status}
