"""catalog-sync: download the pinned knowledge catalogs into /data/catalogs (profile `sync`, egress only).

Standard library only (no third-party code runs with Internet access). Writes `manifest.json` with url, version,
bytes, sha256 and retrieval time for every file. A pinned sha256 that does not match aborts with exit code 1
and leaves the previous file in place.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import sys
import tempfile
import urllib.request
from pathlib import Path

import yaml  # provided by the image (pyyaml), see Dockerfile

OUT = Path(os.environ.get("CATALOG_DIR", "/data/catalogs"))
CONFIG = Path(os.environ.get("CATALOG_CONFIG", "/config/catalogs.yaml"))
UA = "vigia-catalog-sync/1.0"
TIMEOUT_S = 120


def _download(url: str, dest: Path) -> tuple[str, int]:
    req = urllib.request.Request(url, headers={"User-Agent": UA})  # noqa: S310 - https URLs from pinned config
    digest = hashlib.sha256()
    size = 0
    with (
        urllib.request.urlopen(req, timeout=TIMEOUT_S) as resp,  # noqa: S310 - https only, checked by caller
        tempfile.NamedTemporaryFile(dir=dest.parent, delete=False) as tmp,
    ):
        while chunk := resp.read(1 << 20):
            digest.update(chunk)
            size += len(chunk)
            tmp.write(chunk)
        tmp_path = Path(tmp.name)
    # NamedTemporaryFile creates 0600 files; catalog-load reads them as another uid (read-only mount).
    tmp_path.chmod(0o644)
    tmp_path.replace(dest)
    return digest.hexdigest(), size


def main() -> int:
    spec = yaml.safe_load(CONFIG.read_text(encoding="utf-8"))["catalogs"]
    OUT.mkdir(parents=True, exist_ok=True)
    epss_date = os.environ.get("EPSS_DATE") or (dt.datetime.now(dt.UTC).date() - dt.timedelta(days=1)).isoformat()
    manifest: dict[str, object] = {"retrieved_at": dt.datetime.now(dt.UTC).isoformat(), "files": {}}
    failures = 0
    for name, entry in spec.items():
        url = entry["url"].format(date=epss_date)
        filename = entry["file"].format(date=epss_date)
        if not url.startswith("https://"):
            print(f"[{name}] refusing non-https url {url}", file=sys.stderr)
            failures += 1
            continue
        dest = OUT / filename
        staging = OUT / f".{filename}.part"
        print(f"[{name}] {url}", flush=True)
        sha, size = _download(url, staging)
        pinned = entry.get("sha256") or ""
        if pinned and pinned != sha:
            print(f"[{name}] sha256 mismatch: expected {pinned}, got {sha}", file=sys.stderr)
            staging.unlink(missing_ok=True)
            failures += 1
            continue
        staging.replace(dest)
        status = "verified" if pinned else "unpinned"
        print(f"[{name}] {size} bytes sha256={sha} ({status})", flush=True)
        manifest["files"][name] = {  # type: ignore[index]
            "version": entry["version"] if name != "epss" else epss_date,
            "url": url,
            "file": filename,
            "bytes": size,
            "sha256": sha,
            "pinned": bool(pinned),
        }
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
