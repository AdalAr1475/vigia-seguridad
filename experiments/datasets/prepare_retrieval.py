"""Export dated CVEfixes retrieval metadata; the large source files remain in the local cache."""

import hashlib
import json
from datetime import date
from pathlib import Path

import duckdb

CACHE = Path(__file__).resolve().parent / "cache"
REVISION = "d4f5c4ea65329d9ccbb8a3b3149e5d06eda5edb2"
SHARDS = (
    "2e25e84e85e1560d41acacbfc7eb359349f5417bc9bf31318cdf0c4aafccb7d1",
    "3a4251f39955f95c232b4aea98daa59bbe0c7b5e27c9189c1b09f64b960a35d7",
    "55488d569ac978ea077be643233355f43458d636d04ad3ae1cb973895b02a3ac",
)
CUTOFF = date(2020, 1, 1)


def prepare():
    files = sorted((CACHE / "cvefixes").glob("*.parquet"))
    for path, checksum in zip(files, SHARDS, strict=True):
        with path.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != checksum:
                raise ValueError(f"checksum mismatch: {path.name}")
    corpus, dates = {}, {}
    for cve, commit, repo, published, fixed, desc, message in (
        duckdb.read_parquet(files)
        .project("cve_id,hash,repo_url,published_date,commit_date,cve_description,commit_message")
        .fetchall()
    ):
        if not fixed or not published:
            continue
        fixed_day = date.fromisoformat(fixed[:10])
        dates[commit] = fixed_day.isoformat()
        if max(date.fromisoformat(published[:10]), fixed_day) >= CUTOFF or not desc or not message:
            continue
        corpus[cve, commit] = {
            "cve": cve,
            "commit": commit,
            "repo": repo,
            "published": published[:10],
            "fixed": fixed[:10],
            "text": message.strip()[:650],
        }
    result = {
        "revision": REVISION,
        "cutoff": CUTOFF.isoformat(),
        "shards": SHARDS,
        "docs": [corpus[k] for k in sorted(corpus)],
        "dates": dates,
    }
    (CACHE / "retrieval.json").write_text(json.dumps(result, sort_keys=True), encoding="utf-8")
    print(f"{len(corpus)} historical fixes, {len(dates)} dated commits")


if __name__ == "__main__":
    prepare()
