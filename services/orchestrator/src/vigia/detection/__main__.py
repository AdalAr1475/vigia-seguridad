"""`python -m vigia.detection --asset <name>` â€” run the detection pipeline for one inventory asset (`make scan`).

Runs as the restricted DB role (vigia_app), reaches the LLM on `core` and the scanner/ZAP APIs on `tools`. It has no
actuation credentials and no lab network. Exit codes: 0 completed, 1 failed, 2 bad arguments.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
from pathlib import Path

import psycopg
import structlog

from vigia.config import load_config
from vigia.detection.cwe import load_families
from vigia.detection.pipeline import ScanContext, build_graph
from vigia.detection.slicing import SourceRepo
from vigia.detection.zap import ZapClient, load_policies
from vigia.gcs.assets import sync_inventory
from vigia.inventory import load_inventory
from vigia.llm import LLMCallRecord, LLMClient

log = structlog.get_logger("vigia.detection")
APP_ROOT = Path(__file__).resolve().parents[5]  # <root>/services/orchestrator/src/vigia/detection/__main__.py


def _repo_root(asset_name: str, inventory_repo: str | None) -> Path:
    """Inside the `scan` container repositories are mounted at /app/repos/<asset>; on a host, use the inventory path."""
    mounted = Path(os.environ.get("VIGIA_REPOS_DIR", "/app/repos")) / asset_name
    if mounted.is_dir():
        return mounted
    if inventory_repo:
        return APP_ROOT / inventory_repo
    raise FileNotFoundError(f"no repository for asset {asset_name}")


async def run(args: argparse.Namespace) -> int:
    config = load_config()
    config_dir = Path(os.environ.get("VIGIA_CONFIG", str(APP_ROOT / "config" / "vigia.yaml"))).parent
    inventory = load_inventory(config_dir)
    asset = inventory.get(args.asset)
    if asset is None or asset.repo is None or asset.language is None:
        print(f"unknown or unscannable asset: {args.asset}", file=sys.stderr)
        return 2
    conn = await psycopg.AsyncConnection.connect(
        host=os.environ.get("POSTGRES_HOST", "postgres"),
        dbname=os.environ["POSTGRES_DB"],
        user=os.environ["VIGIA_APP_DB_USER"],
        password=os.environ["VIGIA_APP_DB_PASSWORD"],
        autocommit=True,
        connect_timeout=10,
    )
    zap: ZapClient | None = None
    if not args.skip_dast and os.environ.get("ZAP_URL") and os.environ.get("ZAP_API_KEY"):
        zap = ZapClient(
            os.environ["ZAP_URL"],
            os.environ["ZAP_API_KEY"],
            load_policies(config_dir),
            timeout_s=config.detection.dast_timeout_s,
        )
    tools = tuple(t for t in ("semgrep", "codeql", "sbom") if t not in set(args.skip_tool or []))
    calls: list[LLMCallRecord] = []

    def record_call(record: LLMCallRecord) -> None:
        from vigia.governance.audit import queue_call
        queue_call(record)
        calls.append(record)

    try:
        async with LLMClient(config, recorder=record_call) as client:
            ctx = ScanContext(
                config=config,
                inventory=inventory,
                asset=asset,
                conn=conn,
                client=client,
                scanner_url=os.environ.get("SCANNER_URL", "http://scanner:8080"),
                repo=SourceRepo(_repo_root(asset.name, asset.repo)),
                families=load_families(config_dir),
                catalog_dir=Path(os.environ.get("CATALOG_DIR", "/data/catalogs")),
                results_dir=Path(os.environ.get("VIGIA_RESULTS_DIR", str(APP_ROOT / "experiments" / "results"))),
                zap=zap,
                limit=args.limit,
                tools=tools,
                llm_calls=calls,
            )
            ids = await sync_inventory(conn, inventory)
            ctx.asset_id = ids[asset.name]
            final = await build_graph(ctx).ainvoke({})
            summary = final["summary"]
            print(f"scan {summary['scan_id']} {asset.name}: findings {summary['findings_by_status']}")
            return 0
    finally:
        if zap is not None:
            await zap.aclose()
        await conn.close()


def main() -> None:
    structlog.configure(processors=[structlog.processors.TimeStamper(fmt="iso"), structlog.processors.JSONRenderer()])
    parser = argparse.ArgumentParser(prog="vigia.detection", description=__doc__)
    parser.add_argument("--asset", required=True, help="inventory asset name (e.g. vulnapp)")
    parser.add_argument("--limit", type=int, default=None, help="max candidate groups to adjudicate in this run")
    parser.add_argument("--skip-dast", action="store_true", help="do not run the targeted ZAP confirmation")
    parser.add_argument("--skip-tool", action="append", choices=["semgrep", "codeql", "sbom"])
    args = parser.parse_args()
    sys.exit(asyncio.run(run(args)))


if __name__ == "__main__":
    main()
