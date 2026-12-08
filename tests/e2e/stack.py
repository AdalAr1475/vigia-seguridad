"""End-to-end helpers: drive the running stack from the host through the Docker CLI (no published ports)."""

from __future__ import annotations

import shutil
import subprocess

import pytest

PROJECT = "vigia"


def container(service: str) -> str:
    return f"{PROJECT}-{service}-1"


def dexec(service: str, *cmd: str, timeout: float = 30) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - fixed argv, no shell
        ["docker", "exec", container(service), *cmd],  # noqa: S607
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def psql(sql: str, sep: str = "|") -> list[list[str]]:
    """Run a read-only query as the owner inside the postgres container; rows as lists of strings.

    Use ``sep="\\x1f"`` when a column may contain ``|`` (code, JSON); values must then not contain newlines.
    """
    script = 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -At -F "$1" -v ON_ERROR_STOP=1 -c "$0"'
    res = dexec("postgres", "sh", "-c", script, sql, sep)
    if res.returncode != 0:
        raise RuntimeError(res.stderr)
    return [line.split(sep) for line in res.stdout.splitlines() if line]


def _running(service: str) -> bool:
    res = subprocess.run(  # noqa: S603
        ["docker", "inspect", "-f", "{{.State.Running}}", container(service)],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
    )
    return res.stdout.strip() == "true"


def require(*services: str) -> None:
    if shutil.which("docker") is None:
        pytest.skip("docker CLI not available")
    missing = [s for s in services if not _running(s)]
    if missing:
        pytest.skip(f"services not running: {missing} (run `make up`)")
