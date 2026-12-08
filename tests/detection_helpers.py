"""Shared fixtures for detection tests: a scripted fake Ollama server and small builders."""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

from vigia.config import VigiaConfig
from vigia.detection.cwe import CweFamilies, load_families
from vigia.llm import LLMCallRecord, LLMClient
from vigia.llm.backends import OllamaBackend
from vigia.llm.roles.adjudicator import AdjudicationRequest, KnowledgeItem
from vigia.security.spotlight import MarkedLine, labels
from vigia.security.untrusted import Untrusted

REPO_ROOT = Path(__file__).resolve().parents[1]
CONFIG_DIR = REPO_ROOT / "config"


def families() -> CweFamilies:
    return load_families(CONFIG_DIR)


def answer(
    verdict: str = "vulnerable",
    cwe: str = "CWE-78",
    cited: Iterable[str] = ("E3",),
    entities: Iterable[str] = ("subprocess.run",),
    confidence: float = 0.9,
) -> str:
    return json.dumps(
        {
            "cited_evidence": list(cited),
            "entities": list(entities),
            "exploit_condition": "attacker controls host",
            "missing_sanitizer": "argument list without shell",
            "rationale": "user input reaches a shell",
            "verdict": verdict,
            "cwe": cwe,
            "confidence": confidence,
        }
    )


@dataclass
class ScriptedOllama:
    """Returns the queued contents in order (the last one repeats); records every chat payload."""

    contents: list[str]
    payloads: list[dict[str, Any]] = field(default_factory=list)

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "qwen2.5-coder:7b", "digest": "d1"}]})
        if request.url.path == "/api/generate":
            return httpx.Response(200, json={"done": True})
        body = json.loads(request.content)
        self.payloads.append(body)
        content = self.contents[min(len(self.payloads) - 1, len(self.contents) - 1)]
        return httpx.Response(
            200, json={"message": {"role": "assistant", "content": content}, "prompt_eval_count": 900, "eval_count": 90}
        )


def scripted_client(config: VigiaConfig, server: ScriptedOllama, records: list[LLMCallRecord]) -> LLMClient:
    http = httpx.AsyncClient(transport=httpx.MockTransport(server))  # type: ignore[arg-type]
    return LLMClient(config, backend=OllamaBackend(http), http=http, recorder=records.append)


CODE = [
    ("net.py", 30, '@router.get("/tools/trace")'),
    ("net.py", 31, "def traceroute(host: str) -> str:"),
    ("net.py", 34, 'result = subprocess.run("traceroute -m 5 " + host, shell=True, capture_output=True)'),
]


def request(
    lines: list[tuple[str, int, str]] | None = None, rule_cwes: tuple[str, ...] = ("CWE-78",)
) -> tuple[AdjudicationRequest, dict[str, str]]:
    lines = lines or CODE
    labs = labels(len(lines))
    marked = tuple(MarkedLine(lb, f"id{lb}", f"{p}:{n}", c) for lb, (p, n, c) in zip(labs, lines, strict=True))
    fam = families()
    req = AdjudicationRequest(
        tool="codeql",
        rule_id="py/command-line-injection",
        rule_description="Uncontrolled command line",
        rule_cwes=rule_cwes,
        admissible_cwes=fam.admissible(rule_cwes),
        language="python",
        lines=Untrusted(marked, source="code:test"),
        sink_labels=(labs[-1],),
        labels=tuple(labs),
        knowledge=(KnowledgeItem("CWE-78", "CWE-78: OS Command Injection."),),
    )
    return req, {lb: c for lb, (_, _, c) in zip(labs, lines, strict=True)}
