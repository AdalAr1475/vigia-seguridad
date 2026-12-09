"""Detection pipeline (CLAUDE.md Â§5.1, article Fig. 2) as an explicit LangGraph state machine.

    static_scan -> normalize -> sca -> slice -> knowledge -> adjudicate -> confirm -> report

Stages are ordered by resource so that one model is resident at a time on small machines (D-005, D-010): the LLM is
unloaded before CodeQL, the embedding model runs in one batch, then the adjudicator runs for every candidate group.
Every stage is idempotent on the database (findings are upserted by fingerprint, evidence is content-addressed).
"""

from __future__ import annotations

import itertools
import json
import time
from collections import Counter
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TypedDict
from uuid import UUID

import httpx
import psycopg
import structlog
from langgraph.graph import END, START, StateGraph

from vigia.config import LLMRole, VigiaConfig
from vigia.coupling import score_findings
from vigia.detection.cwe import CweFamilies
from vigia.detection.decide import R_LEVEL, Decision, check_sample, decide
from vigia.detection.knowledge import ensure_cwe_embeddings, parse_cwe_catalog, retrieve
from vigia.detection.sarif import Candidate, ToolSource, normalize_sarif
from vigia.detection.sca import ImportSite, ScaReport, find_imports, parse_grype
from vigia.detection.slicing import CodeSlice, SliceBuilder, SliceLine, SliceRole, SourceRepo
from vigia.detection.zap import DastResult, ZapClient, zap_claim_entities
from vigia.gcs import findings as db
from vigia.gcs.evidence import Evidence, EvidenceKind
from vigia.inventory import Asset, Endpoint, Inventory
from vigia.llm import EmbeddingError, LLMCallRecord, LLMClient, LLMModelLoadError
from vigia.llm.roles.adjudicator import AdjudicationRequest, AdjudicationRun, Adjudicator, KnowledgeItem
from vigia.security.promptguard import DetectionResult, PromptInjectionDetector, configured_detector, injection_evidence
from vigia.security.spotlight import MarkedLine, labels
from vigia.security.untrusted import Untrusted
from vigia.verify.claims import entity_present

log = structlog.get_logger("vigia.detection")

LEVEL_RANK = {"error": 0, "warning": 1, "note": 2, "none": 3}
CWE_CATALOG = "cwec_v5.0.xml.zip"


# ------------------------------------------------------------------------------------------------ data
@dataclass(slots=True)
class Group:
    """Candidates of several tools on the same sink line and CWE family: adjudicated once (one slice, one verdict)."""

    key: tuple[str, int, str]
    members: list[tuple[Candidate, UUID]]
    slice: CodeSlice | None = None
    label_lines: dict[str, SliceLine] = field(default_factory=dict)
    knowledge: tuple[KnowledgeItem, ...] = ()
    run: AdjudicationRun | None = None
    decision: Decision | None = None
    status: str = "candidate"
    r_level: float | None = None
    verdict: dict[str, Any] = field(default_factory=dict)
    dast: DastResult | None = None
    injection: DetectionResult | None = None

    @property
    def primary(self) -> Candidate:
        # prefer a data-flow trace (better slice), then CodeQL, then the most severe level
        return sorted(
            (c for c, _ in self.members),
            key=lambda c: (not c.flow, c.source != ToolSource.CODEQL, LEVEL_RANK.get(c.level, 9)),
        )[0]

    @property
    def rule_cwes(self) -> tuple[str, ...]:
        out: list[str] = []
        for c, _ in self.members:
            out.extend(x for x in c.rule.cwes if x not in out)
        return tuple(out)

    def evidence_of(self, label: str, asset: str) -> Evidence:
        return self.label_lines[label].evidence(asset)


class State(TypedDict, total=False):
    scan_id: UUID
    raw: dict[str, Any]
    candidates: list[tuple[Candidate, UUID]]
    sca: ScaReport
    groups: list[Group]
    timings: dict[str, float]
    summary: dict[str, Any]


@dataclass(slots=True)
class ScanContext:
    config: VigiaConfig
    inventory: Inventory
    asset: Asset
    conn: psycopg.AsyncConnection
    client: LLMClient
    scanner_url: str
    repo: SourceRepo
    families: CweFamilies
    catalog_dir: Path
    results_dir: Path
    zap: ZapClient | None
    detector: PromptInjectionDetector = field(default_factory=configured_detector)
    limit: int | None = None
    tools: tuple[str, ...] = ("semgrep", "codeql", "sbom")
    llm_calls: list[LLMCallRecord] = field(default_factory=list)
    asset_id: UUID | None = None


# ------------------------------------------------------------------------------------------------ helpers
def _timed(name: str, fn: Callable[[State], Awaitable[State]]) -> Callable[[State], Awaitable[State]]:
    async def wrapper(state: State) -> State:
        started = time.monotonic()
        log.info("stage_start", stage=name)
        update = await fn(state)
        timings = dict(state.get("timings") or {})
        timings[name] = round(time.monotonic() - started, 2)
        log.info("stage_end", stage=name, seconds=timings[name])
        return {**update, "timings": timings}

    return wrapper


def _statement(group: Group, decision: Decision, asset: str) -> str:
    """Published claim text: a template over verified fields only (the model's free text is never published)."""
    if decision.published is None or decision.published.sample.output is None:
        raise ValueError("no published sample")
    out = decision.published.sample.output
    c = group.primary
    lines = ", ".join(group.label_lines[lb].locator for lb in out.cited_evidence if lb in group.label_lines)
    verdict = "is vulnerable to" if out.verdict == "vulnerable" else "is not vulnerable to"
    return f"{asset}:{c.path}:{c.start_line} ({c.source}:{c.rule.rule_id}) {verdict} {out.cwe}; evidence {lines}"


def endpoint_for(asset: Asset, group: Group) -> Endpoint | None:
    c = group.primary
    fn = group.slice.function if group.slice else None
    for ep in asset.endpoints:
        if ep.handler_file == c.path and (ep.handler_function is None or ep.handler_function == fn):
            return ep
    return None


# ------------------------------------------------------------------------------------------------ graph
def build_graph(ctx: ScanContext):  # type: ignore[no-untyped-def]  # CompiledStateGraph
    s = ctx.config.detection
    asset = ctx.asset

    async def static_scan(state: State) -> State:
        asset_uuid = _must(ctx.asset_id, "asset id")
        scan_id = await db.start_scan(ctx.conn, asset_uuid, {})
        await ctx.client.unload(LLMRole.ADJUDICATOR)  # free memory for CodeQL (D-005)
        await ctx.client.unload(LLMRole.PLANNER)
        try:
            async with httpx.AsyncClient(timeout=s.scanner_timeout_s) as http:
                resp = await http.post(
                    f"{ctx.scanner_url}/scan",
                    json={"asset": asset.name, "language": asset.language, "tools": list(ctx.tools)},
                )
                resp.raise_for_status()
                raw: dict[str, Any] = resp.json()
        except httpx.HTTPError as exc:
            await db.finish_scan(ctx.conn, scan_id, "failed", {"error": f"scanner: {type(exc).__name__}: {exc}"})
            raise
        versions = dict(raw.get("versions") or {})
        versions["adjudicator_model"] = ctx.client.model_for(LLMRole.ADJUDICATOR)
        versions["embedding_model"] = ctx.client.embedding_model
        versions["llm_backend"] = str(ctx.config.llm.backend)
        versions["deliberative_timeout_s"] = ctx.config.llm_budget.deliberative_timeout_s
        if ctx.zap is not None:
            versions["zap"] = await ctx.zap.version()
        await db.update_scan_versions(ctx.conn, scan_id, versions)
        return {"scan_id": scan_id, "raw": raw}

    async def normalize(state: State) -> State:
        raw, scan_id = state["raw"], state["scan_id"]
        asset_uuid = _must(ctx.asset_id, "asset id")
        summary: dict[str, Any] = {"tools": {}}
        found: list[tuple[Candidate, UUID]] = []
        async with ctx.conn.transaction():
            for source in (ToolSource.SEMGREP, ToolSource.CODEQL):
                out = raw.get(str(source)) or {}
                summary["tools"][str(source)] = {k: out.get(k) for k in ("ok", "seconds", "skipped", "exit_code")}
                if not out.get("ok"):
                    summary["tools"][str(source)]["stderr_tail"] = (out.get("stderr_tail") or "")[-1000:]
                    continue
                rep = normalize_sarif(out["sarif"], source, str(raw.get("repo_root", "")))
                summary["tools"][str(source)].update(
                    results=len(rep.candidates),
                    dropped_without_cwe=rep.dropped_without_cwe,
                    dropped_bad_location=rep.dropped_bad_location,
                )
                for cand in rep.candidates:
                    fid = await db.upsert_finding(
                        ctx.conn,
                        asset=asset_uuid,
                        source=str(cand.source),
                        rule_id=cand.rule.rule_id,
                        location=cand.location(),
                        cwe=cand.cwe,
                        fingerprint=cand.fingerprint,
                        scan=scan_id,
                    )
                    found.append((cand, fid))
            sbom_out = raw.get("sbom") or {}
            sca = parse_grype(sbom_out.get("grype"), sbom_out.get("sbom"))
            summary["tools"]["sbom"] = {
                "ok": sbom_out.get("ok"),
                "seconds": sbom_out.get("seconds"),
                "components": len(sca.components),
                "cve_matches": len(sca.matches),
                "skipped_non_cve": sca.skipped_non_cve,
            }
            for purl, name, version in sca.components:
                await db.upsert_component(ctx.conn, asset_uuid, purl, name, version)
        return {"candidates": found, "sca": sca, "summary": summary}

    async def sca(state: State) -> State:
        asset_uuid = _must(ctx.asset_id, "asset id")
        report, scan_id = state["sca"], state["scan_id"]
        cache: dict[tuple[str, str], list[ImportSite] | None] = {}
        counts: Counter[str] = Counter()
        for m in report.matches:
            async with ctx.conn.transaction():
                comp = await db.upsert_component(ctx.conn, asset_uuid, m.purl, m.name, m.version)
                del comp
                vuln = await db.upsert_vulnerability(ctx.conn, m.cve, m.cvss, m.epss)
                fid = await db.upsert_finding(
                    ctx.conn,
                    asset=asset_uuid,
                    source="grype",
                    rule_id=m.cve,
                    location={
                        "purl": m.purl,
                        "package": m.name,
                        "version": m.version,
                        "type": m.pkg_type,
                        "fixed_in": list(m.fixed_in),
                        "severity": m.severity,
                    },
                    cwe=None,
                    fingerprint=m.fingerprint,
                    scan=scan_id,
                )
                await db.link_vulnerability(ctx.conn, fid, vuln)
                key = (m.name, m.pkg_type)
                if key not in cache:
                    cache[key] = find_imports(ctx.repo, m.name, m.pkg_type)
                sites = cache[key]
                verdict: dict[str, Any] = {
                    "sca": {"package": m.name, "version": m.version, "cve": m.cve, "level": "package_import"}
                }
                if sites is None:
                    verdict["sca"].update(imported=None, reason=f"applicability not determinable for {m.pkg_type}")
                    await db.set_status(ctx.conn, fid, "candidate", None, verdict)
                    counts["undeterminable"] += 1
                    continue
                if not sites:
                    verdict["sca"].update(imported=False, reason="no direct import (transitive or unused)")
                    await db.set_status(ctx.conn, fid, "candidate", None, verdict)
                    counts["not_imported"] += 1
                    continue
                evs = [
                    Evidence(EvidenceKind.CODE_LINE, f"code:{asset.name}", f"{x.path}:{x.line}", x.content)
                    for x in sites
                ]
                await db.insert_evidence(ctx.conn, evs)
                await db.link_slice(ctx.conn, fid, [(e.id, "import") for e in evs])
                ok = all(entity_present(m.name, [e.content]) for e in evs)
                sites_text = ", ".join(e.locator for e in evs)
                statement = f"{asset.name} imports {m.name}@{m.version} (affected by {m.cve}) at {sites_text}"
                reason = None if ok else "package name not found in cited lines"
                await db.insert_claim(ctx.conn, db.ClaimRow(fid, statement, [m.name], [e.id for e in evs], ok, reason))
                verdict["sca"].update(imported=True, sites=[e.locator for e in evs])
                status = "adjudicated" if ok else "candidate"
                await db.set_status(ctx.conn, fid, status, R_LEVEL["adjudicated"] if ok else None, verdict)
                counts["imported"] += 1
        summary = {**state["summary"], "sca": dict(counts)}
        return {"summary": summary}

    async def slice_stage(state: State) -> State:
        groups: dict[tuple[str, int, str], Group] = {}
        for cand, fid in state["candidates"]:
            key = (cand.path, cand.start_line, ctx.families.family_of(cand.cwe))
            groups.setdefault(key, Group(key, [])).members.append((cand, fid))
        builder = SliceBuilder(ctx.repo, s)
        ordered = sorted(groups.values(), key=lambda g: (LEVEL_RANK.get(g.primary.level, 9), g.key))
        for g in ordered:
            g.slice = builder.build(g.primary)
            labs = labels(len(g.slice.lines))
            g.label_lines = dict(zip(labs, g.slice.lines, strict=True))
            evs = [ln.evidence(asset.name) for ln in g.slice.lines]
            async with ctx.conn.transaction():
                await db.insert_evidence(ctx.conn, evs)
                for _, fid in g.members:
                    roles = [(e.id, ln.role.value) for e, ln in zip(evs, g.slice.lines, strict=True)]
                    await db.link_slice(ctx.conn, fid, roles)
        return {"groups": ordered}

    async def knowledge(state: State) -> State:
        groups = state["groups"]
        info: dict[str, Any] = {"model": ctx.client.embedding_model}
        catalog = ctx.catalog_dir / CWE_CATALOG
        try:
            if not catalog.is_file():
                raise FileNotFoundError(f"{catalog} missing (run make sync-catalogs)")
            info["embedded_now"] = await ensure_cwe_embeddings(ctx.conn, ctx.client, parse_cwe_catalog(catalog))
            todo = [g for g in groups if g.slice and g.slice.lines]
            queries = [f"{g.primary.rule.description}. {' '.join(g.rule_cwes)}" for g in todo]
            vectors = await ctx.client.embed(queries) if queries else []
            for g, vec in zip(todo, vectors, strict=True):
                hits = await retrieve(ctx.conn, ctx.client.embedding_model, vec, s.rag_top_k, list(g.rule_cwes[:1]))
                g.knowledge = tuple(KnowledgeItem(h.cwe, h.content) for h in hits)
        except (EmbeddingError, FileNotFoundError, psycopg.Error) as exc:
            # retrieval is support, not a source of truth: degrade to "no knowledge" and record it
            info["error"] = f"{type(exc).__name__}: {exc}"
            log.warning("knowledge_unavailable", error=info["error"])
        return {"summary": {**state["summary"], "knowledge": info}}

    async def adjudicate(state: State) -> State:
        groups = [g for g in state["groups"] if g.slice and g.slice.lines]
        limit = ctx.limit if ctx.limit is not None else s.max_adjudications
        selected = groups if limit is None else groups[:limit]
        adjudicator = Adjudicator(ctx.client, ctx.config)
        try:
            await ctx.client.ensure_loaded(LLMRole.ADJUDICATOR)
            load_error = None
        except LLMModelLoadError as exc:
            load_error = f"model_load: {exc}"
        for i, g in enumerate(selected, start=1):
            log.info(
                "adjudicating",
                n=i,
                of=len(selected),
                path=g.primary.path,
                line=g.primary.start_line,
                rule=g.primary.rule.rule_id,
            )
            await _adjudicate_group(ctx, adjudicator, g, load_error)
        for g in state["groups"]:
            if g.slice is not None and not g.slice.lines:
                g.status, g.verdict = (
                    "abstained",
                    {"status_reason": "empty slice (file not readable)", "human_review": True},
                )
                async with ctx.conn.transaction():
                    for _, fid in g.members:
                        await db.set_status(ctx.conn, fid, g.status, None, g.verdict)
        return {"summary": {**state["summary"], "adjudicated_groups": len(selected), "candidate_groups": len(groups)}}

    async def confirm(state: State) -> State:
        info: Counter[str] = Counter()
        if ctx.zap is None:
            return {"summary": {**state["summary"], "dast": {"skipped": True}}}
        await ctx.zap.new_session()
        for g in state["groups"]:
            if g.status != "adjudicated" or g.decision is None or g.decision.published is None:
                continue
            ep = endpoint_for(asset, g)
            if ep is None:
                info["no_endpoint"] += 1
                continue
            out = g.decision.published.sample.output
            if out is None:
                continue
            family = ctx.families.family_of(out.cwe)
            res = await ctx.zap.confirm(asset, ep, family, ctx.families.admissible((out.cwe,)))
            g.dast = res
            g.verdict["dast"] = {
                "route": ep.route,
                "method": ep.method,
                "url": res.url,
                "reachable": res.reachable,
                "status_code": res.status_code,
                "scanned": res.scanned,
                "confirmed": res.confirmed,
                "alerts": [a.content() for a in res.alerts[:3]],
                "error": res.error,
                "seconds": res.seconds,
            }
            ev_items = [
                Evidence(EvidenceKind.TOOL_OUTPUT, "zap", f"zap:alert:{a.message_id}:{a.plugin_id}", a.content())
                for a in res.alerts[:3]
            ]
            zap_claims = []
            for a, ev in zip(res.alerts[:3], ev_items, strict=True):
                entities = zap_claim_entities(ep.route, a)
                ok = all(entity_present(e, [ev.content]) for e in entities)
                zap_claims.append((a, ev, entities, ok))
            # INV-5: "confirmed" needs at least one verified ZAP claim; an unverifiable alert leaves it reachable
            verified = sum(ok for *_, ok in zap_claims)
            if res.confirmed and verified:
                g.status, g.r_level = "confirmed", R_LEVEL["confirmed"]
                info["confirmed"] += 1
            elif res.reachable:
                g.status, g.r_level = "reachable", R_LEVEL["reachable"]
                info["reachable"] += 1
                if res.confirmed:
                    g.verdict["dast"]["unverified_confirmation"] = True
                    info["confirmed_unverified"] += 1
            else:
                info["unreachable"] += 1
            async with ctx.conn.transaction():
                await db.insert_evidence(ctx.conn, ev_items)
                for _, fid in g.members:
                    await db.set_status(ctx.conn, fid, g.status, g.r_level, g.verdict)
                    for a, ev, entities, ok in zap_claims:
                        await db.insert_claim(
                            ctx.conn,
                            db.ClaimRow(
                                fid,
                                f"ZAP {a.name} ({a.cwe}) confirmed on {ep.method} {ep.route}"
                                + (f" parameter {a.param}" if a.param else ""),
                                entities,
                                [ev.id],
                                ok,
                                None if ok else "entities not found in ZAP evidence",
                            ),
                        )
        return {"summary": {**state["summary"], "dast": dict(info)}}

    async def report(state: State) -> State:
        statuses: Counter[str] = Counter()
        for g in state["groups"]:
            statuses[g.status] += len(g.members)
        cur = await ctx.conn.execute(
            "SELECT status, count(*) FROM findings WHERE scan_id = %s GROUP BY status", (state["scan_id"],)
        )
        by_status = {r[0]: r[1] for r in await cur.fetchall()}
        calls = ctx.llm_calls
        summary = {
            **state["summary"],
            "asset": asset.name,
            "scan_id": str(state["scan_id"]),
            "finished_at": datetime.now(UTC).isoformat(),
            "findings_by_status": by_status,
            "sast_groups_by_status": dict(Counter(g.status for g in state["groups"])),
            "timings_s": state.get("timings", {}),
            "llm": {
                "calls": len(calls),
                "outcomes": dict(Counter(c.outcome for c in calls)),
                "prompt_tokens": sum(c.prompt_tokens or 0 for c in calls),
                "completion_tokens": sum(c.completion_tokens or 0 for c in calls),
                "latency_ms_p50": _pct([c.latency_ms for c in calls if c.outcome == "ok"], 50),
                "latency_ms_p95": _pct([c.latency_ms for c in calls if c.outcome == "ok"], 95),
            },
        }
        async with ctx.conn.transaction():
            await score_findings(ctx.conn, _must(ctx.asset_id, "asset id"), ctx.config)
            await db.finish_scan(ctx.conn, state["scan_id"], "completed", summary)
        out = ctx.results_dir / "f2" / asset.name / f"{state['scan_id']}.json"
        try:
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(summary, indent=2, default=str) + "\n", encoding="utf-8")
        except OSError as exc:  # results are also in scans.summary
            log.warning("results_not_written", path=str(out), error=str(exc))
        return {"summary": summary}

    graph = StateGraph(State)
    stages: list[tuple[str, Callable[[State], Awaitable[State]]]] = [
        ("static_scan", static_scan),
        ("normalize", normalize),
        ("sca", sca),
        ("slice", slice_stage),
        ("knowledge", knowledge),
        ("adjudicate", adjudicate),
        ("confirm", confirm),
        ("report", report),
    ]
    for name, fn in stages:
        node: Any = _timed(name, fn)  # LangGraph's overloads do not model async TypedDict nodes
        graph.add_node(name, node)
    graph.add_edge(START, stages[0][0])
    for (a, _), (b, _) in itertools.pairwise(stages):
        graph.add_edge(a, b)
    graph.add_edge(stages[-1][0], END)
    return graph.compile()


def _must[T](value: T | None, what: str) -> T:
    if value is None:
        raise RuntimeError(f"{what} not initialised")
    return value


def _pct(values: list[float], p: int) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    return round(ordered[min(len(ordered) - 1, round(p / 100 * (len(ordered) - 1)))], 1)


async def _adjudicate_group(ctx: ScanContext, adjudicator: Adjudicator, g: Group, load_error: str | None) -> None:
    if g.slice is None:
        raise ValueError("group without slice")
    asset = ctx.asset.name
    cand = g.primary
    slice_content = {lb: ln.content for lb, ln in g.label_lines.items()}
    marked = tuple(MarkedLine(lb, ln.evidence(asset).id, ln.locator, ln.content) for lb, ln in g.label_lines.items())
    scanned = Untrusted("\n".join(slice_content.values()), source=f"code:{asset}")
    g.injection = await ctx.detector.scan(scanned)
    injection_ev = injection_evidence(g.injection, scanned, f"{cand.path}:{cand.start_line}")
    rule_cwes = g.rule_cwes
    extra = {
        "slice": {
            "strategy": str(g.slice.strategy),
            "function": g.slice.function,
            "truncated": g.slice.truncated,
            "callers": list(g.slice.callers),
            "lines": len(g.slice.lines),
        },
        "rule_cwes": list(rule_cwes),
        "members": [{"source": str(c.source), "rule_id": c.rule.rule_id} for c, _ in g.members],
        "knowledge": [k.cwe for k in g.knowledge],
        "injection_check": {
            "available": g.injection.available,
            "injection": g.injection.injection,
            "detector": g.injection.detector,
        },
    }
    if load_error is not None:
        run = AdjudicationRun(aborted=load_error)
    else:
        req = AdjudicationRequest(
            tool=str(cand.source),
            rule_id=cand.rule.rule_id,
            rule_description=cand.rule.description,
            rule_cwes=rule_cwes,
            admissible_cwes=ctx.families.admissible(rule_cwes),
            language=ctx.asset.language or "unknown",
            lines=Untrusted(marked, source=f"code:{asset}"),
            sink_labels=tuple(lb for lb, ln in g.label_lines.items() if ln.role is SliceRole.SINK),
            labels=tuple(g.label_lines),
            knowledge=g.knowledge,
        )
        run = await adjudicator.adjudicate(
            req, lambda out: check_sample(out, slice_content, rule_cwes, ctx.families).ok
        )
    g.run = run
    decision = decide(run, slice_content, rule_cwes, ctx.families, ctx.config.tau_abs, g.injection.injection)
    g.decision, g.status, g.r_level = decision, decision.status, decision.r_level
    g.verdict = decision.verdict_json(run, extra)

    async with ctx.conn.transaction():
        if injection_ev is not None:  # INV-11: the detection is a signal recorded as evidence, never a suppression
            await db.insert_evidence(ctx.conn, [injection_ev])
            for _, fid in g.members:
                await db.link_evidence(ctx.conn, fid, injection_ev.id, "injection")
        published_ids: list[str] = []
        if decision.published is not None and decision.published.sample.output is not None:
            out = decision.published.sample.output
            published_ids = [g.evidence_of(lb, asset).id for lb in out.cited_evidence if lb in g.label_lines]
            # INV-5 guard: every cited evidence object must exist before the claim is published
            missing = set(published_ids) - await db.evidence_exists(ctx.conn, published_ids)
            if missing or not published_ids:
                g.status, g.r_level = "abstained", None
                g.verdict["status_reason"] = "cited evidence missing from the store (INV-5)"
                g.verdict["human_review"] = True
                published_ids = []
        for _, fid in g.members:
            await db.set_status(ctx.conn, fid, g.status, g.r_level, g.verdict)
            if published_ids and decision.published is not None and decision.published.verification is not None:
                await db.insert_claim(
                    ctx.conn,
                    db.ClaimRow(
                        fid,
                        _statement(g, decision, asset),
                        list(decision.published.verification.entities),
                        published_ids,
                        True,
                        None,
                    ),
                )
        # unsupported claims are recorded, never published (claims.verified = false)
        primary_fid = g.members[0][1]
        for rej in decision.rejected:
            rej_out = rej.sample.output
            if rej_out is None:
                continue
            ids = [g.evidence_of(lb, asset).id for lb in rej_out.cited_evidence if lb in g.label_lines]
            reason = (rej.verification.reason if rej.verification else rej.sample.rejected_reason) or "rejected"
            await db.insert_claim(
                ctx.conn,
                db.ClaimRow(
                    primary_fid,
                    f"[rejected sample {rej.sample.index}] {rej_out.verdict} {rej_out.cwe}",
                    list(rej_out.entities),
                    ids,
                    False,
                    reason,
                ),
            )
