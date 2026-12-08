"""Code slices with tree-sitter over the real vulnapp tree and small JS/TS/PHP samples."""

from __future__ import annotations

from pathlib import Path

from vigia.config import DetectionSettings
from vigia.detection.sarif import Candidate, FlowRole, FlowStep, RuleInfo, ToolSource
from vigia.detection.slicing import SliceBuilder, SliceRole, SourceRepo, Strategy
from vigia.security.untrusted import Untrusted

VULNAPP = Path(__file__).resolve().parents[2] / "lab" / "vulnapp" / "app"


def cand(path: str, line: int, flow: tuple[FlowStep, ...] = (), cwe: str = "CWE-78") -> Candidate:
    return Candidate(
        source=ToolSource.SEMGREP,
        rule=RuleInfo("r", "d", (cwe,), "error"),
        path=path,
        start_line=line,
        end_line=line,
        start_column=None,
        level="error",
        flow=flow,
        fingerprint="fp",
        message=Untrusted("m", source="t"),
    )


def _line_of(path: Path, needle: str) -> int:
    return next(i for i, t in enumerate(path.read_text().splitlines(), start=1) if needle in t)


def test_function_strategy_includes_enclosing_function_and_sink() -> None:
    line = _line_of(VULNAPP / "net.py", '"traceroute -m 5 " + host')
    sl = SliceBuilder(SourceRepo(VULNAPP), DetectionSettings()).build(cand("net.py", line))
    assert sl.strategy is Strategy.FUNCTION
    assert sl.function == "traceroute"
    sinks = [ln for ln in sl.lines if ln.role is SliceRole.SINK]
    assert [ln.line for ln in sinks] == [line]
    assert any("def traceroute" in ln.content for ln in sl.lines)
    assert all(ln.path == "net.py" for ln in sl.lines)


def test_direct_callers_are_added_without_codeflow() -> None:
    line = _line_of(VULNAPP / "session.py", "pickle.loads")
    sl = SliceBuilder(SourceRepo(VULNAPP), DetectionSettings()).build(cand("session.py", line, cwe="CWE-502"))
    assert sl.function == "decode_session"
    assert sl.callers, "restore_session calls decode_session"
    assert any(ln.role is SliceRole.CALLER and "decode_session(" in ln.content for ln in sl.lines)


def test_codeflow_strategy_uses_trace_lines() -> None:
    src = _line_of(VULNAPP / "files.py", "def read_file")
    sink = _line_of(VULNAPP / "files.py", "path = os.path.join(STORAGE_DIR, name)")
    flow = (FlowStep("files.py", src, FlowRole.SOURCE), FlowStep("files.py", sink, FlowRole.SINK))
    sl = SliceBuilder(SourceRepo(VULNAPP), DetectionSettings()).build(cand("files.py", sink, flow, "CWE-22"))
    assert sl.strategy is Strategy.CODEFLOW
    roles = {ln.line: ln.role for ln in sl.lines}
    assert roles[src] is SliceRole.SOURCE
    assert roles[sink] is SliceRole.SINK


def test_module_level_constant_uses_window() -> None:
    line = _line_of(VULNAPP / "config.py", "ADMIN_PASSWORD =")
    sl = SliceBuilder(SourceRepo(VULNAPP), DetectionSettings(window_lines=3)).build(cand("config.py", line))
    assert sl.strategy is Strategy.WINDOW
    assert any(ln.role is SliceRole.SINK and "ADMIN_PASSWORD" in ln.content for ln in sl.lines)


def test_budget_truncates_but_keeps_the_sink(tmp_path: Path) -> None:
    body = "\n".join(f"    x{i} = {i}" for i in range(200))
    (tmp_path / "big.py").write_text(f"def big(a):\n{body}\n    run(a)\n")
    sl = SliceBuilder(SourceRepo(tmp_path), DetectionSettings(max_slice_lines=10)).build(cand("big.py", 202))
    assert sl.truncated
    assert len(sl.lines) <= 10
    assert any(ln.role is SliceRole.SINK and "run(a)" in ln.content for ln in sl.lines)


def test_evidence_ids_are_content_addressed_per_line() -> None:
    line = _line_of(VULNAPP / "net.py", "def ping")
    sl = SliceBuilder(SourceRepo(VULNAPP), DetectionSettings()).build(cand("net.py", line + 1))
    ids = [ln.evidence("vulnapp").id for ln in sl.lines]
    assert len(set(ids)) == len(ids)
    assert all(len(i) == 64 for i in ids)


def test_javascript_typescript_and_php_functions(tmp_path: Path) -> None:
    (tmp_path / "a.ts").write_text(
        "module.exports = function searchProducts () {\n"
        "  return (req: any, res: any) => {\n"
        "    models.sequelize.query(`SELECT * FROM Products WHERE name LIKE '%${req.query.q}%'`)\n"
        "  }\n"
        "}\n"
    )
    (tmp_path / "b.js").write_text("const f = (x) => {\n  eval(x)\n}\nf(1)\n")
    (tmp_path / "c.php").write_text(
        "<?php\nfunction lookup($id) {\n  mysqli_query($c, \"SELECT \" . $id);\n}\nlookup($_GET['id']);\n"
    )
    b = SliceBuilder(SourceRepo(tmp_path), DetectionSettings())
    ts = b.build(cand("a.ts", 3, cwe="CWE-89"))
    assert ts.function == "searchProducts"
    js = b.build(cand("b.js", 2, cwe="CWE-94"))
    assert js.function == "f"
    php = b.build(cand("c.php", 3, cwe="CWE-89"))
    assert php.function == "lookup"
    assert any(ln.role is SliceRole.CALLER and "lookup($_GET" in ln.content for ln in php.lines)


def test_paths_outside_the_repository_are_not_read(tmp_path: Path) -> None:
    repo = SourceRepo(tmp_path)
    assert repo.lines("../../etc/passwd") is None
