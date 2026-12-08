"""Code slices for adjudication (CLAUDE.md §5.1 step 2).

Strategy, in order:

1. ``codeflow`` — the tool gave a data-flow trace: every flow step plus the sink, and the whole enclosing function of
   the sink when it fits the budget (so the adjudicator can see sanitizers between steps).
2. ``function`` — no trace: the innermost function enclosing the sink (header + window if too long) and up to
   ``max_callers`` direct call sites of that function elsewhere in the repository.
3. ``window`` — no enclosing function (module-level code, PHP scripts): a window around the sink.

Functions are located with tree-sitter (Python, JavaScript, TypeScript/TSX, PHP). Every kept line becomes one
immutable ``code_line`` evidence object (content-addressed, locator ``path:line``).
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from enum import StrEnum
from functools import cache
from pathlib import Path

import tree_sitter_javascript
import tree_sitter_php
import tree_sitter_python
import tree_sitter_typescript
from tree_sitter import Language, Node, Parser

from vigia.config import DetectionSettings
from vigia.detection.sarif import Candidate
from vigia.gcs.evidence import Evidence, EvidenceKind

MAX_LINE_CHARS = 1000
EXCLUDED_DIRS = frozenset({"node_modules", ".git", "build", "dist", "coverage", "__pycache__", ".venv", "vendor"})


class SliceRole(StrEnum):
    SOURCE = "source"
    STEP = "step"
    SINK = "sink"
    CONTEXT = "context"
    CALLER = "caller"


class Strategy(StrEnum):
    CODEFLOW = "codeflow"
    FUNCTION = "function"
    WINDOW = "window"


@dataclass(frozen=True, slots=True)
class SliceLine:
    path: str
    line: int
    role: SliceRole
    content: str

    @property
    def locator(self) -> str:
        return f"{self.path}:{self.line}"

    def evidence(self, asset: str) -> Evidence:
        return Evidence(EvidenceKind.CODE_LINE, f"code:{asset}", self.locator, self.content)


@dataclass(frozen=True, slots=True)
class CodeSlice:
    lines: tuple[SliceLine, ...]
    strategy: Strategy
    function: str | None
    truncated: bool
    callers: tuple[str, ...] = field(default=())


# ---------------------------------------------------------------------------------------------- tree-sitter setup
_EXT_LANG = {
    ".py": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".tsx": "tsx",
    ".php": "php",
    ".inc": "php",
}
_LANG_FAMILY = {"python": "python", "javascript": "js", "typescript": "js", "tsx": "js", "php": "php"}
_FUNCTION_TYPES = {
    "python": {"function_definition"},
    "js": {
        "function_declaration",
        "generator_function_declaration",
        "function_expression",
        "function",
        "arrow_function",
        "method_definition",
        "generator_function",
    },
    "php": {
        "function_definition",
        "method_declaration",
        "anonymous_function",
        "anonymous_function_creation_expression",
        "arrow_function",
    },
}


@cache
def _language(name: str) -> Language:
    loaders: dict[str, Callable[[], object]] = {
        "python": tree_sitter_python.language,
        "javascript": tree_sitter_javascript.language,
        "typescript": tree_sitter_typescript.language_typescript,
        "tsx": tree_sitter_typescript.language_tsx,
        "php": tree_sitter_php.language_php,
    }
    return Language(loaders[name]())


def language_of(path: str) -> str | None:
    return _EXT_LANG.get(Path(path).suffix.lower())


def _function_name(node: Node) -> str | None:
    name = node.child_by_field_name("name")
    if name is not None and name.text:
        return name.text.decode("utf-8", "replace")
    parent = node.parent
    # const f = () => {} / var f = function () {} / key: function () {} / x.f = function () {}
    if parent is not None:
        for fld in ("name", "key", "left"):
            target = parent.child_by_field_name(fld)
            if target is not None and target.text:
                text = target.text.decode("utf-8", "replace")
                return re.split(r"[.\[\]]", text)[-1] or text if fld == "left" else text
    return None


@dataclass(frozen=True, slots=True)
class _Function:
    start: int  # 1-based
    end: int
    name: str | None  # nearest named function (the node itself or a named ancestor)


class SourceRepo:
    """Read-only view of a repository with cached file lines and parse trees."""

    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        self._lines: dict[str, list[str] | None] = {}
        self._files: list[str] | None = None

    def lines(self, path: str) -> list[str] | None:
        if path not in self._lines:
            full = (self.root / path).resolve()
            if not full.is_relative_to(self.root) or not full.is_file():
                self._lines[path] = None
            else:
                text = full.read_text(encoding="utf-8", errors="replace")
                self._lines[path] = text.splitlines()
        return self._lines[path]

    def line(self, path: str, number: int) -> str | None:
        lines = self.lines(path)
        if lines is None or not 1 <= number <= len(lines):
            return None
        return lines[number - 1][:MAX_LINE_CHARS]

    def files(self) -> list[str]:
        if self._files is None:
            found: list[str] = []
            for dirpath, dirnames, filenames in os.walk(self.root):
                dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDED_DIRS and not d.startswith("."))
                for fn in sorted(filenames):
                    if language_of(fn):
                        found.append(Path(dirpath, fn).relative_to(self.root).as_posix())
            self._files = found
        return self._files

    def enclosing_function(self, path: str, line: int) -> _Function | None:
        lang = language_of(path)
        lines = self.lines(path)
        if lang is None or lines is None or not 1 <= line <= len(lines):
            return None
        tree = _parse(str(self.root / path), lang, "\n".join(lines))
        text = lines[line - 1]
        col = len(text) - len(text.lstrip())
        node: Node | None = tree.root_node.descendant_for_point_range((line - 1, col), (line - 1, max(col, len(text))))
        types = _FUNCTION_TYPES[_LANG_FAMILY[lang]]
        innermost: Node | None = None
        name: str | None = None
        while node is not None:
            if node.type in types:
                if innermost is None:
                    innermost = node
                if name is None:
                    name = _function_name(node)
                if name is not None:
                    break
            node = node.parent
        if innermost is None:
            return None
        return _Function(innermost.start_point.row + 1, innermost.end_point.row + 1, name)


@cache
def _parser(lang: str) -> Parser:
    return Parser(_language(lang))


def _parse(key: str, lang: str, text: str):  # type: ignore[no-untyped-def]  # tree_sitter.Tree
    del key
    return _parser(lang).parse(text.encode("utf-8"))


# ---------------------------------------------------------------------------------------------- slice building
class SliceBuilder:
    def __init__(self, repo: SourceRepo, settings: DetectionSettings) -> None:
        self.repo = repo
        self.s = settings

    def build(self, cand: Candidate) -> CodeSlice:
        if cand.flow:
            return self._codeflow(cand)
        fn = self.repo.enclosing_function(cand.path, cand.start_line)
        if fn is None:
            return self._window(cand)
        return self._function(cand, fn)

    # -- strategies
    def _codeflow(self, cand: Candidate) -> CodeSlice:
        picked: dict[tuple[str, int], SliceRole] = {}
        for step in cand.flow:
            picked.setdefault((step.path, step.line), SliceRole(step.role.value))
        picked[(cand.path, cand.start_line)] = SliceRole.SINK
        fn = self.repo.enclosing_function(cand.path, cand.start_line)
        truncated = False
        if fn is not None:
            extra = [(cand.path, n) for n in range(fn.start, fn.end + 1) if (cand.path, n) not in picked]
            if len(picked) + len(extra) <= self.s.max_slice_lines:
                for key in extra:
                    picked[key] = SliceRole.CONTEXT
            else:
                picked.setdefault((cand.path, fn.start), SliceRole.CONTEXT)
                truncated = True
        lines, cut = self._materialize(picked, order=[s.path for s in cand.flow] + [cand.path])
        return CodeSlice(lines, Strategy.CODEFLOW, fn.name if fn else None, truncated or cut)

    def _function(self, cand: Candidate, fn: _Function) -> CodeSlice:
        picked: dict[tuple[str, int], SliceRole] = {}
        budget = self.s.max_slice_lines
        length = fn.end - fn.start + 1
        truncated = length > budget
        if not truncated:
            span = range(fn.start, fn.end + 1)
        else:
            half = max((budget - 1) // 2, 1)
            lo = max(fn.start + 1, cand.start_line - half)
            span = range(lo, min(fn.end, lo + budget - 2) + 1)
            picked[(cand.path, fn.start)] = SliceRole.CONTEXT
        for n in span:
            picked.setdefault((cand.path, n), SliceRole.CONTEXT)
        for n in range(cand.start_line, cand.end_line + 1):
            picked[(cand.path, n)] = SliceRole.SINK
        callers: list[str] = []
        if fn.name and self.s.max_callers > 0:
            for path, n in self._call_sites(fn.name, exclude=(cand.path, fn.start, fn.end)):
                lo, hi = n - self.s.caller_context_lines, n + self.s.caller_context_lines
                for m in range(lo, hi + 1):
                    picked.setdefault((path, m), SliceRole.CALLER if m == n else SliceRole.CONTEXT)
                callers.append(f"{path}:{n}")
                if len(callers) >= self.s.max_callers:
                    break
        lines, cut = self._materialize(picked, order=[cand.path])
        return CodeSlice(lines, Strategy.FUNCTION, fn.name, truncated or cut, tuple(callers))

    def _window(self, cand: Candidate) -> CodeSlice:
        w = self.s.window_lines
        picked: dict[tuple[str, int], SliceRole] = {
            (cand.path, n): SliceRole.CONTEXT for n in range(cand.start_line - w, cand.end_line + w + 1)
        }
        for n in range(cand.start_line, cand.end_line + 1):
            picked[(cand.path, n)] = SliceRole.SINK
        lines, cut = self._materialize(picked, order=[cand.path])
        return CodeSlice(lines, Strategy.WINDOW, None, cut)

    # -- helpers
    def _call_sites(self, name: str, exclude: tuple[str, int, int]) -> Iterator[tuple[str, int]]:
        if len(name) < 3:  # too generic to search by name
            return
        call = re.compile(rf"(?<![\w$.])(?:[\w$]+\.)*{re.escape(name)}\s*\(")
        definition = re.compile(rf"\b(def|function|fn)\s+{re.escape(name)}\b")
        ex_path, ex_lo, ex_hi = exclude
        lang = _LANG_FAMILY.get(language_of(ex_path) or "")
        for path in self.repo.files():
            if _LANG_FAMILY.get(language_of(path) or "") != lang:
                continue
            for i, text in enumerate(self.repo.lines(path) or [], start=1):
                if path == ex_path and ex_lo <= i <= ex_hi:
                    continue
                if call.search(text) and not definition.search(text):
                    yield path, i

    def _materialize(
        self, picked: dict[tuple[str, int], SliceRole], order: list[str]
    ) -> tuple[tuple[SliceLine, ...], bool]:
        rank = {p: i for i, p in reversed(list(enumerate(order)))}
        keys = sorted(picked, key=lambda k: (rank.get(k[0], len(rank)), k[0], k[1]))
        out: list[SliceLine] = []
        # sinks and flow steps first when the budget forces a cut
        priority = {
            SliceRole.SINK: 0,
            SliceRole.SOURCE: 1,
            SliceRole.STEP: 1,
            SliceRole.CALLER: 2,
            SliceRole.CONTEXT: 3,
        }
        keep = set(sorted(keys, key=lambda k: priority[picked[k]])[: self.s.max_slice_lines])
        for key in keys:
            if key not in keep:
                continue
            text = self.repo.line(*key)
            if text is None or not text.strip():
                continue
            out.append(SliceLine(key[0], key[1], picked[key], text))
        return tuple(out), len(keep) < len(keys)
