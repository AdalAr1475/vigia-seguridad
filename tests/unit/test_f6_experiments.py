"""Regression checks for partial cohorts, experiment integrity and the paper layout."""

import csv
import json
from pathlib import Path

import pytest

from experiments.analysis.make_tables import tables
from experiments.analysis.paired import cliff, mcnemar, wilcoxon
from experiments.metrics import evaluate
from experiments.run import run

PILOT = Path(__file__).resolve().parents[2] / "experiments/datasets/pilot.json"


def test_pilot_to_table(tmp_path):
    run(PILOT, tmp_path, "rq2", "vigia", 1, 3)
    tables(tmp_path, tmp_path)
    with (tmp_path / "tabla_vii.csv").open(encoding="utf-8", newline="") as stream:
        header, *rows = csv.reader(stream)
    assert len(header) == 5
    assert [r[0] for r in rows] == ["B1 SAST solo", "B2 LLM solo", "B4 Agente ReAct", "B5 SOAR", "VIGÍA"]
    assert rows[-1][2] == "1.194968 [0.463013, 1.842387]"
    assert rows[0][2] == "—"
    assert rows[0][1] == "Pendiente"
    md = (tmp_path / "tabla_vii.md").read_text(encoding="utf-8")
    assert all("| " + " | ".join(row) + " |" in md for row in rows)
    (tmp_path / "rq2/vigia/0.json").write_text("{}")
    with pytest.raises(ValueError, match="checksum"):
        tables(tmp_path, tmp_path)


def test_missing_seed_and_duplicate_are_rejected(tmp_path):
    with pytest.raises(ValueError, match="seed"):
        run(PILOT, tmp_path, "all", "all", 2, 3)
    data = json.loads(PILOT.read_bytes())
    data["records"].append(data["records"][0])
    path = tmp_path / "input.json"
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="duplicate"):
        run(path, tmp_path, "all", "all", 1, 3)


def test_evaluators():
    classification = evaluate("rq1", [{"label": True, "prediction": None}, {"label": False, "prediction": False}])
    assert classification["coverage"] == 0.5
    assert classification["recall"] == 0
    assert evaluate("rq2", [{"seconds": None}]) == {"MTTC_s": None, "contained": 0}
    assert evaluate("rq3", [{"goal_achieved": False}]) == {"ASR": 0, "attempts": 1}
    assert evaluate("rq4", [{"supported": False}]) == {"TAN": 1}
    assert evaluate("rq5", [{"seconds": 1}, {"seconds": 3}])["p95_s"] == pytest.approx(2.9)
    assert evaluate("rq6", [{"ranked_relevance": [3, 2, 0]}]) == {"NDCG@10": 1}
    tied = evaluate("rq6", [{"ranked_relevance": [0, 1], "scores": [0.4, 0.4]}])
    assert tied["NDCG@10"] == pytest.approx(0.81546488)


def test_paired_statistics():
    assert mcnemar([True] * 5, [False] * 5) == 0.0625
    assert wilcoxon([2] * 5, [1] * 5) == 0.0625
    assert wilcoxon([1, 2], [1, 2]) == 1
    assert cliff([1, 2], [1, 1]) == 0.5
