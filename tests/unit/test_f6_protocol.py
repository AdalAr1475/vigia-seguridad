"""Guard against evidence leakage, unmatched controls and unmeasured seed duplication."""

import json

import pytest

from experiments.analysis.paired import comparisons
from experiments.datasets.collect_ablations import dynamic_confirmation
from experiments.datasets.collect_d4_replay import episodes
from experiments.datasets.collect_retrieval import HistoricalIndex
from experiments.datasets.collect_vote import Verdict, predict
from experiments.run import run


def test_retrieval_uses_only_prior_unrelated_fixes():
    case = {"commit": "sample", "code": "length check", "project": "own", "cve": ["excluded"]}
    base = {"repo": "other", "cve": "eligible", "published": "2010-01-01", "fixed": "2010-01-01", "text": "length"}
    docs = [
        dict(base, commit="old"),
        dict(base, commit="same-date", fixed="2011-01-01"),
        dict(base, commit="later-publication", published="2012-01-01"),
        dict(base, commit="own-project", repo="own"),
        dict(base, commit="same-cve", cve="excluded"),
    ]
    index = HistoricalIndex({"cutoff": "2020-01-01", "dates": {"sample": "2011-01-01"}, "docs": docs})
    day, matches = index.retrieve(case)
    assert day == "2011-01-01"
    assert [m["commit"] for m in matches] == ["old"]


def test_b4_comparison_requires_identical_labelled_cases():
    rec = {"case": "a", "expected_playbooks": [], "selected_playbooks": []}
    control = ("rq2", "b5", 0, "D4")
    other = ("rq2", "b4", 0, "D4")
    (report,) = comparisons({control: [rec], other: [dict(rec, selected_playbooks=["invalid"])]})
    assert (report["reference"], report["n"], report["test"]) == ("b5", 1, "McNemar")
    assert comparisons({control: [rec], other: [dict(rec, case="b")]}) == []
    with pytest.raises(ValueError, match="labels"):
        comparisons({control: [rec], other: [dict(rec, expected_playbooks=["x"])]})


def test_observed_keeps_only_measured_seeds(tmp_path):
    path = tmp_path / "input.json"
    rec = {"case": "a", "rq": "rq1", "config": "b3", "dataset": "D2", "seed": 3, "label": True, "prediction": None}
    path.write_text(json.dumps({"source": "record", "license": "local", "records": [rec]}))
    run(path, tmp_path, "all", "all", "observed", 1)
    files = json.loads((tmp_path / "f6-manifest.json").read_bytes())["files"]
    assert list(files) == ["rq1/b3/3.json"]


def test_without_confirmation_preserves_group_counts():
    for scan in dynamic_confirmation():
        pre = scan["without_dynamic_confirmation"]
        post = scan["observed"]
        assert sum(pre.values()) == sum(post.values())
        assert pre["adjudicated"] == sum(post.get(k, 0) for k in ("adjudicated", "confirmed", "reachable"))


def test_sensor_replay_is_balanced_and_event_ids_do_not_disclose_labels():
    schedule = list(episodes(0))
    assert len(schedule) == len({case for case, *_ in schedule}) == 150
    assert sum(not events for _, _, events, *_ in schedule) == 30
    for ordinal, (case, _, _, _, _, stream) in enumerate(schedule):
        assert stream[0][1]["request_id"] == f"0-{ordinal:03}"
        assert case not in json.dumps(stream)


def test_identical_labels_cannot_pair_different_sensor_inputs():
    a = {"case": "a", "expected_playbooks": [], "selected_playbooks": [], "input_sha256": "a"}
    with pytest.raises(ValueError, match="sensor inputs"):
        comparisons({("rq2", "b4", 0, "D4"): [a], ("rq2", "b5", 0, "D4"): [dict(a, input_sha256="b")]})


def test_vote_replay_keeps_rejected_samples_in_denominator():
    claim = Verdict(vulnerable=True, line=1, identifier="foo", confidence=0.9)
    samples = [(claim, False), (claim, True)]
    assert predict(samples, 0.6, verify=True) is None
    assert predict(samples, 0.6, verify=False) is True
