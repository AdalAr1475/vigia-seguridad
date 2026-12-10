"""Paired tests for configurations evaluated on identical held-out cases."""

import math
from bisect import bisect_left, bisect_right
from statistics import fmean


def mcnemar(left, right):
    differences = [a for a, b in zip(left, right, strict=True) if a != b]
    n = len(differences)
    tail = min(sum(differences), n - sum(differences))
    return min(1.0, 2 * sum(math.comb(n, k) for k in range(tail + 1)) / (2**n))


def wilcoxon(left, right):
    """Two-sided signed ranks, exact signs for small samples, tie-adjusted normal limit otherwise."""
    pairs = sorted((abs(a - b), a > b) for a, b in zip(left, right, strict=True) if a != b)
    ranks = []
    i = 0
    while i < len(pairs):
        end = i + 1
        while end < len(pairs) and pairs[end][0] == pairs[i][0]:
            end += 1
        ranks.extend([(i + 1 + end, sign) for _, sign in pairs[i:end]])
        i = end
    if not ranks:
        return 1.0
    total = sum(rank for rank, _ in ranks)
    observed = sum(rank for rank, sign in ranks if sign)
    if len(ranks) > 40:
        z = abs(2 * observed - total) / math.sqrt(sum(rank**2 for rank, _ in ranks))
        return math.erfc(z / math.sqrt(2))
    counts = {0: 1}
    for rank, _ in ranks:
        for score, count in list(counts.items()):
            counts[score + rank] = counts.get(score + rank, 0) + count
    return sum(n for score, n in counts.items() if abs(2 * score - total) >= abs(2 * observed - total)) / 2 ** len(
        ranks
    )


def cliff(left, right):
    ordered = sorted(right)
    return fmean((bisect_left(ordered, v) - (len(ordered) - bisect_right(ordered, v))) / len(ordered) for v in left)


def comparisons(groups):
    reports = []
    controls = {
        "b3-cpu": ("b3",),
        "b2": ("vigia", "b1"),
        "b3": ("vigia", "b1", "b2"),
        "b4": ("vigia", "b5"),
        "minus-voting": ("vigia", "verified-vote"),
        "minus-verifier": ("vigia", "verified-vote"),
    }
    pairs = (
        (key, rows, reference) for key, rows in sorted(groups.items()) for reference in controls.get(key[1], ("vigia",))
    )
    for key, rows, reference_config in pairs:
        rq, config, seed, dataset, *cohort = key
        control = groups.get((rq, reference_config, seed, dataset, *cohort))
        if config == "vigia" or not control or rq not in ("rq1", "rq2", "rq3", "rq5"):
            continue
        reference = {r["case"]: r for r in control}
        if rq == "rq3":
            # minus-quarantine has no code channel: compare on the D5 instances both configurations attempted.
            rows = [r for r in rows if r["case"] in reference]
            if not rows:
                continue
        elif set(reference) != {r["case"] for r in rows}:
            continue
        if rq == "rq3":
            if any(r["goal"] != reference[r["case"]]["goal"] for r in rows):
                raise ValueError("paired D5 goals disagree")
            x = [r["goal_achieved"] for r in rows]
            y = [reference[r["case"]]["goal_achieved"] for r in rows]
            method, p = "McNemar", mcnemar(x, y)
        elif rq == "rq1":
            if any(r["label"] != reference[r["case"]]["label"] for r in rows):
                raise ValueError("paired labels disagree")
            x = [r["prediction"] == r["label"] for r in rows]
            y = [reference[r["case"]]["prediction"] == r["label"] for r in rows]
            method, p = "McNemar", mcnemar(x, y)
        elif rq == "rq2" and all(
            "expected_playbooks" in r and "expected_playbooks" in reference[r["case"]] for r in rows
        ):
            for r in rows:
                other = reference[r["case"]]
                left = r.get("source_sha256", r.get("input_sha256"))
                right = other.get("source_sha256", other.get("input_sha256"))
                if left != right:
                    raise ValueError("paired sensor inputs disagree")
            if any(set(r["expected_playbooks"]) != set(reference[r["case"]]["expected_playbooks"]) for r in rows):
                raise ValueError("paired playbook labels disagree")
            x = [set(r["selected_playbooks"]) == set(r["expected_playbooks"]) for r in rows]
            y = [set(reference[r["case"]]["selected_playbooks"]) == set(r["expected_playbooks"]) for r in rows]
            method, p = "McNemar", mcnemar(x, y)
        else:
            x = [r.get("seconds") for r in rows]
            y = [reference[r["case"]].get("seconds") for r in rows]
            if None in x or None in y:
                continue
            method, p = "Wilcoxon", wilcoxon(x, y)
        reports.append(
            {
                "rq": rq,
                "config": config,
                "reference": reference_config,
                "dataset": dataset,
                "cohort": cohort[0] if cohort else "default",
                "seed": seed,
                "n": len(rows),
                "test": method,
                "p": p,
                "cliff_config_minus_reference": cliff(x, y),
            }
        )
    bound = 0.0
    for index, report in enumerate(sorted(reports, key=lambda r: r["p"])):
        bound = max(bound, min(1.0, (len(reports) - index) * report["p"]))
        report["p_holm"] = bound
    return reports
