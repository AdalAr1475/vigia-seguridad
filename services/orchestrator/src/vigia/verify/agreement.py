"""Agreement over k structured samples, Eq. (4) of the article.

    c(y) = (1/k) Σ_j 1[ŷ_j = y],   H = -Σ_y p̂(y) log p̂(y)

Samples with the same verdict tuple (verdict, CWE) belong to the same meaning group (exact semantic entropy for
structured outputs). A sample that failed schema validation or verification falls in the group ``REJECTED``: it
counts in k but can never be the published answer, so unsupported samples lower the agreement instead of vanishing.
"""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass

REJECTED: tuple[str, ...] = ("rejected",)


@dataclass(frozen=True, slots=True)
class Agreement:
    k: int
    winner: tuple[str, ...]
    c: float
    entropy: float
    distribution: dict[str, float]


def agreement(groups: Sequence[tuple[str, ...]]) -> Agreement:
    if not groups:
        raise ValueError("agreement needs at least one sample")
    k = len(groups)
    counts = Counter(groups)
    # deterministic tie-break: most frequent, then any supported group before REJECTED, then lexicographic
    winner = sorted(counts, key=lambda g: (-counts[g], g == REJECTED, g))[0]
    probs = {g: n / k for g, n in counts.items()}
    entropy = -sum(p * math.log(p) for p in probs.values() if p > 0)
    return Agreement(
        k=k,
        winner=winner,
        c=counts[winner] / k,
        entropy=entropy,
        distribution={"/".join(g): p for g, p in sorted(probs.items())},
    )
