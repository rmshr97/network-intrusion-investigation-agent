"""A targeted, deterministic paired sample. No disagreement inputs."""
import hashlib
from collections import Counter

import numpy as np

from detector.predict import check
from detector.preprocessing import CLASSES


def rank(seed, purpose, rid):
    return hashlib.sha256(f"{seed}/{purpose}/{rid}".encode("ascii")).digest()


def select(ids, y, predicted, gaps, groups, seed=42):
    """Round-robin cells, with shortages first reallocated within RF outcome."""
    n = len(ids)
    check(n >= 20 and len(set(ids)) == n, "Need at least 20 unique cases")
    size = min(40, n)
    error = predicted != y
    cells = [(c, wrong) for c in range(len(CLASSES)) for wrong in (True, False)]
    pools = {cell: [] for cell in cells}
    for i in range(n):
        pools[int(y[i]), bool(error[i])].append(i)
    check(all(pools[c, True] or pools[c, False] for c in range(len(CLASSES))),
          "Missing required class")
    counts = Counter()
    used, components, audit = set(), set(), {}
    keys = [rank(seed, "draw", rid) for rid in ids]
    for pool in pools.values():
        pool.sort(key=keys.__getitem__)

    def available(cell):
        return counts[cell] < len(pools[cell])

    def take(cell):
        pool = pools[cell]
        fresh = [i for i in pool if i not in used and groups[i] not in components]
        candidates = fresh or [i for i in pool if i not in used]
        difficult = not counts[cell]
        i = min(candidates, key=lambda j: (gaps[j], keys[j])) if difficult else candidates[0]
        audit[i] = dict(draw=len(used)+1, new_component=bool(fresh),
                        reason="minimum raw score gap" if difficult else "seeded draw")
        used.add(i)
        components.add(groups[i])
        counts[cell] += 1

    for _ in range(4):
        for cell in cells:
            if len(used) < size and available(cell):
                take(cell)
    while len(used) < size:
        # Prioritise the smaller RF stratum, then the least represented class.
        def priority(cell):
            c, wrong = cell
            return (sum(counts[k] for k in cells if k[1] == wrong),
                    counts[c, True] + counts[c, False], counts[cell], cells.index(cell))
        take(min(filter(available, cells), key=priority))

    ordered = sorted(used, key=lambda i: rank(seed, "order", ids[i]))
    cases = [dict(record_id=ids[i], order="AB" if j % 2 == 0 else "BA", **audit[i])
             for j, i in enumerate(ordered)]
    strata = [dict(scenario=CLASSES[c], rf_error=w, population=len(pools[c,w]),
                   selected=counts[c,w]) for c,w in cells]
    errors = int(error[ordered].sum())
    return ordered, dict(cases=cases, strata=strata, components=len(components),
                         correct=size-errors, errors=errors, population_errors=int(error.sum()),
                         no_misclassifications=not bool(error.any()),
                         h3_limited=min(errors, size-errors) < 20,
                         h3_contrast_defined=0 < errors < size,
                         bias="Targeted by scenario, RF correctness, component and margin. "
                              "Do not infer prevalence or population performance.")
