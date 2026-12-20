"""Deterministic whole-component grouping and allocation for the offline preparation."""
from array import array
from collections import Counter
from random import Random

from detector.preprocessing import CLASSES

RATIOS = {"train": 0.70, "validation": 0.15, "test": 0.15}
SEED = 42
MAX_SIZE_DRIFT = 0.05
MIN_TEST_GROUPS = 20


class Components:
    """Union by size. Negative entries store the size at a root."""
    def __init__(self, n):
        self.parent = array("i", [-1]) * (n + 1)

    def root(self, x):
        p = self.parent
        while p[x] >= 0:
            if p[p[x]] >= 0:
                p[x] = p[p[x]]
            x = p[x]
        return x

    def join(self, a, b):
        a, b = self.root(a), self.root(b)
        if a == b:
            return
        if self.parent[a] > self.parent[b]:
            a, b = b, a
        self.parent[a] += self.parent[b]
        self.parent[b] = a


def link_records(db):
    """Never use a target to decide whether two records belong together."""
    n = db.execute("SELECT count(*) FROM records").fetchone()[0]
    components = Components(n)
    for field in ("uid", "flow", "signature"):
        print(f"Linking shared {field} keys", flush=True)
        previous = None
        for key, idx in db.execute(f"SELECT {field}, id FROM records ORDER BY {field}, id"):
            if key == previous:
                components.join(first, idx)
            else:
                first, previous = idx, key
    db.execute("CREATE TABLE members(id INTEGER PRIMARY KEY, component INTEGER NOT NULL)")
    db.executemany("INSERT INTO members VALUES (?,?)",
                   ((i, components.root(i)) for i in range(1, n+1)))
    # Mixed labels are diagnostics only. Keep every distinct row.
    diagnostics = {}
    for field in ("original", "target", "subtype"):
        print(f"Checking mixed vectors by {field}", flush=True)
        count, rows = db.execute(f"""
            SELECT count(*), coalesce(sum(n),0) FROM (
                SELECT count(*) AS n FROM records
                GROUP BY signature HAVING count(DISTINCT {field}) > 1)""").fetchone()
        diagnostics[field] = dict(mixed_vectors=count, rows=rows)
    return diagnostics


def allocate(groups):
    """Largest first, minimising the change in squared fractional allocation error.

    Each entry is (component, five class counts). Include total size as a sixth
    objective. Seeded tie order is independent of source or class order.
    """
    totals = [sum(counts[i] for _, counts in groups) for i in range(len(CLASSES))]
    support = [sum(counts[i] > 0 for _, counts in groups) for i in range(len(CLASSES))]
    total = sum(totals)
    if not total:
        raise ValueError("No records to split")
    rng = Random(SEED)
    rng.shuffle(groups)
    groups.sort(key=lambda g: sum(g[1]), reverse=True)
    used = {p: [0] * (len(CLASSES)+1) for p in RATIOS}
    group_counts = Counter()
    class_groups = {p: Counter() for p in RATIOS}
    denom = totals + [total]
    remaining = support.copy()
    assignment = []
    for component, counts in groups:
        weights = [(i, c) for i, c in enumerate(counts) if c]
        # Reserve the last available groups for partitions still missing a class.
        scarce = [i for i, _ in weights if remaining[i] <= len(RATIOS)
                  and remaining[i] <= sum(used[p][i] == 0 for p in RATIOS)]
        for i, _ in weights:
            remaining[i] -= 1
        weights.append((len(CLASSES), sum(counts)))
        # Increment for adding fraction f to a bin currently off target by d
        # is (d+f)^2 - d^2. The f^2 term is identical for each candidate.
        def change(part):
            return sum((used[part][i] / denom[i] - RATIOS[part]) * c / denom[i]
                       for i, c in weights)

        part = min(RATIOS, key=lambda p: (sum(used[p][i] > 0 for i in scarce), change(p)))
        for i, c in weights:
            used[part][i] += c
            if i < len(CLASSES):
                class_groups[part][CLASSES[i]] += 1
        group_counts[part] += 1
        assignment.append((component, part))

    errors, splits = [], {}
    for i, k in enumerate(CLASSES):
        if support[i] < len(RATIOS):
            errors.append(f"{k} has only {support[i]} components, need at least three")
    for part, ratio in RATIOS.items():
        n = used[part][-1]
        counts = dict(zip(CLASSES, used[part][:-1]))
        splits[part] = dict(rows=n, fraction=n/total, classes=counts,
                            groups=group_counts[part], groups_per_class=class_groups[part])
        missing = [k for k, count in counts.items() if not count]
        if missing:
            errors.append(f"{part} missing classes {missing}")
        if abs(n/total-ratio) > MAX_SIZE_DRIFT + 1e-12:
            errors.append(f"{part} size {n/total:.2%} outside target by over five percentage points")
    if group_counts["test"] < MIN_TEST_GROUPS:
        errors.append(f"Test has fewer than {MIN_TEST_GROUPS} distinct components")
    diagnostics = dict(seed=SEED, targets=RATIOS, max_size_drift=MAX_SIZE_DRIFT,
                       components=len(groups), class_support_groups=dict(zip(CLASSES, support)),
                       largest_components=[dict(size=sum(c), classes=dict(zip(CLASSES, c)))
                                           for _, c in groups[:10]],
                       splits=splits, errors=errors)
    return assignment, diagnostics


def plan(db):
    # Keep only one five-count tuple per component in memory.
    columns = ", ".join("sum(target=?)" for _ in CLASSES)
    rows = db.execute(f"""SELECT component, {columns} FROM records JOIN members USING(id)
                          GROUP BY component ORDER BY component""", CLASSES)
    return allocate([(row[0], row[1:]) for row in rows])


def save_plan(db, assignment):
    db.execute("CREATE TABLE allocation(component INTEGER PRIMARY KEY, part TEXT NOT NULL)")
    db.executemany("INSERT INTO allocation VALUES (?,?)", assignment)
    db.execute("""CREATE VIEW assigned AS SELECT * FROM records
                  JOIN members USING(id) JOIN allocation USING(component)""")
