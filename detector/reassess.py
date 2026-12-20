"""Read-only grouping and shift diagnostics. Does not allocate rows or fit a model."""
import argparse
from collections import Counter
from contextlib import closing
from functools import lru_cache
from ipaddress import ip_address
from itertools import combinations
import json
from pathlib import Path
import sqlite3
import struct

import numpy as np
from scipy.sparse import csr_matrix
from scipy.sparse.csgraph import connected_components

from detector.predict import check, digest
from detector.preprocessing import CLASSES, NUMERIC, CATEGORICAL, MISSING
from detector.validate import preflight, ROOT, DATABASE, save

PARTS = ("train", "validation")
RULES = ("uid", "signature", "flow")
FLOATS = struct.Struct(f"<{len(NUMERIC)}f")


def log(message):
    print(message, flush=True)


def suspect_uid(value):
    token = value.strip().lower()
    return token in (*MISSING, "unknown", "default", "undefined", "-1") or not token.strip("0")


@lru_cache(maxsize=8192)
def suspect_address(value):
    try:
        return ip_address(value).is_unspecified
    except ValueError:
        return True


def flow_flags(flow):
    a, b, proto = json.loads(flow)
    suspect = (proto in (*MISSING, None, "unknown_transport") or
               any(suspect_address(ip) or not 0 <= port <= 65535 for ip, port in (a, b)))
    return suspect, 0 in (a[1], b[1])


def graph_stats(*anchors):
    """A star for each repeated key preserves exactly its connectivity."""
    n = len(anchors[0])
    rows = np.arange(n, dtype=np.int32)
    targets = np.concatenate(anchors)
    sources = np.tile(rows, len(anchors))
    keep = targets != sources
    graph = csr_matrix((np.ones(int(keep.sum()), dtype=np.uint8),
                        (sources[keep], targets[keep])), shape=(n, n))
    count, membership = connected_components(graph, directed=False)
    sizes = np.bincount(membership)
    return dict(components=int(count), largest=int(sizes.max()), singletons=int((sizes == 1).sum()),
                successful_unions=n-int(count), largest_fraction=float(sizes.max()/n))


def graph_report(keys, uid_bad, flow_bad, zero, category, subtype):
    n = len(category)
    rows = np.arange(n, dtype=np.int32)
    result = {}
    for size in (1, 2, 3):
        for combo in combinations(RULES, size):
            name = "+".join(combo)
            log(f"Replaying {name} on {n:,} linked training rows")
            result[name] = graph_stats(*(keys[k] for k in combo))
    check(result["+".join(RULES)]["components"] == 1, "Full replay did not reconstruct component")
    # Removing one key may split a component or leave redundant paths. Effects do not add.
    lost = {k: n-result["+".join(r for r in RULES if r != k)]["largest"] for k in RULES}
    uid, sig, flow = (keys[k] for k in RULES)
    stats = {}
    for name, a in (("uid", uid), ("flow", flow), ("signature", sig)):
        sizes = np.bincount(a, minlength=n)
        stats[name] = dict(repeated_keys=int((sizes > 1).sum()),
                           rows_on_repeated_keys=int(sizes[sizes > 1].sum()))
        for other, b in (("uid", uid), ("flow", flow), ("signature", sig),
                         ("original_category", category), ("subtype", subtype)):
            if name == other:
                continue
            mixed = np.unique(a[b != b[a]])
            stats[name]["multiple_" + other] = dict(keys=len(mixed), rows=int(sizes[mixed].sum()))
    diagnostics = {}
    for name, mask, key in (("suspect_uid", uid_bad, "uid"), ("suspect_flow", flow_bad, "flow"),
                            ("zero_port", zero, "flow"), ("suspect_or_zero", flow_bad | zero, "flow")):
        altered = dict(keys)
        altered[key] = np.where(mask, rows, keys[key])
        diagnostics[name] = dict(rows=int(mask.sum()), keys=int(np.unique(keys[key][mask]).size),
                                 **graph_stats(*altered.values()))
    diagnostics["all_flags"] = graph_stats(np.where(uid_bad, rows, uid), sig,
                                            np.where(flow_bad | zero, rows, flow))
    return dict(rows=n, combinations=result, loss_from_largest_on_removal=lost,
                key_reuse=stats, suppress_flagged_links_only=diagnostics)


def compare_counts(a, b):
    counts = {}
    for k in sorted(set(a) | set(b), key=str):
        name = "(missing)" if k is None else k
        counts[name] = [a[k], b[k], a[k]/a.total(), b[k]/b.total()]
    return dict(values=counts, total_variation=sum(abs(r[2]-r[3]) for r in counts.values()) / 2)


def compare_numeric(a, b):
    """Describe original pre-imputation values at the stored float32 precision."""
    def describe(x):
        return dict(quantiles=np.quantile(x, [.05, .25, .5, .75, .95]).tolist(),
                    zero_share=float(np.mean(x == 0)))
    # Exact empirical KS distance. No iid p-value for dependent observations.
    a, b = np.sort(a), np.sort(b)
    ks = 0.0
    for grid in (np.unique(a), np.unique(b)):
        diff = np.searchsorted(a, grid, side="right")/len(a) - np.searchsorted(b, grid, side="right")/len(b)
        ks = max(ks, float(np.abs(diff).max()))
    return dict(train=describe(a), validation=describe(b), ks=ks)


def group_profile(sizes):
    x = np.array(list(sizes.values()))
    return dict(groups=len(x), rows=int(x.sum()), max=int(x.max()), mean=float(x.mean()),
                median=float(np.median(x)), p95=float(np.quantile(x,.95)),
                p99=float(np.quantile(x,.99)), singletons=int((x == 1).sum()))


def diagnose(db, splits):
    group_sizes = {p: Counter() for p in PARTS}
    for p, group, n in db.execute("""SELECT part,component,count(*) FROM assigned
                    WHERE part IN ('train','validation') GROUP BY part,component"""):
        group_sizes[p][group] = n
    for p in PARTS:
        check(group_sizes[p].total() == splits[p]["rows"] and len(group_sizes[p]) == splits[p]["groups"],
              "Unexpected development group counts")
    check(group_sizes["train"].keys().isdisjoint(group_sizes["validation"]), "Shared component")
    largest, n = group_sizes["train"].most_common(1)[0]
    keys = {k: np.empty(n, dtype=np.int32) for k in RULES}
    seen = {k: {} for k in RULES}
    uid_bad, flow_bad, zero = (np.empty(n, dtype=bool) for _ in range(3))
    original, sub = (np.empty(n, dtype=np.int32) for _ in range(2))
    names = [{}, {}]
    counts = {p: Counter() for p in PARTS}
    matrices = {p: np.empty((splits[p]["rows"], len(NUMERIC)), dtype=np.float32) for p in PARTS}
    labels = {p: np.empty(splits[p]["rows"], dtype=np.int8) for p in PARTS}
    fields = (*CATEGORICAL, "subtype", "original")
    distributions = {c: {p: {f: Counter() for f in fields} for p in PARTS} for c in ("all", *CLASSES)}
    categories = {}
    i = 0
    # Signatures are stage 04's missing mask, 12 little-endian floats, then two JSON strings.
    for number, record in enumerate(db.execute("""SELECT part, component, uid, signature, flow,
            target, original, subtype FROM assigned WHERE part IN ('train','validation')"""), 1):
        p, group, uid, sig, flow, target, source, subtype = record
        if number % 100000 == 0:
            log(f"Read {number:,} development records")
        check(not any(sig[:len(NUMERIC)]), "Unexpected missing numeric values in audited data")
        offset = counts[p].total()
        matrices[p][offset] = FLOATS.unpack_from(sig, len(NUMERIC))
        labels[p][offset] = CLASSES.index(target)
        counts[p][target] += 1
        suffix = sig[len(NUMERIC)+FLOATS.size:]
        if suffix not in categories:
            categories[suffix] = json.loads(suffix)
        for c in ("all", target):
            bucket = distributions[c][p]
            for f, value in zip(fields, (*categories[suffix], subtype, source), strict=True):
                bucket[f][value] += 1
        if group == largest:
            for k, value in zip(RULES, (uid, sig, flow)):
                keys[k][i] = seen[k].setdefault(value, i)
            uid_bad[i] = suspect_uid(uid)
            anchor = keys["flow"][i]
            if anchor == i:
                flow_bad[i], zero[i] = flow_flags(flow)
            else:
                flow_bad[i], zero[i] = flow_bad[anchor], zero[anchor]
            original[i] = names[0].setdefault(source, len(names[0]))
            sub[i] = names[1].setdefault(subtype, len(names[1]))
            i += 1
    check(i == n and all(counts[p] == splits[p]["classes"] for p in PARTS), "Development counts changed")
    del seen
    graph = graph_report(keys, uid_bad, flow_bad, zero, original, sub)
    shifts = {}
    for c, strata in distributions.items():
        log(f"Comparing features for {c}")
        shifts[c] = {k: compare_counts(strata["train"][k], strata["validation"][k]) for k in fields}
        for j, k in enumerate(NUMERIC):
            def values(p):
                col = matrices[p][:, j]
                return col if c == "all" else col[labels[p] == CLASSES.index(c)]
            shifts[c][k] = compare_numeric(values("train"), values("validation"))
    return dict(graph=graph, distributions=shifts, classes=compare_counts(*counts.values()),
                group_sizes={p: group_profile(group_sizes[p]) for p in PARTS},
                count_layout=["train_n", "validation_n", "train_share", "validation_share"],
                quantile_percentiles=[5,25,50,75,95])


def render(report):
    graph = report["graph"]
    lines = ["# Development-only reassessment", "", "Inside the largest stored training component",
             "", "Rules | Components | Largest | Singletons | Successful unions",
             "---|---:|---:|---:|---:"]
    for k, r in graph["combinations"].items():
        lines.append(f"{k} | {r['components']:,} | {r['largest']:,} | {r['singletons']:,} | {r['successful_unions']:,}")
    lines += ["", "Rows lost from the largest fragment when each rule is omitted (non-additive)",
              str(graph["loss_from_largest_on_removal"]), "", "## Reuse and identifier sensitivity", ""]
    for k, r in graph["key_reuse"].items():
        lines.append(f"- {k} · {r['repeated_keys']:,} repeated keys. "
                     f"{r['multiple_original_category']['keys']:,} span original categories, "
                     f"{r['multiple_subtype']['keys']:,} span subtypes.")
    r = graph["key_reuse"]["flow"]["multiple_uid"]
    lines += [f"- {r['keys']:,} five-tuples span UIDs, covering {r['rows']:,} records.",
              "- No timestamps or run IDs. These counts cannot establish separate experiments.",
              "", "Suppressing suspect links in memory only", ""]
    for k, r in graph["suppress_flagged_links_only"].items():
        lines.append(f"- {k} · {r.get('rows','combined')} flagged rows, largest fragment {r['largest']:,}")
    lines += ["", "## Group sizes", ""]
    for p, r in report["group_sizes"].items():
        lines.append(f"- {p} · {r['groups']:,} groups, median {r['median']:g}, "
                     f"p95 {r['p95']:g}, max {r['max']:,}, singletons {r['singletons']:,}")
    lines += ["", "## Distribution shifts", "",
              "Numeric distance is KS. Categorical distance is total variation. Both range from 0 to 1.",
              "", "Field | All | " + " | ".join(CLASSES), "---|" + "|".join(["---:"]*6)]
    strata = report["distributions"]
    for key in strata["all"]:
        measure = "ks" if key in NUMERIC else "total_variation"
        lines.append(key + " | " + " | ".join(f"{r[key][measure]:.3f}" for r in strata.values()))
    for k, stats in (("Class", report["classes"]), ("Subtype", strata["all"]["subtype"])):
        lines += ["", f"{k} | Train n | Train share | Validation n | Validation share", "---|---:|---:|---:|---:"]
        for name, (a,b,x,y) in stats["values"].items():
            lines.append(f"{name} | {a:,} | {x:.2%} | {b:,} | {y:.2%}")
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", default="links")
    args = parser.parse_args()
    if not args.run.isalnum():
        parser.error("Use a new alphanumeric run name")
    out = ROOT / "local/reassessment" / args.run
    out.mkdir(parents=True, exist_ok=False)
    prepared = ROOT / "local/prepare/stage04"
    hashes, _, m = preflight(prepared, ROOT / "local/train/stage05/detector")
    splits = json.loads((prepared / "group_report.json").read_text())["splits"]
    check(digest(prepared / "group_report.json") == hashes["group_report.json"], "Group report mismatch")
    db_path = prepared / DATABASE
    log("Checking preparation fingerprint. No reallocation or fitting.")
    check(digest(db_path) == hashes[DATABASE], "Preparation database mismatch")
    with closing(sqlite3.connect(db_path.as_uri()+"?mode=ro&immutable=1", uri=True)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA temp_store=FILE")
        result = diagnose(db, {p: splits[p] for p in PARTS})
    result.update(model_id=m["model_id"], database_sha256=hashes[DATABASE], code_sha256=digest(Path(__file__)))
    save(out / "diagnostics.json", result)
    (out / "summary.md").write_text(render(result), encoding="utf-8")
    save(out / "SUCCESS", {name: digest(out/name) for name in ("summary.md", "diagnostics.json")})
    log(f"SUCCESS: {out / 'summary.md'}")


if __name__ == "__main__":
    main()
