"""Full-test analysis of saved scores only. No prediction or calibration fitting."""
import csv
import math
import numpy as np
from sklearn.metrics import roc_auc_score

from detector.predict import check
from detector.preprocessing import CLASSES
from detector.validation_metrics import reliability, disagreement_table
from heldout.results import binary


def cluster_interval(point, influence, nclusters, low=0, high=1):
    if nclusters<2:
        return None
    se = math.sqrt(nclusters/(nclusters-1)*float(np.sum(influence**2)))
    return [max(low,point-1.96*se),min(high,point+1.96*se)] if se else None


def bands(d,errors,groups):
    keys,idx = np.unique(groups,return_inverse=True)
    result,inf,used = [],[],[]
    for name,mask in (("0",d==0),("(0, 0.25]",(d>0)&(d<=.25)),(">0.25",d>.25)):
        n = int(mask.sum())
        k = int((mask & errors).sum())
        rate = k/n if n else None
        counts = np.bincount(idx[mask],minlength=len(keys))
        misses = np.bincount(idx[mask & errors],minlength=len(keys))
        used.append(counts>0)
        g = int(used[-1].sum())
        inf.append((misses-rate*counts)/n if n else None)
        result.append(dict(band=name,n=n,errors=k,rate=rate,components=g,
                           ci95=cluster_interval(rate,inf[-1],g) if n else None))
    delta = ci = None
    if inf[0] is not None and inf[2] is not None:
        delta = result[2]["rate"]-result[0]["rate"]
        if min(result[i]["components"] for i in (0,2))>=2:
            bounds = cluster_interval(delta,inf[2]-inf[0],int((used[2]|used[0]).sum()),-1,1)
            ci = [100*b for b in bounds] if bounds else None
    return dict(bands=result,high_minus_zero_pp=100*delta if delta is not None else None,
                difference_ci95_pp=ci)


def full_test(path,metrics,subset):
    n = metrics["full"]["rows"]
    y = np.empty(n,dtype=int)
    g = np.empty(n,dtype=np.int64)
    d,raw,adjusted = np.empty((3,n))
    scores = np.empty((n,len(CLASSES)))
    remaining = dict(subset)
    previous = ""
    count = 0
    with path.open(encoding="utf-8",newline="") as f:
        for i,row in enumerate(csv.DictReader(f)):
            rid = row["record_id"]
            check(i<n and rid>previous, "Full-test ordering or length mismatch")
            previous = rid
            if rid in remaining:
                check(remaining.pop(rid)==row,"Paired RF reference differs from full-test output")
            y[i],g[i] = CLASSES.index(row["scenario"]),int(row["group_id"])
            scores[i] = [float(row["score_"+c]) for c in CLASSES]
            votes = [int(row["votes_"+c]) for c in CLASSES]
            d[i] = float(row["disagreement"])
            raw[i],adjusted[i] = float(row["raw_attack"]),float(row["sigmoid_attack"])
            check(sum(votes)==50 and math.isclose(d[i],1-max(votes)/50)
                  and CLASSES[scores[i].argmax()]==row["predicted"],"Inconsistent RF record")
            count += 1
    check(count==n and not remaining and np.allclose(scores.sum(axis=1),1)
          and np.allclose(1-scores[:,0],raw),"Saved score mismatch")
    error = y!=scores.argmax(axis=1)
    check(int((~error).sum())==metrics["full"]["correct"],"RF totals differ")
    _,idx,sizes = np.unique(g,return_inverse=True,return_counts=True)
    weights = 1/sizes[idx]
    h1 = bands(d,error,g)
    h1["components"] = len(sizes)
    h1["equal_component"] = disagreement_table(np.ones(n,dtype=bool),d,error,weights)
    h1["by_class"] = {c:bands(d[y==k],error[y==k],g[y==k]) for k,c in enumerate(CLASSES)}
    h1["by_score_bin"] = metrics["h1"]["by_score_decile"]
    both = len(np.unique(error))==2
    h1["auc"] = float(roc_auc_score(error,d)) if both else None
    h1["equal_component_auc"] = float(roc_auc_score(error,d,sample_weight=weights)) if both else None
    h1["interval_method"] = ("95% normal intervals from component sums of ratio influences, "
                             "including covariance for the contrast. Degenerate intervals unavailable.")
    brier = float(np.square(scores-np.eye(len(CLASSES))[y]).sum(axis=1).mean())
    return dict(classification=metrics["full"],multiclass_brier=brier,
                confidence=reliability(scores.max(axis=1),~error),
                one_vs_rest={c:reliability(scores[:,j],y==j) for j,c in enumerate(CLASSES)},
                binary=dict(raw=binary(y,raw),sigmoid=binary(y,adjusted)),h1=h1)


def chart(result):
    svg = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 760 390" width="760" height="390">',
           '<rect width="760" height="390" fill="white"/><g font-family="Arial" fill="#19304a">',
           '<text x="30" y="32" font-size="20">H1 · Tree disagreement and RF error (secondary)</text>']
    for tick in range(0,101,25):
        y = 300-2.25*tick
        svg += [f'<path d="M76 {y}H730" stroke="#dbe4ed"/>',
                f'<text x="66" y="{y+5}" text-anchor="end">{tick}%</text>']
    for i,r in enumerate(result["bands"]):
        x = 185+210*i
        if r["rate"] is not None:
            h = 225*r["rate"]
            svg.append(f'<rect x="{x-52}" y="{300-h}" width="104" height="{h}" fill="#247d82"/>')
            top = 300-h
            if r["ci95"]:
                bottom,top = [300-225*v for v in r["ci95"]]
                svg.append(f'<path d="M{x} {top}V{bottom}m-8 0h16 M{x-8} {top}h16" stroke="#152841" stroke-width="2"/>')
            svg.append(f'<text x="{x}" y="{top-8}" text-anchor="middle">{r["rate"]:.2%}</text>')
        label = r["band"].replace(">","&gt;")
        svg.append(f'<text x="{x}" y="324" text-anchor="middle">{label} · n={r["n"]:,}</text>')
    svg.append('<text x="30" y="370" font-size="14">Whiskers show 95% component-adjusted intervals where estimable.</text></g></svg>')
    return "\n".join(svg).encode()
