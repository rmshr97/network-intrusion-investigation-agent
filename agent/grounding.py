"""Evidence checks that need neither model weights nor evaluator truth."""
from functools import lru_cache
import math

from detector.frozen import METHOD
from detector.preprocessing import CLASSES, FEATURES, NUMERIC, parse, transform
from evidence import knowledge as kb, tools
from evidence.contracts import payload, adjusted, near, expected_unit
from local_llm import config as cfg
from local_llm.adapter import rf_view, require


@lru_cache(maxsize=1)
def assets():
    base = tools.RELEASE
    manifest = kb.read(base/"manifest.json")
    from detector.frozen import freeze_id
    from detector.predict import digest
    require(freeze_id(manifest)==cfg.FREEZE and manifest["model_id"]==cfg.RF
            and digest(base/"calibration.json")==manifest["calibration_sha256"], "Release changed")
    model = kb.read(base/"detector/manifest.json")
    prep = base/"detector/preprocessing.json"
    require(digest(base/"detector/manifest.json")==manifest["rf_manifest_sha256"]
            and digest(prep)==model["sha256"]["preprocessing.json"], "Changed RF transform")
    return tools._reference(), kb.read(prep), kb.read(base/"calibration.json")


@lru_cache(maxsize=1)
def sources():
    return {kb.passage_id(s):s for s in kb.reviewed_sources()}


def inspection(case, args, b):
    ref = assets()[0]
    obs = tools.validate_case(case)
    proto = obs["proto"]
    n = ref["protocol_support"].get(proto,0)
    fallback = ("missing protocol" if proto is None else "unseen protocol" if not n else
                "sparse protocol" if n < ref["minimum_protocol_rows"] else None)
    require(b["reference_id"]==ref["reference_id"] and b["protocol"]==proto and b["protocol_support"]==n
            and b["global_fallback_reason"]==fallback and b["detail"]==args["detail"]
            and set(b["observations"])==set(args["fields"]), "Wrong observation scope")
    for key, o in b["observations"].items():
        group = fallback is None and key!="proto"
        pop = ref["by_protocol"][proto] if group else ref["global"]
        stats = pop["fields"][key]
        summary = {k:stats[k] for k in ("observed","missing","p05","p50","p95","fraction_one") if k in stats}
        require(o==dict(value=obs[key],unit=expected_unit(key),reference_rows=pop["rows"],
                        reference_scope=proto if group else "global",
                        reference=stats if args["detail"]=="full" else summary,
                        comparison=tools.comparison(obs[key],stats,key in NUMERIC)), "Invalid observation")


def detection(b):
    rf_view(b)
    scores, votes = b["class_scores"],b["tree_votes"]
    ordered = sorted(scores.values(),reverse=True)
    require(tuple(votes)==CLASSES and all(type(v) is int and v>=0 for v in votes.values())
            and sum(votes.values())==b["tree_count"]==50 and type(b["tied_tree_count"]) is int
            and 0<=b["tied_tree_count"]<=50 and b["calibration_method"]==METHOD, "Invalid RF fields")
    for key, dist in (("vote_leaders",votes),("score_leaders",scores)):
        require(b[key]==[k for k in CLASSES if dist[k]==max(dist.values())],"Wrong RF leaders")
    near(b["top_two_gap"],ordered[0]-ordered[1],"Wrong RF margin")
    near(b["tree_disagreement"],1-max(votes.values())/50,"Wrong disagreement")
    near(b["calibrated_attack_score"],adjusted(scores["benign"],assets()[2]),"Wrong supplementary score")


def explanation(case, b, det):
    label = det["preliminary_class"]
    score = det["class_scores"][label]
    require(b["model_id"]==cfg.RF and b["target_class"]==label and b["class_score"]==score
            and b["detector_evidence_id"]==det["evidence_id"] and b["absolute_tolerance"]==1e-8
            and b["scale"]=="raw mean RF class score", "Wrong explanation target")
    prep = assets()[1]
    raw = parse(case)
    values = dict(zip(FEATURES,raw,strict=True))
    totals = dict.fromkeys(FEATURES,0.)
    for row,meta,x in zip(b["transformed_contributions"],prep["output_features"],transform(raw,prep),strict=True):
        require(row["source"]==meta["source"] and row["name"]==meta["name"] and row["transformed_value"]==x
                and type(row["contribution"]) in (int,float) and math.isfinite(row["contribution"]),
                "Incorrect transformed attribution")
        totals[row["source"]] += row["contribution"]
    sums = b["sums_by_input"]
    require(len(sums)==14 and {s["feature"] for s in sums}==set(FEATURES), "Missing attribution")
    for s in sums:
        k = s["feature"]
        v = values[k]
        require(s["observed_value"]==v and s["imputed"]==(v is None)
                and s["model_input"]==(prep["fill"][k] if v is None else v), "Wrong explained input")
        near(s["contribution"],totals[k],"Wrong input sum",1e-8)
    for terms in (totals.values(), [s["contribution"] for s in sums]):
        near(b["reference_value"]+math.fsum(terms),score,"Wrong raw reconstruction",1e-8)
    near(b["reconstructed_score"],score,"Wrong reported reconstruction",1e-8)


def knowledge(args,b):
    hits = b["passages"]
    require(b["index_id"]==cfg.INDEX and b["query"]==args["query"] and b["limit"]==args["limit"]
            and len({h["passage_id"] for h in hits})==len(hits)<=args["limit"]
            and b["status"]==("matched" if hits else "no_match"), "Wrong retrieval")
    for h in hits:
        src = sources()[h["passage_id"]]
        require(h["source_id"]==src["id"] and h["analyst_review"]==src["review"]
                and h["analyst_limitation"]==src["limitation"] and h.get("attack")==src.get("attack")
                and all(h[k]==src[k] for k in ("excerpt","title","publisher","url","locator","checked"))
                and 0<h["score"]<math.inf and h["matched_terms"]
                and set(h["matched_terms"])<=set(kb.terms(args["query"])), "Wrong passage or source")


def validate_result(case,name,args,result,det):
    body = payload(case,name,result)
    if name!="retrieve":
        require(body["freeze_id"]==cfg.FREEZE,"Unapproved release")
    if name=="inspect":
        inspection(case,args,body)
    elif name=="detect":
        detection(body)
    elif name=="explain":
        explanation(case,body,det)
    else:
        knowledge(args,body)
