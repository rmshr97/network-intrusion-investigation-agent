"""Build and verify a small, offline BM25 index of reviewed security excerpts."""
import argparse
from collections import Counter
from copy import deepcopy
from datetime import date
import hashlib
import json
import math
from pathlib import Path
import re
from urllib.parse import urlsplit

from detector.preprocessing import CLASSES, FEATURES

ROOT = Path(__file__).resolve().parents[1]
SOURCES = Path(__file__).with_name("sources.json")
BASE = ROOT/"local/knowledge"
VERSION = "bm25-v2"
FIELDS = {"id", "topic", "publisher", "title", "url", "locator", "excerpt",
          "keywords", "limitation", "checked"}
HOSTS = {"www.rfc-editor.org", "csrc.nist.gov", "owasp.org", "cheatsheetseries.owasp.org"}
ATTACK_IDS = {"T1498", "T1498.001", "T1046", "T1595", "T1110", "T1190", "T1499.002"}
ATTACK_NOTICE = {
    "copyright": "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.",
    "license": "https://attack.mitre.org/resources/legal-and-branding/terms-of-use/",
    "summary": "MITRE permits non-exclusive royalty-free research, development and commercial use. "
               "Retain its copyright designation and licence with copies."
}
STOP = set("a an and are as at be by for from in is it of on or that the to what which with".split())


def require(condition, message):
    if not condition:
        raise ValueError(message)


def canonical(obj):
    return json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)


def fingerprint(obj):
    return hashlib.sha256(canonical(obj).encode()).hexdigest()


def terms(text):
    # Keep sub-technique identifiers atomic so T1498.001 is distinct from T1498.
    return [w for w in re.findall(r"t[0-9]{4}\.[0-9]{3}\b|[a-z0-9]+", text.lower()) if w not in STOP]


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def write(path, obj):
    with path.open("x", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False, allow_nan=False)


def validate_review(review):
    require(isinstance(review, dict) and set(review) == {"fields","indicator","alternative","corroboration"},
            "Expected separate analyst guidance")
    fields = review["fields"]
    require(isinstance(fields, list) and fields and all(k in FEATURES for k in fields)
            and len(set(fields)) == len(fields), "Use approved observable fields only")
    require(all(isinstance(review[k], str) and 0 < len(review[k].strip()) <= 400
                for k in ("indicator","alternative","corroboration")), "Incomplete analyst guidance")


def validate_attack(d):
    entry = d["attack"]
    require(isinstance(entry, dict) and set(entry) == {"technique","name","technique_url","source_version"}
            and all(isinstance(v,str) and v.strip() for v in entry.values()), "Invalid ATT&CK provenance")
    tid = entry["technique"]
    url = "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"
    source = "https://attack.mitre.org/detectionstrategies/DET0376/" if tid == "T1046" else url
    require(tid in ATTACK_IDS and entry["technique_url"] == url and d["url"] == source
            and d["publisher"] == "MITRE ATT&CK" and d["id"] == "mitre-"+tid.lower().replace(".", "-")
            and re.fullmatch(r"[0-9]+\.[0-9]+",entry["source_version"]), "ATT&CK source mismatch")


def validate(docs):
    require(isinstance(docs, list) and 1 <= len(docs) <= 100, "Expected a bounded passage list")
    seen = set()
    for d in docs:
        require(isinstance(d, dict) and set(d) in (FIELDS | {"review"}, FIELDS | {"review","attack"})
                and all(isinstance(d[k], str) and 0 < len(d[k].strip()) <= 1200 for k in FIELDS),
                "Invalid source record")
        validate_review(d["review"])
        require(re.fullmatch("[a-z0-9-]{2,48}", d["id"]) and d["id"] not in seen, "Invalid source ID")
        seen.add(d["id"])
        url = urlsplit(d["url"])
        if "attack" in d:
            validate_attack(d)
        else:
            require(url.scheme == "https" and url.netloc in HOSTS and url.path
                    and not d["id"].startswith("mitre-") and d["publisher"] != "MITRE ATT&CK",
                    "Unapproved source URL")
        require(d["topic"] in CLASSES and terms(d["excerpt"]), "Missing source coverage or text")
        date.fromisoformat(d["checked"])
    require(set(d["topic"] for d in docs) == set(CLASSES), "Missing attack or benign coverage")


def passage_id(d):
    # Citation identity intentionally excludes changing editorial guidance and BM25 metadata.
    return d["id"] + "-" + fingerprint([d["url"], d["locator"], d["excerpt"]])[:16]


def reviewed_sources():
    docs = read(SOURCES)
    validate(docs)
    require({d["attack"]["technique"] for d in docs if "attack" in d} == ATTACK_IDS,
            "Incomplete MITRE ATT&CK coverage")
    return docs


def compile_index(docs):
    validate(docs)
    entries, df = [], Counter()
    for d in docs:
        # No case, class label, inferred diagnosis, or evaluator input enters the index.
        text = " ".join(d[k] for k in ("title", "excerpt", "keywords"))
        if "attack" in d:
            text += " " + d["attack"]["technique"] + " MITRE ATT&CK"
        tf = Counter(terms(text))
        df.update(tf.keys())
        entries.append(dict(source=d, passage_id=passage_id(d), tf=dict(tf), length=sum(tf.values())))
    return dict(version=VERSION, entries=entries, df=dict(df), k1=1.2, b=.75, mitre_notice=ATTACK_NOTICE,
                mean_length=sum(e["length"] for e in entries)/len(entries))


def search(index, query, limit=3):
    require(type(limit) is int and 1 <= limit <= 5, "limit must be 1 to 5")
    require(isinstance(query, str) and query.isprintable() and 1 <= len(query) <= 200, "Invalid query")
    keys = sorted(set(terms(query)))
    require(keys and len(keys) <= 32, "Provide 1 to 32 search terms")
    n, k, b = len(index["entries"]), index["k1"], index["b"]
    ranked = []
    for entry in index["entries"]:
        matches = [w for w in keys if w in entry["tf"]]
        if not matches:
            continue
        normalizer = k * (1-b+b*entry["length"]/index["mean_length"])
        score = 0.
        for word in matches:
            freq, df = entry["tf"][word], index["df"][word]
            score += math.log1p((n-df+.5)/(df+.5)) * freq*(k+1)/(freq+normalizer)
        src = entry["source"]
        ranked.append(dict(passage_id=entry["passage_id"], score=score, matched_terms=matches,
                           source_id=src["id"], excerpt=src["excerpt"], title=src["title"],
                           publisher=src["publisher"], url=src["url"], locator=src["locator"],
                           checked=src["checked"], analyst_limitation=src["limitation"],
                           analyst_review=deepcopy(src["review"]),
                           **({"attack":dict(src["attack"])} if "attack" in src else {})))
    return sorted(ranked, key=lambda x: (-x["score"], x["passage_id"]))[:limit]


def manifest_for(index):
    records = []
    for e in index["entries"]:
        src = e["source"]
        records.append({**{k:src[k] for k in ("id","publisher","title","locator","url","topic","checked")},
                        **({"attack":src["attack"]} if "attack" in src else {}),
                        "passage_id":e["passage_id"], "source_sha256":fingerprint(src)})
    return dict(index_id="kb-"+fingerprint(index)[:24], version=VERSION,
                coverage=dict(Counter(d["topic"] for d in records)), sources=records,
                attack_ids=sorted(r["attack"]["technique"] for r in records if "attack" in r),
                mitre_notice=index["mitre_notice"], index_sha256=fingerprint(index))


def directory(run):
    require(isinstance(run, str) and re.fullmatch("[a-zA-Z0-9]{1,40}", run), "Invalid index name")
    return BASE/run


def load_index(run="stage07"):
    root = directory(run)
    manifest = read(root/"manifest.json")
    index = read(root/"index.json")
    require(read(root/"SUCCESS") == {"manifest_sha256":fingerprint(manifest)}
            and manifest.get("index_sha256") == fingerprint(index)
            and index.get("version") == VERSION and manifest == manifest_for(index),
            "Changed index or manifest")
    docs = reviewed_sources()
    require([e["source"] for e in index["entries"]] == docs, "Index differs from reviewed sources")
    return index


def build(run):
    root = directory(run)
    stage = root.with_name(run+".partial")
    require(not root.exists() and not stage.exists(), "Preserve existing output and use a fresh run name")
    print("Checking local source records and coverage", flush=True)
    index = compile_index(reviewed_sources())
    manifest = manifest_for(index)
    stage.mkdir(parents=True, exist_ok=False)
    write(stage/"index.json", index)
    write(stage/"manifest.json", manifest)
    require(read(stage/"index.json") == index and read(stage/"manifest.json") == manifest,
            "Index round trip failed")
    lines = ["# Local security index", "", manifest["index_id"], "",
             f"{len(index['entries'])} passages · {VERSION}", "",
             *[f"- {name} · {manifest['coverage'][name]}" for name in CLASSES], "",
             "MITRE ATT&CK · " + ", ".join(manifest["attack_ids"]), "",
             "Coverage counts refer to source topics. Relevance and case support require review.",
             "Excerpts are quoted source material. Review notes and keywords are editorial.",
             "A technique match cannot establish intent, attribution or success.", "",
             ATTACK_NOTICE["copyright"], "[MITRE licence](" + ATTACK_NOTICE["license"] + ")"]
    (stage/"summary.md").write_text("\n".join(lines)+"\n", encoding="utf-8")
    write(stage/"SUCCESS", {"manifest_sha256":fingerprint(manifest)})
    stage.rename(root)
    print(f"SUCCESS {manifest['index_id']} · {root/'summary.md'}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", default="stage07")
    parser.add_argument("--verify-only", action="store_true")
    args = parser.parse_args()
    if args.verify_only:
        print("VERIFIED", manifest_for(load_index(args.run))["index_id"])
    else:
        build(args.run)


if __name__ == "__main__":
    main()
