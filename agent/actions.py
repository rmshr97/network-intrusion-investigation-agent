"""Construct the admissible action set without selecting a sequence."""
from detector.preprocessing import FEATURES
from evidence.knowledge import fingerprint, terms
from evidence.tools import validate_case
from local_llm import config as cfg
from local_llm.adapter import SYSTEM, encode, parse_action, require, variant
from .state import compact

TOPICS = {
    "benign":"legitimate benign normal traffic false positive alternative workload UDP",
    "denial_of_service":"denial service DoS DDoS flood flooding volume overload asymmetric T1498 T1498.001",
    "probe":"reconnaissance probe scan scanning discovery rejected port service T1046 T1595",
    "web":"HTTP web request application error browsing injection XSS T1190 T1499.002",
}

VERSION = "network-investigation-v1"
INSTRUCTION = SYSTEM + (
    " Choose ONE allowed action based on the latest state. Identify the observable purpose in reason, "
    "without private deliberation or invented facts. No Markdown. Do not repeat an empty search. "
    "inspect compares selected fields to training references. Its traffic arrays give value, unit, "
    "comparison and median difference or category frequency. detect returns preliminary RF scores. "
    "explain attributes the detected raw score. retrieve searches public guidance, using short topical "
    "keywords about indicators or alternatives. Select a relevant query and a limit from 1 to 5. "
    "Complete pending tools first. After that, expand only to answer a listed question. "
    "finish endorses only the supported provisional triage conclusion. Choose insufficient if an "
    "alternative or missing observation prevents that conclusion. Both take empty arguments."
)


def menu(state):
    if state["pending"]:
        return [name for name in state["pending"] if name!="explain" or "detect" in state["completed"]]
    if state["sufficient"]:
        return ["finish","insufficient"]
    return list(state["questions"])+["insufficient"]


def schema(state):
    allowed = menu(state)
    choices = []
    simple = [k for k in allowed if k not in ("inspect","retrieve")]
    if simple:
        choices.append(variant(simple))
    if "inspect" in allowed:
        fields = list(FEATURES) if state["pending"] else state["available_fields"]
        choices.append(variant(["inspect"],fields=dict(type="array",minItems=1,maxItems=len(fields),
                       items=dict(type="string",enum=fields)),detail=dict(type="string",enum=["summary","full"])))
    if "retrieve" in allowed:
        choices.append(variant(["retrieve"],query=dict(type="string",minLength=1,maxLength=200),
                               limit=dict(type="integer",minimum=1,maximum=5)))
    return {"anyOf":choices} if len(choices)>1 else choices[0]


def prompt(case,state,remaining,feedback):
    values = validate_case(case)
    view = compact(state)
    # No IDs derived from the detector payload in the model view. They encode diagnostic votes.
    for k in ("evidence_ids","case_id"):
        view.pop(k)
    task = dict(preview={k:values[k] for k in ("proto","conn_state")},state=view,
                remaining=remaining,feedback=feedback,allowed=menu(state))
    if "retrieve" in state["questions"]:
        task["include_one_query_term"] = TOPICS[state["hypothesis"]]
    text = encode(task)
    require(len(text)<9500 and "<|" not in text and "|>" not in text,"Unsafe or oversized state")
    return dict(model=cfg.ALIAS,messages=[dict(role="system",content=INSTRUCTION),dict(role="user",content=text)],
                response_format=dict(type="json_object",schema=schema(state)),**cfg.GENERATION)


def accept(proposal,state):
    obj = parse_action(encode(proposal))
    name,args = obj["action"],obj["arguments"]
    require(name in menu(state),"Choose one of the available actions")
    require("<think" not in obj["reason"].lower(),"Only a concise public reason is allowed")
    if name=="inspect":
        if not state["pending"]:
            require(set(args["fields"])<=set(state["available_fields"]),"Request only missing comparisons")
        args["fields"] = sorted(args["fields"],key=FEATURES.index)
    if name=="retrieve":
        args["query"] = " ".join(args["query"].split())
        require(0<len(set(terms(args["query"])))<=32,"Use a short searchable query")
        if "retrieve" in state["questions"]:
            known = args in state["searches"]
            require(known or set(terms(args["query"])) & set(terms(TOPICS[state["hypothesis"]])),
                    "Use a topical term linked to the outstanding question")
    return obj


def cache_key(case, name, args):
    # Storage is additionally scoped by the fresh, per-investigation dictionary.
    return fingerprint([case,name,args,VERSION,cfg.RF,cfg.FREEZE,cfg.INDEX])
