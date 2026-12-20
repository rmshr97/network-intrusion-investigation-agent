"""One event-driven controller used for execution and deterministic trace replay."""
from collections import Counter
import subprocess
import sys

from evidence.knowledge import fingerprint
from local_llm import config as cfg
from local_llm.adapter import decode, encode, require
from . import actions
from .grounding import validate_result
from .state import monitor

LIMITS = dict(tools=8, model_calls=11, tokens=32768, seconds=600, retries=1)
ERRORS = ("timeout","transport","invalid_response","tool_failed","invalid_evidence","unavailable")


def run_tool(name,args,case,timeout):
    """Run the same isolated CLIs as Stage 08 with an explicit per-call timeout."""
    data = encode(dict(observation=case,arguments=args)).encode("utf-8")
    proc = subprocess.run([sys.executable,"-B","-m","evidence",name],cwd=cfg.ROOT,
                          input=data,capture_output=True,timeout=timeout,check=False)
    if proc.returncode:
        raise RuntimeError("Tool failed")
    return decode(proc.stdout.decode("utf-8"))


def invoke(spec,session,adapter,tool=run_tool):
    """Keep metered tokens on parser errors. Never store unparsed generation or stderr."""
    name = spec["name"]
    before = adapter.prompt_tokens,adapter.completion_tokens
    result = error = None
    try:
        if name=="model":
            result = adapter.generate(spec["arguments"],spec["timeout"])["proposal"]
            require("<think" not in encode(result).lower(), "Only public action reasons are accepted")
        elif not spec["cache_origin"]:
            result = tool(name,spec["arguments"],session.case,spec["timeout"])
            try:
                validate_result(session.case,name,spec["arguments"],result,
                                next((r for n,r in session.results if n=="detect"),None))
                require(result["evidence_id"] not in session.state["evidence_ids"],"Duplicate output")
            except (ValueError,KeyError,TypeError,IndexError,ArithmeticError,AttributeError):
                result,error = None,"invalid_evidence"
    except (TimeoutError,subprocess.TimeoutExpired):
        error = "timeout"
    except (ValueError,KeyError,TypeError,IndexError,OverflowError,RecursionError):
        error = "invalid_response"
    except (OSError,RuntimeError):
        error = "transport" if name=="model" else "tool_failed"
    except Exception:
        error = "unavailable"
    if error:
        result = None
    usage = None
    if name=="model" and adapter.prompt_tokens>before[0]:
        usage = dict(prompt=adapter.prompt_tokens-before[0],completion=adapter.completion_tokens-before[1])
    return dict(result=result,error=error,usage=usage)


class Session:
    def __init__(self,case,investigation,limits=None):
        self.case,self.id = case,investigation
        self.limits = LIMITS if limits is None else limits
        self.results,self.cache,self.extra = [],{},[]
        self.state = monitor(case,self.results)
        self.calls = self.tools = self.models = self.inputs = self.outputs = self.unmetered = 0
        self.errors = self.cached = 0
        self.failed = Counter()
        self.requested = set()
        self.repair = set()
        self.queue = None
        self.feedback = ""
        self.stop = None

    def remaining(self,t):
        return dict(tools=self.limits["tools"]-self.tools,model_calls=self.limits["model_calls"]-self.models,
                    tokens=self.limits["tokens"]-self.inputs-self.outputs,
                    seconds=round(max(0,self.limits["seconds"]-t),4))

    def next(self,t):
        budget = self.remaining(t)
        s = self.state
        if not self.stop:
            if budget["seconds"]<=0:
                self.stop = "deadline"
            elif not s["pending"] and not s["sufficient"] and not s["questions"]:
                self.stop = "unresolved evidence"
            elif budget["tools"]<=0 and (s["pending"] or self.queue):
                self.stop = "tool budget"
            elif not self.queue and (budget["model_calls"]<=0 or budget["tokens"]<cfg.CONTEXT):
                self.stop = "model or token budget"
        if self.stop:
            return None
        key = origin = question = None
        if self.queue:
            name,args,reason = (self.queue[k] for k in ("action","arguments","reason"))
            key = actions.cache_key(self.case,name,args)
            origin = self.cache.get(key,{}).get("call_id")
            question = s["questions"].get(name)
            kind = ("cache" if origin else "retry" if key in self.requested or name in self.repair else
                    "discretionary" if question else "mandatory")
        else:
            name,reason,kind = "model","Choose one permissible action using current evidence","proposal"
            args = actions.prompt(self.case,s,budget,self.feedback)
        return dict(call_id=f"{self.id}-{self.calls+1:03d}",name=name,arguments=args,kind=kind,
                    purpose=reason,question=question,missing=s["missing"],gaps=s["gaps"],budget=budget,
                    cache_key=key,cache_origin=origin,timeout=min(budget["seconds"],cfg.TIMEOUT if name=="model" else 90))

    def expansion(self,spec,name,reason,question,old,obtained,denied=False):
        item = dict(call_id=spec["call_id"],type=name,reason=reason,question=question,
                    trigger=old["gaps"]+old["contradictory"],denied=denied,obtained=obtained,
                    before=old["provisional"],after=self.state["provisional"],
                    revised=old["provisional"]!=self.state["provisional"])
        self.extra.append(item)
        return item

    def apply(self,spec,out,t):
        require(set(out)=={"result","error","usage"} and out["error"] in (None,*ERRORS),"Invalid outcome")
        name,key = spec["name"],spec["cache_key"]
        old = self.state
        error,usage,result = out["error"],out["usage"],out["result"]
        require(not error or result is None,"Failed call presented as evidence")
        self.calls += 1
        self.queue,self.feedback = None,""
        record,ids = None,[]
        if name=="model":
            self.models += 1
            if usage is None:
                require(error is not None,"Missing usage")
                self.unmetered += 1
                self.stop = "unmetered model failure"
            else:
                require(set(usage)=={"prompt","completion"} and all(type(v) is int and v>=0 for v in usage.values())
                        and usage["prompt"]>0 and sum(usage.values())<=cfg.CONTEXT
                        and usage["completion"]<=cfg.GENERATION["max_tokens"],"Invalid token accounting")
                self.inputs += usage["prompt"]
                self.outputs += usage["completion"]
            if not error:
                proposed = result.get("action") if isinstance(result,dict) else None
                try:
                    proposal = actions.accept(result,old)
                except (TypeError,KeyError,ValueError):
                    error = "invalid_action"
                else:
                    if proposal["action"] in ("finish","insufficient"):
                        self.stop = proposal["action"]
                    else:
                        self.queue = proposal
                if isinstance(proposed,str) and proposed in old["questions"] and proposed not in self.repair:
                    exhausted = self.tools>=self.limits["tools"] or t>=self.limits["seconds"]
                    if error or exhausted:
                        if not error:
                            self.stop = "deadline" if t>=self.limits["seconds"] else "tool budget"
                            self.queue = None
                        if error or actions.cache_key(self.case,proposed,proposal["arguments"]) not in self.requested:
                            record = self.expansion(spec,proposed,result.get("reason","Invalid request"),
                                                    old["questions"][proposed],old,False,denied=True)
                            self.repair.add(proposed)
                            error = error or "budget_denied"
        else:
            self.tools += 1
            require(usage is None,"Tool cannot report LLM tokens")
            self.requested.add(key)
            if spec["cache_origin"]:
                require(result is None and not error,"Invalid cache replay")
                self.cached += 1
                ids = [self.cache[key]["evidence_id"]]
                self.feedback = "Already available. Choose a different topical query or abstain."
            elif not error:
                validate_result(self.case,name,spec["arguments"],result,
                                next((r for n,r in self.results if n=="detect"),None))
                ids = [result["evidence_id"]]
                if name=="retrieve" and not result["passages"]:
                    error = "no_match"
                else:
                    require(ids[0] not in old["evidence_ids"],"Duplicate fresh evidence")
                    self.results.append((name,result))
                    self.cache[key] = dict(call_id=spec["call_id"],evidence_id=ids[0])
                    self.state = monitor(self.case,self.results)
            obtained = bool(not error and (name=="inspect" or set(self.state["passages"])-set(old["passages"])))
            if spec["kind"]=="discretionary":
                record = self.expansion(spec,name,spec["purpose"],spec["question"],old,obtained)
            elif spec["kind"]=="retry" and spec["question"] and obtained:
                prior = next((r for r in reversed(self.extra) if r["type"]==name and not r["obtained"]),None)
                if prior:
                    prior.update(obtained=True,repair_call_id=spec["call_id"],after=self.state["provisional"],
                                 revised=prior["before"]!=self.state["provisional"])
                    record = dict(prior,repair=True)
            if error:
                self.repair.add(name)
            else:
                self.repair.discard(name)
        if error:
            self.errors += 1
            self.failed[name] += 1
            self.feedback = f"{name} {error}. Use an allowed action with valid arguments."
            if error=="no_match":
                self.feedback = "No passage for "+spec["arguments"]["query"]+". Change the query."
            if self.failed[name]>self.limits["retries"]:
                self.stop = self.stop or "retry limit"
        if t>self.limits["seconds"]:
            self.stop = "deadline"
        status = "failed" if error else "cached" if spec["cache_origin"] else "success"
        return dict(status=status,failure=error,evidence_ids=ids,additional=record,
                    changes=dict(completed=self.state["completed"],pending=self.state["pending"],
                                 hypothesis=self.state["hypothesis"],gaps=self.state["gaps"],
                                 supporting=self.state["supporting"],contradictory=self.state["contradictory"],
                                 sufficient=self.state["sufficient"],provisional=self.state["provisional"],
                                 remaining=self.remaining(t),stop=self.stop,state_hash=fingerprint(self.state)))

    def summary(self,t):
        require(self.stop is not None,"Investigation still open")
        complete = not self.state["pending"] and self.stop!="deadline"
        decision = self.state["provisional"] if complete and self.stop=="finish" else "insufficient_evidence"
        return dict(investigation_id=self.id,case_id=self.case["record_id"],decision=decision,
                    status="complete" if complete else "incomplete",stop=self.stop,
                    tool_attempts=self.tools,model_calls=self.models,failures=self.errors,cache_hits=self.cached,
                    prompt_tokens=self.inputs,completion_tokens=self.outputs,unmetered=self.unmetered,
                    investigation_seconds=t,remaining=self.remaining(t),completed=self.state["completed"],
                    pending=self.state["pending"],additional_requested=bool(self.extra),
                    additional_count=len(self.extra),additional_requests=self.extra)
