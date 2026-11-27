"""The Fraud Court: 4 agents in a LangGraph state machine.

  Investigator -> Prosecutor -> Defender (-> asks Investigator, max 2 loops) -> Judge -> Rule Checker
                                                                                  ^          |
                                                                                  +--- violation (max 2 retries)

All agents share one Case File (the graph state). Every claim cites evidence IDs
(E1, E2, ...). The Rule Checker is plain code (rules/policy.py); if the Judge
keeps breaking a rule, the verdict is clamped to what the rules allow and the
case is sent to a human officer.
"""
from __future__ import annotations

import json
from typing import Literal, Optional, TypedDict

import ollama
from langgraph.graph import END, StateGraph
from pydantic import BaseModel, Field

from network.signals import network_signals
from rules import policy

MODEL = "qwen3:4b"
Tier = Literal["NO_ACTION", "SPOOFED_VICTIM", "MEDIUM", "HIGH", "VERY_HIGH"]
ToolName = Literal["network_signals", "similar_messages", "gang_summary", "number_history", "allowlist_check", "gang_memory"]
TOOL_HELP = {
    "number_history": "how often and by how many citizens this number was reported, and its payment IDs",
    "gang_summary": "the scam gang this report is linked to (reports, citizens, numbers, UPI IDs, links)",
    "network_signals": "telecom evidence: SIM age, call pattern, SIMs per phone (IMEI), caller-ID spoofing check (SIP headers + gateway route)",
    "allowlist_check": "whether the number is an official helpline",
    "similar_messages": "earlier reports with similar wording (weak evidence on its own)",
    "gang_memory": "whether this number's payment IDs or phone (IMEI) belong to an already-confirmed scam SIM",
}


# ------------------------------------------------------------------ LLM helper
class LLMFailure(RuntimeError):
    """The local model could not produce valid structured output."""


def ask(prompt: str, schema: type[BaseModel], tries: int = 3) -> BaseModel:
    """Structured LLM call. Retries on broken JSON; raises LLMFailure if every try fails."""
    for i in range(tries):
        p = prompt if i == 0 else prompt + "\n\nIMPORTANT: reply with short, complete JSON. Every text field under 40 words."
        r = ollama.chat(model=MODEL, messages=[{"role": "user", "content": p}],
                        format=schema.model_json_schema(), think=False,
                        options={"temperature": 0 if i == 0 else 0.3, "num_predict": 600})
        try:
            return schema.model_validate_json(r.message.content)
        except Exception:
            try:                                        # over-long text: trim string fields and retry parse
                data = json.loads(r.message.content)
                for k, v in data.items():
                    if isinstance(v, str):
                        data[k] = v[:300]
                return schema.model_validate(data)
            except Exception:
                continue                                # truncated / invalid JSON: ask again
    raise LLMFailure(f"no valid {schema.__name__} after {tries} tries")


class Argument(BaseModel):
    argument: str = Field(description="at most 3 short sentences")
    evidence_ids: list[str]
    proposed_tier: Tier


class Defence(BaseModel):
    argument: str = Field(description="at most 3 short sentences")
    evidence_ids: list[str]
    question_for_investigator: Optional[str] = Field(description="a specific check you still need, or null")
    tool_needed: Optional[ToolName] = None


class ToolChoice(BaseModel):
    tool: ToolName
    why: str


class InvestigatorStep(BaseModel):
    tool: Optional[ToolName] = Field(description="next tool to run, or null when the evidence is enough")
    why: str = Field(description="at most 12 words", max_length=120)


class Verdict(BaseModel):
    tier: Tier
    confidence: float = Field(ge=0, le=1)
    reasons: str = Field(description="at most 3 short sentences")
    evidence_ids: list[str]


class CaseState(TypedDict, total=False):
    number: str
    report_id: str
    evidence: dict            # E-id -> {"source": ..., "fact": ...}
    features: dict
    prosecution: dict
    defence: dict
    loops: int
    used_tools: list
    verdict: dict
    violations: list
    retries: int
    human_review: bool
    trace: list


TIER_GUIDE = """Tiers: NO_ACTION (nothing to act on), SPOOFED_VICTIM (caller-ID was faked; owner is a victim),
MEDIUM (suspicious, watch), HIGH (likely scammer, block recommended), VERY_HIGH (confirmed gang member, block now)."""


def _ev_text(ev: dict) -> str:
    return "\n".join(f"{k} [{v['source']}]: {v['fact']}" for k, v in ev.items())


class Court:
    def __init__(self, fg, vectors: dict, use_defender: bool = True, use_network: bool = True, memory=None):
        self.fg, self.vectors, self.memory = fg, vectors, memory
        self.use_defender, self.use_network = use_defender, use_network
        self.app = self._build()

    # -------------------------------------------------------------- tools
    def _tool(self, name: str, number: str, rid: str) -> tuple[str, str]:
        if name == "network_signals":
            if not self.use_network:
                return "network", "network evidence not available in this configuration"
            n = network_signals(number)
            if not n.get("available"):
                return "network", "no network records for this number"
            on = [k for k, v in n["flags"].items() if v]
            return "network", (f"SIM age {n['sim_age_days']}d, {n['out_calls_7d']} outgoing vs {n['in_calls_7d']} incoming calls/7d, "
                               f"avg call {n['avg_call_sec']}s, {n['sims_on_same_imei']} SIM(s) used on this phone (IMEI), "
                               f"{int(n['reported_calls_intl_origin'] * 100)}% of reported calls came from an international gateway. "
                               + (f"SIP signalling: {n['sip']['spoofed_calls']}/{n['sip']['calls']} reported calls spoofed"
                                  f" ({'; '.join(n['sip']['reasons']) or 'From matches network-asserted identity'}). "
                                  if n.get("sip", {}).get("available") else "")
                               + f"Red flags: {', '.join(on) or 'none'}")
        if name == "similar_messages":
            sims = [s for s in self.fg.similar(self.vectors[rid], k=4, exclude=rid)]
            if not sims:
                return "similarity", "no earlier similar messages"
            return "similarity", "; ".join(f"{s['report_id']} sim={s['similarity']} gang={s['gang']}" for s in sims) + \
                " (similar text alone is weak evidence: gangs share public scripts)"
        if name == "gang_summary":
            g = self.fg.gang_summary(rid)
            return "gang_graph", (f"gang {g['gang']}: {len(g['reports'])} reports, {g['distinct_reporters']} distinct reporters, "
                                  f"{len(g['phones'])} phone numbers, UPI IDs {g['upis'][:3]}, links {g['urls'][:2]}, types {g['scam_types']}")
        if name == "number_history":
            p = self.fg.number_profile(number)
            return "history", (f"reported {p.get('reports_as_sender', 0)} time(s) as sender by {p.get('distinct_reporters', 0)} distinct citizen(s) "
                               f"via {p.get('channels')}; payment IDs in its reports: {p.get('own_payment_ids')}; "
                               f"{p.get('gang_reports_from_other_numbers', 0)} reports from OTHER numbers share its payment trail")
        if name == "allowlist_check":
            off = self.fg._is_official("phone", number)
            return "allowlist", "number IS an official helpline" if off else "number is not on the official allowlist"
        if name == "gang_memory":
            if self.memory is None:
                return "memory", "gang memory not available"
            net = network_signals(number) if self.use_network else {"available": False}
            m = self.memory.lookup(number, self.fg.number_profile(number), net)
            return "memory", (f"payment IDs already confirmed as scam: {m['confirmed_payment_ids'] or 'none'}; "
                              f"same phone (IMEI) as confirmed scam SIMs: {m['same_phone_as_confirmed'] or 'none'}; "
                              f"{len(self.memory.numbers)} numbers confirmed so far")
        return "tool", "unknown tool"

    # -------------------------------------------------------------- nodes
    MAX_STEPS, MIN_STEPS = 4, 3

    def investigate(self, s: CaseState) -> CaseState:
        """Agentic investigation: the LLM picks the next tool from what it has seen so far (ReAct-style)."""
        ev = {}
        r = self.fg.reports[s["report_id"]]
        c = r["clues"]
        ev["E1"] = {"source": "report", "fact": f"{r['report_id']} via {r['channel']}: \"{r['text'][:160]}\" -> type {c.get('llm_type') or c['keyword_type']}"}
        used, trace = [], []
        for _ in range(self.MAX_STEPS):
            left = [t for t in TOOL_HELP if t not in used]
            step = ask(f"""You are the INVESTIGATOR in a telecom fraud court, building the case file about number {s['number']}.
Pick the ONE most useful next tool, or null if the evidence is already enough to judge fairly
(both the case against the number AND possible innocence such as spoofing or an official number).
Answer in at most 12 words for "why".
Tools not used yet:
{chr(10).join(f'- {t}: {TOOL_HELP[t]}' for t in left)}
EVIDENCE SO FAR:
{_ev_text(ev)}""", InvestigatorStep)
            tool = step.tool if step.tool in left else None
            if tool is None:
                if len(used) >= self.MIN_STEPS or not left:
                    trace.append(f"investigator: enough evidence ({step.why})")
                    break
                tool = left[0]                         # too early to stop: take the next unused tool
            src, fact = self._tool(tool, s["number"], s["report_id"])
            eid = f"E{len(ev) + 1}"
            ev[eid] = {"source": src, "fact": fact}
            used.append(tool)
            trace.append(f"investigator: {tool} -> {eid} ({step.why})")
        return {"evidence": ev, "loops": 0, "retries": 0, "used_tools": used, "trace": trace}

    def prosecute(self, s: CaseState) -> CaseState:
        out = ask(f"""You are the PROSECUTOR in a telecom fraud court. Argue why number {s['number']} is dangerous.
Use only the evidence below and cite evidence IDs. Be honest; do not invent facts.
{TIER_GUIDE}
EVIDENCE:
{_ev_text(s['evidence'])}""", Argument)
        return {"prosecution": out.model_dump(), "trace": s["trace"] + [f"prosecutor: {out.proposed_tier}"]}

    def defend(self, s: CaseState) -> CaseState:
        used = s.get("used_tools", [])
        out = ask(f"""You are the DEFENDER in a telecom fraud court. Protect number {s['number']} if it could be innocent:
caller-ID spoofing, a single report, a genuine message reported by mistake, similar text without shared payment IDs,
normal call behaviour. Cite evidence IDs. If one NEW check would settle a doubt, ask for it with tool_needed
({', '.join(TOOL_HELP)}); otherwise set both to null.
Checks already done: {used or 'none'}. Never request a check that was already done.
{TIER_GUIDE}
PROSECUTION: {s['prosecution']['argument']} (proposes {s['prosecution']['proposed_tier']})
EVIDENCE:
{_ev_text(s['evidence'])}""", Defence)
        return {"defence": out.model_dump(), "trace": s["trace"] + [f"defender: asks {out.tool_needed}" if out.tool_needed else "defender: rests"]}

    def follow_up(self, s: CaseState) -> CaseState:
        q = s["defence"]["question_for_investigator"] or ""
        tool = s["defence"].get("tool_needed")
        if tool is None:
            tool = ask(f"Pick the one tool that best answers this question: \"{q}\"", ToolChoice).tool
        src, fact = self._tool(tool, s["number"], s["report_id"])
        ev = dict(s["evidence"])
        eid = f"E{len(ev) + 1}"
        ev[eid] = {"source": src, "fact": f"(requested by defender: {q[:80]}) {fact}"}
        return {"evidence": ev, "loops": s["loops"] + 1, "used_tools": s.get("used_tools", []) + [tool],
                "trace": s["trace"] + [f"investigator: {tool} -> {eid}"]}

    def _route_defence(self, s: CaseState) -> str:
        d = s["defence"]
        tool = d.get("tool_needed")
        repeat = tool in set(s.get("used_tools", []))
        wants = (tool and not repeat) or (not tool and d.get("question_for_investigator"))
        return "follow_up" if wants and s["loops"] < 2 else "judge"

    def _law_sheet(self, ft: dict) -> str:
        yn = lambda b: "YES" if b else "NO"
        net = self.use_network
        return (f"- caller-ID spoofing detected: {yn(net and ft['cli_spoofed'])}\n"
                f"- payment trail (UPI/link) shared with OTHER numbers' reports: {yn(ft['payment_link'])}\n"
                f"- distinct citizens who reported this number: {ft['distinct_reporters']}\n"
                f"- same phone (IMEI) as an already-confirmed scam SIM (gang memory): {yn(net and ft.get('memory_phone', False))}\n"
                f"- strong network red flags (5+ SIMs on one phone, or new SIM with call burst): "
                f"{yn(net and (ft['imei_farm'] or (ft['new_sim'] and ft['call_burst'])))}\n"
                f"- HIGHEST tier the law allows for this evidence: {policy.cap(ft, net)}")

    def judge(self, s: CaseState) -> CaseState:
        fb = ""
        if s.get("violations"):
            fb = "Your previous verdict broke these rules, fix it: " + "; ".join(s["violations"])
        defence = (f"DEFENCE: {s['defence']['argument']}" if self.use_defender and s.get("defence") else "DEFENCE: (none)")
        out = ask(f"""You are the JUDGE in a telecom fraud court deciding about number {s['number']}.
Weigh the prosecution and defence using only the evidence and cite at least 2 evidence IDs.
You may choose any tier UP TO the highest tier the law allows. Choose lower only if the defence raises a real doubt
supported by evidence (for example spoofing, a genuine message, or no payment trail). Blocking an innocent person is a
serious harm, but letting a confirmed scam gang keep cheating citizens is also a harm.
LAW SHEET (computed by the rule engine, always correct):
{self._law_sheet(s['features'])}
{TIER_GUIDE}
PROSECUTION: {s['prosecution']['argument']} (proposes {s['prosecution']['proposed_tier']})
{defence}
EVIDENCE:
{_ev_text(s['evidence'])}
{fb}""", Verdict)
        return {"verdict": out.model_dump(), "trace": s["trace"] + [f"judge: {out.tier} ({out.confidence:.2f})"]}

    def rule_check(self, s: CaseState) -> CaseState:
        v = s["verdict"]
        viol = policy.check(v["tier"], v["evidence_ids"], set(s["evidence"]), s["features"], self.use_network)
        upd: CaseState = {"violations": viol, "retries": s["retries"] + (1 if viol else 0),
                          "trace": s["trace"] + [f"rule checker: {'; '.join(viol) or 'ok'}"]}
        if viol and s["retries"] + 1 > 2:     # judge keeps breaking the law -> clamp and escalate
            capped = policy.cap(s["features"], self.use_network)
            new_tier = capped if policy.RANK.get(v["tier"], 0) > policy.RANK[capped] or capped == "SPOOFED_VICTIM" else v["tier"]
            upd["verdict"] = {**v, "tier": new_tier, "reasons": v["reasons"] + " [clamped by Rule Checker]"}
            upd["violations"] = []
            upd["human_review"] = True
        else:
            upd["human_review"] = (not viol) and v["confidence"] < 0.7
        return upd

    # -------------------------------------------------------------- graph
    def _build(self):
        g = StateGraph(CaseState)
        g.add_node("investigate", self.investigate)
        g.add_node("prosecute", self.prosecute)
        g.add_node("judge", self.judge)
        g.add_node("rule_check", self.rule_check)
        g.set_entry_point("investigate")
        g.add_edge("investigate", "prosecute")
        if self.use_defender:
            g.add_node("defend", self.defend)
            g.add_node("follow_up", self.follow_up)
            g.add_edge("prosecute", "defend")
            g.add_conditional_edges("defend", self._route_defence, {"follow_up": "follow_up", "judge": "judge"})
            g.add_edge("follow_up", "defend")
        else:
            g.add_edge("prosecute", "judge")
        g.add_edge("judge", "rule_check")
        g.add_conditional_edges("rule_check", lambda s: "judge" if s["violations"] else END, {"judge": "judge", END: END})
        return g.compile()

    def decide(self, number: str, report_id: str, features: dict) -> dict:
        try:
            out = self.app.invoke({"number": number, "report_id": report_id, "features": features},
                                  {"recursion_limit": 30})
        except LLMFailure as e:                         # safe fallback: rule cap, never above it, and a human checks
            t = policy.cap(features, self.use_network)
            return {"tier": t, "confidence": 0.0, "reasons": [f"model failure ({e}); rule cap applied"],
                    "evidence": {}, "human_review": True, "trace": [f"LLM failure: {e} -> fallback {t}"]}
        return {"tier": out["verdict"]["tier"], "confidence": out["verdict"]["confidence"],
                "reasons": out["verdict"]["reasons"], "evidence": out["evidence"],
                "human_review": out.get("human_review", False), "trace": out["trace"]}
