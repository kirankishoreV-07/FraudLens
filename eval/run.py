"""Replay the report stream in arrival order and compare decision strategies.

Modes
  baseline_k3        flag a number once it has 3+ reports (simple complaint counting)
  rules_no_net       FraudLens rules (gang graph) without telecom network evidence
  rules_no_sip       network evidence without the SIP caller-ID check
  rules              FraudLens rules with network evidence (rules alone decide, tier = cap)
  court_no_defender  fast lane + court without the Defender agent
  court              full FraudLens: fast lane + 4-agent court + Rule Checker

Metrics (per reported phone number, using ground truth only for scoring)
  scam recall            share of scam SIMs that end up HIGH/VERY_HIGH
  first-report catch     share of scam SIMs flagged on their very first report
  mean reports to flag   for scam SIMs that get flagged
  false-block rate       innocent + spoofed-victim numbers that end up HIGH/VERY_HIGH
  spoof identified       spoofed victims correctly marked SPOOFED_VICTIM
  court share            share of decisions that needed the court (cost)
"""
from __future__ import annotations

import json
import sys
import time
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agents.court import Court                      # noqa: E402
from graph.gangs import Embedder, FraudGraph        # noqa: E402
from graph.memory import GangMemory                 # noqa: E402
from network.signals import network_signals         # noqa: E402
from rules import policy                            # noqa: E402

DATA = ROOT / "data"
OUT = ROOT / "eval" / "results"


def load():
    reports = [json.loads(l) for l in open(DATA / "reports.jsonl")]
    clues = json.load(open(DATA / "clues.json"))
    truth_n = json.load(open(DATA / "truth_numbers.json"))
    vecs = Embedder.encode([r["text"] for r in reports])
    return reports, clues, truth_n, {r["report_id"]: v for r, v in zip(reports, vecs)}


def run(mode: str, reports, clues, truth_n, vectors, log_cases: bool = False) -> dict:
    use_net = mode not in ("rules_no_net", "baseline_k3")
    use_memory = mode not in ("baseline_k3", "rules_no_memory")
    use_sip = mode not in ("rules_no_sip",)
    fg = FraudGraph()
    memory = GangMemory() if use_memory else None
    court = None
    if mode.startswith("court"):
        court = Court(fg, vectors, use_defender=(mode == "court"), use_network=True, memory=memory)
    decisions = []
    tier: dict[str, str] = {}
    seen: dict[str, int] = defaultdict(int)
    first_flag: dict[str, int] = {}
    n_court = n_decisions = n_human = n_fail = 0
    cases = []
    for r in reports:
        rid, num = r["report_id"], r["reported_number"]
        c = clues[rid]
        fg.add_report(r, c, vectors[rid])
        seen[num] += 1
        n_decisions += 1
        if mode == "baseline_k3":
            t = "HIGH" if seen[num] >= 3 else "MEDIUM"
        else:
            prof = fg.number_profile(num)
            net = network_signals(num, use_sip) if use_net else {"available": False}
            stype = c.get("llm_type") or c["keyword_type"]
            mem = memory.lookup(num, prof, net) if memory else None
            ft = policy.features(prof, net, stype, fg._is_official("phone", num), mem)
            fast = policy.fast_lane(ft, use_net)
            if fast is not None or court is None:
                t = fast if fast is not None else policy.cap(ft, use_net)
                how = "fast_lane" if fast is not None else "rules"
                why = policy.explain(ft, use_net)
            else:
                n_court += 1
                d = court.decide(num, rid, ft)
                t = d["tier"]
                how = "court"
                why = list(d["reasons"]) if isinstance(d["reasons"], list) else [str(d["reasons"])]
                n_human += d["human_review"]
                n_fail += d["confidence"] == 0.0 and d["trace"][:1] != [] and d["trace"][0].startswith("LLM failure")
                if log_cases:
                    cases.append({"report_id": rid, "number": num, "truth": truth_n.get(num), **d})
            if memory is not None and t in policy.BLOCKING:
                memory.record(num, t, rid, prof, net)          # write the verdict back into gang memory
            decisions.append({"report_id": rid, "number": num, "tier": t, "decided_by": how,
                              "gang": prof.get("gang"), "payment_ids": prof.get("own_payment_ids", []),
                              "imei": net.get("imei") if net.get("available") else None,
                              "reasons": why, "evidence_reports": prof.get("evidence_reports", [])})
        tier[num] = t
        if t in policy.BLOCKING and num not in first_flag:
            first_flag[num] = seen[num]

    scams = [n for n in tier if truth_n.get(n) == "scam_sim"]
    innocent = [n for n in tier if truth_n.get(n) in ("innocent", "spoofed_victim")]
    spoofed = [n for n in tier if truth_n.get(n) == "spoofed_victim"]
    flagged = [n for n in scams if tier[n] in policy.BLOCKING]
    ever = [n for n in scams if n in first_flag]
    res = {
        "mode": mode,
        "scam_numbers": len(scams),
        "scam_recall": round(len(flagged) / len(scams), 3),
        "first_report_catch": round(sum(first_flag.get(n) == 1 for n in scams) / len(scams), 3),
        "mean_reports_to_flag": round(sum(first_flag[n] for n in ever) / max(len(ever), 1), 2),
        "innocent_numbers": len(innocent),
        "false_block_rate": round(sum(tier[n] in policy.BLOCKING for n in innocent) / len(innocent), 3),
        "spoof_identified": round(sum(tier[n] == "SPOOFED_VICTIM" for n in spoofed) / max(len(spoofed), 1), 3),
        "court_share": round(n_court / n_decisions, 3),
        "human_review_cases": n_human,
        "llm_fallbacks": n_fail,
    }
    if log_cases:
        json.dump(cases, open(OUT / f"cases_{mode}.json", "w"), indent=1, ensure_ascii=False)
    json.dump({"final_tiers": tier, "decisions": decisions}, open(OUT / f"decisions_{mode}.json", "w"), indent=1)
    return res


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    modes = sys.argv[1:] or ["baseline_k3", "rules_no_net", "rules_no_sip", "rules_no_memory", "rules", "court_no_defender", "court"]
    data = load()
    results = []
    for m in modes:
        t0 = time.time()
        res = run(m, *data, log_cases=m.startswith("court"))
        res["seconds"] = round(time.time() - t0, 1)
        results.append(res)
        print(json.dumps(res), flush=True)
        json.dump(res, open(OUT / f"{m}.json", "w"), indent=1)
