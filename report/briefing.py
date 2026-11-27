"""Officer briefing: one block list per scam gang, with evidence.

Reads the decisions of an evaluation run and the gang graph, and writes
eval/results/officer_report.md (for people) and officer_report.json (for systems).

  python report/briefing.py [mode] [--llm]

--llm adds a two-sentence plain-English summary per gang written by the local model.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from graph.gangs import FraudGraph  # noqa: E402

DATA, RES = ROOT / "data", ROOT / "eval" / "results"
BLOCK = {"HIGH", "VERY_HIGH"}


def build(mode: str = "court", use_llm: bool = False) -> list[dict]:
    dec = json.load(open(RES / f"decisions_{mode}.json"))
    tiers = dec["final_tiers"]
    imei_of = {d["number"]: d["imei"] for d in dec["decisions"] if d.get("imei")}
    clues = json.load(open(DATA / "clues.json"))
    fg = FraudGraph()
    for line in open(DATA / "reports.jsonl"):
        r = json.loads(line)
        fg.add_report(r, clues[r["report_id"]])

    seen, gangs = set(), []
    for rid in fg.order:
        lab = fg.gang_label(rid)
        if not lab.startswith("C-") or lab in seen:
            continue
        seen.add(lab)
        g = fg.gang_summary(rid)
        senders = sorted({fg.reports[m]["reported_number"] for m in g["reports"]})
        block = sorted([n for n in senders if tiers.get(n) in BLOCK], key=lambda n: tiers[n] != "VERY_HIGH")
        protect = [n for n in senders if tiers.get(n) == "SPOOFED_VICTIM"]
        watch = [n for n in senders if tiers.get(n) == "MEDIUM"]
        callbacks = [p for p in g["phones"] if p not in senders]
        gangs.append({
            "gang": lab,
            "scam_types": g["scam_types"],
            "reports": len(g["reports"]),
            "citizens": g["distinct_reporters"],
            "block_numbers": [{"number": n, "tier": tiers[n], "imei": imei_of.get(n)} for n in block],
            "callback_numbers_to_block": callbacks,
            "share_with_banks": g["upis"] + g["urls"],
            "protect_spoofed_victims": protect,
            "watch_list": watch,
            "phones_imei": sorted({imei_of[n] for n in block if imei_of.get(n)}),
            "evidence_reports": g["reports"][:8],
        })
    gangs.sort(key=lambda x: -x["reports"])
    if use_llm:
        import ollama
        for gg in gangs:
            r = ollama.chat(model="qwen3:4b", think=False, options={"temperature": 0}, messages=[{"role": "user", "content":
                f"Write 2 short plain-English sentences for a telecom fraud officer summarising this scam gang. "
                f"Use only these facts: {json.dumps({k: gg[k] for k in ('scam_types', 'reports', 'citizens', 'block_numbers', 'share_with_banks', 'protect_spoofed_victims')})}"}])
            gg["summary"] = r.message.content.strip()
    return gangs


def to_markdown(gangs: list[dict], mode: str) -> str:
    out = [f"# FraudLens officer briefing ({mode})", "",
           "_Synthetic data. All numbers, UPI IDs, links and IMEIs are made up._", ""]
    for g in gangs:
        out += [f"## Gang {g['gang']}: {', '.join(g['scam_types'])}",
                f"{g['reports']} reports from {g['citizens']} citizens.", ""]
        if g.get("summary"):
            out += [g["summary"], ""]
        if g["block_numbers"]:
            out.append("**Block now:** " + ", ".join(f"{b['number']} ({b['tier']})" for b in g["block_numbers"]))
        if g["callback_numbers_to_block"]:
            out.append("**Callback numbers in scam scripts:** " + ", ".join(g["callback_numbers_to_block"]))
        if g["share_with_banks"]:
            out.append("**Share with banks / payment platforms:** " + ", ".join(g["share_with_banks"]))
        if g["phones_imei"]:
            out.append("**Phones (IMEI) used by this gang:** " + ", ".join(g["phones_imei"]))
        if g["protect_spoofed_victims"]:
            out.append("**Do NOT block (caller-ID spoofed, owner is a victim):** " + ", ".join(g["protect_spoofed_victims"]))
        if g["watch_list"]:
            out.append("**Watch (not enough evidence yet):** " + ", ".join(g["watch_list"]))
        out += ["**Evidence:** " + ", ".join(g["evidence_reports"]), ""]
    return "\n".join(out)


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    mode = args[0] if args else "court"
    gangs = build(mode, use_llm="--llm" in sys.argv)
    json.dump(gangs, open(RES / "officer_report.json", "w"), indent=1)
    (RES / "officer_report.md").write_text(to_markdown(gangs, mode))
    print(f"wrote officer_report.md with {len(gangs)} gangs")
