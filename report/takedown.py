"""Takedown packet: structured, auditable action lists for operators, CEIR and payment platforms.

A DIP-style export of the final verdicts of an evaluation run (the format is our own;
real Digital Intelligence Platform formats are not public). Every row carries the
reasons and the citizen report IDs it rests on, so each action can be audited.

  python report/takedown.py [mode]

Writes eval/results/takedown/
  packet.json                 everything, with an audit trail per action
  sim_disconnection.csv       numbers rated HIGH / VERY_HIGH  -> telecom service providers
  imei_block_ceir.csv         phones (IMEI) used by those SIMs -> CEIR blocking
  payment_ids_share.csv       UPI IDs and links of those gangs -> banks / NPCI
  do_not_block.csv            numbers whose caller-ID was spoofed -> protect the owner
"""
from __future__ import annotations

import csv
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from graph.gangs import FraudGraph          # noqa: E402
from network.sip_check import sip_evidence  # noqa: E402

DATA, RES = ROOT / "data", ROOT / "eval" / "results"
BLOCK = {"HIGH", "VERY_HIGH"}


def build(mode: str = "rules") -> dict:
    dec = json.load(open(RES / f"decisions_{mode}.json"))
    final = {}                                       # last decision per number = its final verdict
    for d in dec["decisions"]:
        final[d["number"]] = d

    clues = json.load(open(DATA / "clues.json"))
    fg = FraudGraph()
    for line in open(DATA / "reports.jsonl"):
        r = json.loads(line)
        fg.add_report(r, clues[r["report_id"]])

    def gang_label(number: str) -> str | None:
        p = fg.number_profile(number)
        return fg.gang_label(p["evidence_reports"][0]) if p.get("known") and p["evidence_reports"] else None

    sims, imeis, payments, protect = [], {}, {}, []
    for n, d in final.items():
        gang = gang_label(n)
        audit = {"decided_by": d["decided_by"], "reasons": d.get("reasons", []),
                 "evidence_reports": d.get("evidence_reports", [])}
        if d["tier"] in BLOCK:
            sims.append({"number": n, "risk_tier": d["tier"], "gang": gang, "action": "disconnect / re-verify KYC", **audit})
            if d.get("imei"):
                row = imeis.setdefault(d["imei"], {"imei": d["imei"], "action": "block on CEIR", "linked_numbers": [], "gangs": set()})
                row["linked_numbers"].append(n)
                row["gangs"].add(gang)
            for pid in d.get("payment_ids", []):
                kind = "link" if pid.startswith(("http", "www")) or "/" in pid else "upi_id"
                row = payments.setdefault(pid, {"payment_id": pid, "type": kind, "action": "share with banks / NPCI",
                                                "linked_numbers": [], "gangs": set()})
                row["linked_numbers"].append(n)
                row["gangs"].add(gang)
        elif d["tier"] == "SPOOFED_VICTIM":
            sip = sip_evidence(n)
            protect.append({"number": n, "action": "do NOT block: caller-ID spoofed, owner is a victim",
                            "sip_reasons": sip.get("reasons", []), **audit})

    def finish(rows):
        out = []
        for r in rows.values():
            r["gangs"] = sorted(g for g in r["gangs"] if g)
            r["imei_sims"] = len(r["linked_numbers"]) if "imei" in r else None
            out.append({k: v for k, v in r.items() if v is not None})
        return sorted(out, key=lambda r: -len(r["linked_numbers"]))

    sims.sort(key=lambda r: (r["risk_tier"] != "VERY_HIGH", r["gang"] or "", r["number"]))
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source_run": mode,
        "note": "Synthetic data. All numbers, IMEIs, UPI IDs and links are made up. DIP-style format, not an official schema.",
        "summary": {"sims_to_disconnect": len(sims), "imeis_to_block": len(imeis),
                    "payment_ids_to_share": len(payments), "numbers_to_protect": len(protect)},
        "sim_disconnection": sims,
        "imei_block_ceir": finish(imeis),
        "payment_ids_share": finish(payments),
        "do_not_block": protect,
    }


def flat(v) -> str:
    return "; ".join(map(str, v)) if isinstance(v, list) else ("" if v is None else str(v))


def write(packet: dict, out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    json.dump(packet, open(out / "packet.json", "w"), indent=1)
    for key in ("sim_disconnection", "imei_block_ceir", "payment_ids_share", "do_not_block"):
        rows = packet[key]
        name = {"imei_block_ceir": "imei_block_ceir", "payment_ids_share": "payment_ids_share"}.get(key, key)
        with open(out / f"{name}.csv", "w", newline="") as f:
            if not rows:
                continue
            cols = list(dict.fromkeys(k for r in rows for k in r))
            w = csv.DictWriter(f, fieldnames=cols)
            w.writeheader()
            for r in rows:
                w.writerow({k: flat(r.get(k)) for k in cols})


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "rules"
    p = build(mode)
    write(p, RES / "takedown")
    print(json.dumps(p["summary"]))
