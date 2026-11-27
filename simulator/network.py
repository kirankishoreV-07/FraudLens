"""Telecom network evidence simulator (CDR / IMEI / SIM age / caller-ID check).

Real CDRs are private operator data, so this generates realistic per-number
network signals for every number in the synthetic dataset. Profiles:

  scam_sim        new SIM, burst of short outgoing calls, phone (IMEI) shared by many SIMs
  innocent        old SIM, balanced calls, one SIM per phone
  spoofed_victim  innocent profile, but the reported calls arrived from an
                  international gateway while showing this +91 number (CLI spoofing)

About 15% of scam SIMs are made deliberately "quiet" and some innocents are
heavy callers (delivery staff, call centres) so the signals are not trivially separable.

Output: data/network.json  number -> signals
"""
from __future__ import annotations

import json
import random
from collections import Counter
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent / "data"
rng = random.Random(11)


def main() -> None:
    truth = json.load(open(DATA / "truth_numbers.json"))
    world = json.load(open(DATA / "gangs.json"))

    imei_of: dict[str, str] = {}
    for g in world["gangs"]:
        for s in g["sims"]:
            imei_of[s["number"]] = s["imei"]

    signals: dict[str, dict] = {}
    for number, role in truth.items():
        if role == "official":
            continue
        if role == "scam_sim":
            quiet = rng.random() < 0.30          # careful gangs: older SIMs, low volume
            sig = {
                "sim_age_days": rng.randint(1, 12) if not quiet else rng.randint(40, 200),
                "out_calls_7d": rng.randint(150, 450) if not quiet else rng.randint(20, 60),
                "in_calls_7d": rng.randint(0, 8),
                "avg_call_sec": rng.randint(15, 70),
                "distinct_callees_7d": None,
                "imei": imei_of.get(number, "35" + "".join(rng.choice("0123456789") for _ in range(13))),
                "tower_changes_24h": rng.randint(0, 3),
                "reported_calls_intl_origin": 0.0,
            }
        else:
            heavy = rng.random() < 0.25          # delivery agent / small business
            fresh = rng.random() < 0.20          # innocent person who just bought a new SIM
            # domestic spoofing (e.g. via a SIM box inside India) is invisible to the
            # international-gateway check, so ~30% of spoofed victims are NOT detected
            intl = 0.0
            if role == "spoofed_victim":
                intl = round(rng.uniform(0.8, 1.0), 2) if rng.random() < 0.7 else round(rng.uniform(0.0, 0.3), 2)
            sig = {
                "sim_age_days": rng.randint(2, 25) if fresh else rng.randint(200, 3500),
                "out_calls_7d": rng.randint(80, 220) if heavy else rng.randint(5, 45),
                "in_calls_7d": rng.randint(60, 200) if heavy else rng.randint(5, 50),
                "avg_call_sec": rng.randint(40, 300),
                "distinct_callees_7d": None,
                "imei": "35" + "".join(rng.choice("0123456789") for _ in range(13)),
                "tower_changes_24h": rng.randint(0, 6),
                "reported_calls_intl_origin": intl,
            }
        sig["distinct_callees_7d"] = int(sig["out_calls_7d"] * rng.uniform(0.6, 0.98))
        signals[number] = sig

    per_imei = Counter(s["imei"] for s in signals.values())
    for s in signals.values():
        s["sims_on_same_imei"] = per_imei[s["imei"]]

    json.dump(signals, open(DATA / "network.json", "w"), indent=1)
    print(f"network signals for {len(signals)} numbers; max SIMs on one IMEI = {max(per_imei.values())}")


if __name__ == "__main__":
    main()
