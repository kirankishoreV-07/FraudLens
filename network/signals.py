"""network_signals tool: telecom evidence for one number (CDR, IMEI, SIM age, caller-ID check)."""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

from network.sip_check import sip_evidence

DATA = Path(__file__).resolve().parent.parent / "data"


@lru_cache(maxsize=1)
def _table() -> dict:
    return json.load(open(DATA / "network.json"))


def network_signals(number: str, use_sip: bool = True) -> dict:
    s = _table().get(number)
    if s is None:
        return {"number": number, "available": False}
    ratio_in_out = s["in_calls_7d"] / max(s["out_calls_7d"], 1)
    flags = {
        "new_sim": s["sim_age_days"] < 30,
        "call_burst": s["out_calls_7d"] >= 120 and ratio_in_out < 0.1,
        "short_calls": s["avg_call_sec"] < 75,
        "imei_shared": s["sims_on_same_imei"] >= 3,
        "imei_farm": s["sims_on_same_imei"] >= 5,
        "cli_spoofed": s["reported_calls_intl_origin"] >= 0.5,
    }
    sip = sip_evidence(number) if use_sip else {"available": False}
    if sip["available"]:                       # SIP headers are direct evidence: they decide the spoofing flag
        flags["cli_spoofed"] = sip["spoofed_share"] >= 0.5
    return {"number": number, "available": True, **s, "in_out_ratio": round(ratio_in_out, 3),
            "sip": sip, "flags": flags}
