"""Plain-code rules: the fast lane and the Rule Checker (the "law" of the fraud court).

Tiers follow DoT's FRI style (Medium / High / Very High) plus two non-block outcomes:
  NO_ACTION        nothing suspicious enough to act on
  SPOOFED_VICTIM   caller-ID was faked; the owner is a victim, never blocked
"""
from __future__ import annotations

TIERS = ["NO_ACTION", "SPOOFED_VICTIM", "MEDIUM", "HIGH", "VERY_HIGH"]
RANK = {"NO_ACTION": 0, "SPOOFED_VICTIM": 0, "MEDIUM": 1, "HIGH": 2, "VERY_HIGH": 3}
BLOCKING = {"HIGH", "VERY_HIGH"}


def features(profile: dict, net: dict, scam_type: str, official: bool, memory: dict | None = None) -> dict:
    f = net.get("flags", {}) if net.get("available") else {}
    memory = memory or {}
    return {
        "memory_payment": bool(memory.get("confirmed_payment_ids")),
        "memory_phone": bool(memory.get("same_phone_as_confirmed")),
        "official": official,
        "text_says_scam": scam_type != "not_scam",
        "reports": profile.get("reports_as_sender", 0),
        "distinct_reporters": profile.get("distinct_reporters", 0),
        "payment_link": profile.get("gang_reports_from_other_numbers", 0) >= 1 and bool(profile.get("own_payment_ids")),
        "gang_reports_other_numbers": profile.get("gang_reports_from_other_numbers", 0),
        "has_payment_id": bool(profile.get("own_payment_ids")),
        "new_sim": f.get("new_sim", False),
        "call_burst": f.get("call_burst", False),
        "imei_shared": f.get("imei_shared", False),
        "imei_farm": f.get("imei_farm", False),
        "cli_spoofed": f.get("cli_spoofed", False),
    }


def cap(ft: dict, use_network: bool = True) -> str:
    """Highest tier the evidence legally allows."""
    net = use_network
    if ft["official"]:
        return "NO_ACTION"
    if net and ft["cli_spoofed"]:
        return "SPOOFED_VICTIM"
    strong_net = net and (ft["imei_farm"] or (ft["new_sim"] and ft["call_burst"]))
    same_phone = net and ft.get("memory_phone", False)      # new SIM in a phone already used by a confirmed scam SIM
    many = ft["distinct_reporters"] >= 3
    if ft["payment_link"] and (many or (net and ft["imei_farm"]) or same_phone):
        return "VERY_HIGH"
    if ft["payment_link"] or many or strong_net or same_phone:
        return "HIGH"
    if ft["text_says_scam"] or ft["reports"] >= 1:
        return "MEDIUM"
    return "NO_ACTION"


def explain(ft: dict, use_network: bool = True) -> list[str]:
    """Plain-English reasons behind the rule cap, for the audit trail."""
    net, r = use_network, []
    if ft["official"]:
        r.append("number is an official helpline (allowlist)")
    if net and ft["cli_spoofed"]:
        r.append("caller-ID spoofing detected (SIP headers / international gateway): owner is a victim")
    if ft["payment_link"]:
        r.append("shares a payment ID or link with reports from other numbers in the same gang")
    if ft["distinct_reporters"] >= 3:
        r.append(f"reported by {ft['distinct_reporters']} different citizens")
    if net and ft["imei_farm"]:
        r.append("phone (IMEI) used by 5+ SIMs (SIM farm)")
    elif net and ft["imei_shared"]:
        r.append("phone (IMEI) shared by 3+ SIMs")
    if net and ft["new_sim"] and ft["call_burst"]:
        r.append("new SIM with a burst of outgoing calls")
    if net and ft.get("memory_phone"):
        r.append("same phone as an already-confirmed scam SIM (gang memory)")
    if ft.get("memory_payment"):
        r.append("payment ID belongs to an already-confirmed scam SIM (gang memory)")
    if not r and ft["text_says_scam"]:
        r.append("report text describes a scam, but no corroborating evidence yet")
    return r or ["no scam indicators"]


def fast_lane(ft: dict, use_network: bool = True) -> str | None:
    """Decide clear cases without the court. None means 'unclear, send to court'."""
    c = cap(ft, use_network)
    if c in ("NO_ACTION", "SPOOFED_VICTIM") and (ft["official"] or c == "SPOOFED_VICTIM"):
        return c
    if not ft["text_says_scam"] and not ft["has_payment_id"] and ft["gang_reports_other_numbers"] == 0:
        return "NO_ACTION"                                  # genuine message reported by mistake
    if c == "VERY_HIGH" and (ft["distinct_reporters"] >= 3 and (not use_network or ft["imei_shared"])):
        return "VERY_HIGH"                                  # overwhelming evidence
    return None


def check(tier: str, evidence_ids: list[str], valid_ids: set[str], ft: dict, use_network: bool = True) -> list[str]:
    """Rule Checker: returns a list of violations (empty = verdict allowed)."""
    v = []
    c = cap(ft, use_network)
    if tier not in TIERS:
        v.append(f"unknown tier {tier}")
    if c == "SPOOFED_VICTIM" and tier != "SPOOFED_VICTIM":
        v.append("caller-ID check shows spoofing: the number owner is a victim and must not be blocked")
    elif RANK.get(tier, 0) > RANK[c]:
        v.append(f"evidence only allows up to {c}, verdict was {tier}")
    cited = [e for e in evidence_ids if e in valid_ids]
    if len(cited) < 2:
        v.append("verdict must cite at least 2 valid evidence IDs")
    return v
