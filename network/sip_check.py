"""SIP caller-ID spoofing check.

Parses raw SIP INVITE messages (RFC 3261) and compares the number shown to the user
(From) with the identity the network vouches for (P-Asserted-Identity, RFC 3325)
and with the route the call took (Via headers).

A call is flagged as spoofed when
  * it shows an Indian +91 number but entered through an international gateway
    (the pattern DoT's international spoofed-call prevention system blocks), or
  * the network-asserted identity is a different number and no Diversion header
    explains it (forwarded calls legitimately differ).

A missing P-Asserted-Identity on a domestic route is NOT treated as spoofing on its
own, because some legacy trunks omit it.
"""
from __future__ import annotations

import json
import re
from collections import defaultdict
from functools import lru_cache
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent / "data"
INTL_GATEWAY_HOSTS = ("intl-gw.example",)
URI_NUM = re.compile(r"sip:([+\d]+)@")


def parse(raw: str) -> dict:
    """Return start line, headers (repeated headers keep every value in order) and body."""
    head, _, body = raw.partition("\r\n\r\n")
    lines = head.split("\r\n")
    headers: dict[str, list[str]] = defaultdict(list)
    for line in lines[1:]:
        if ":" in line:
            name, _, value = line.partition(":")
            headers[name.strip().lower()].append(value.strip())
    return {"start": lines[0], "headers": dict(headers), "body": body}


def _num(value: str | None) -> str | None:
    m = URI_NUM.search(value or "")
    return m.group(1) if m else None


def check_invite(raw: str) -> dict:
    h = parse(raw)["headers"]
    shown = _num(h.get("from", [None])[0])
    asserted = _num(h.get("p-asserted-identity", [None])[0])
    route = [v.split()[1].split(":")[0] for v in h.get("via", [])][::-1]   # origin first
    diverted = "diversion" in h
    intl_route = any(host.endswith(INTL_GATEWAY_HOSTS) for host in route)
    reasons = []
    if intl_route and shown and shown.startswith("+91"):
        reasons.append("Indian number arrived via an international gateway")
    if asserted and shown and asserted != shown and not diverted:
        reasons.append(f"network-asserted identity {asserted} differs from shown number")
    return {"shown": shown, "asserted": asserted, "route": route, "diverted": diverted,
            "spoofed": bool(reasons), "reasons": reasons}


@lru_cache(maxsize=1)
def _by_number() -> dict:
    path = DATA / "sip_invites.jsonl"
    out: dict[str, list[dict]] = defaultdict(list)
    if path.exists():
        for line in open(path):
            r = json.loads(line)
            out[r["reported_number"]].append({"report_id": r["report_id"], **check_invite(r["invite"])})
    return dict(out)


def sip_evidence(number: str) -> dict:
    """Summary of every reported call from this number that has SIP signalling."""
    calls = _by_number().get(number, [])
    if not calls:
        return {"available": False}
    spoofed = [c for c in calls if c["spoofed"]]
    return {"available": True, "calls": len(calls), "spoofed_calls": len(spoofed),
            "spoofed_share": round(len(spoofed) / len(calls), 2),
            "reasons": sorted({r for c in spoofed for r in c["reasons"]}),
            "example_route": calls[0]["route"]}
