"""SIP signalling simulator: one SIP INVITE per citizen-reported *call*.

Voice calls over 4G/5G (VoLTE / VoNR, IMS core) and internet telephony are set up with
SIP (RFC 3261). Three headers matter for caller-ID spoofing:

  From                  the number shown to the person called. The caller controls it, so it can be faked.
  P-Asserted-Identity   the identity the trusted operator network vouches for (RFC 3325).
  Via                   one line per hop the call passed through (the route), newest first.

Ground truth decides how each INVITE looks:

  genuine call (scam SIM or innocent)   PAI = From, every hop inside Indian operator networks
  spoofed, international gateway        From shows the +91 victim, route enters via an
                                        international gateway, PAI missing or foreign
  spoofed, domestic VoIP trunk          From shows the victim, PAI is the trunk's real number
  spoofed, fully forged                 PAI forged to match From on an untrusted domestic hop:
                                        invisible to header checks (kept on purpose)

Realistic noise on genuine calls: forwarded calls carry a Diversion header and a different PAI
(legitimate), and some legacy trunks omit PAI.

Output: data/sip_invites.jsonl  {"report_id", "reported_number", "invite": raw SIP text}
All numbers and hosts are made up (.example domains).
"""
from __future__ import annotations

import json
import random
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent / "data"
rng = random.Random(23)

IN_OPERATORS = ["ims.opa.example", "ims.opb.example", "ims.opc.example"]
INTL_GATEWAYS = ["igw1.intl-gw.example", "igw2.intl-gw.example"]
FOREIGN_TRUNKS = ["sbc.voip-carrier.example", "pbx.cloudtel.example"]
IN_TRUNKS = ["sbc.in-voip.example"]


def rand_in_number() -> str:
    return "+91" + rng.choice("6789") + "".join(rng.choice("0123456789") for _ in range(9))


def rand_foreign_number() -> str:
    return rng.choice(["+44", "+1", "+855", "+66"]) + "".join(rng.choice("0123456789") for _ in range(10))


def branch() -> str:
    return "z9hG4bK" + "".join(rng.choice("abcdef0123456789") for _ in range(10))


def invite(from_num: str, to_num: str, pai: str | None, hops: list[str], diversion: str | None = None) -> str:
    """Build a raw SIP INVITE. hops are listed origin first; Via headers are written newest first."""
    call_id = "".join(rng.choice("abcdef0123456789") for _ in range(16))
    lines = [f"INVITE sip:{to_num}@{hops[-1]} SIP/2.0"]
    for h in reversed(hops):
        lines.append(f"Via: SIP/2.0/UDP {h}:5060;branch={branch()}")
    lines += [
        "Max-Forwards: 66",
        f'From: <sip:{from_num}@{hops[0]}>;tag={rng.randint(10000, 99999)}',
        f"To: <sip:{to_num}@{hops[-1]}>",
        f"Call-ID: {call_id}@{hops[0]}",
        "CSeq: 1 INVITE",
    ]
    if pai:
        lines.append(f"P-Asserted-Identity: <sip:{pai}@{hops[0]}>")
    if diversion:
        lines.append(f"Diversion: <sip:{diversion}@{hops[0]}>;reason=unconditional")
    lines += ["Content-Type: application/sdp", "Content-Length: 0", ""]
    return "\r\n".join(lines)


def main() -> None:
    truth = json.load(open(DATA / "truth_numbers.json"))
    net = json.load(open(DATA / "network.json"))
    reports = [json.loads(l) for l in open(DATA / "reports.jsonl")]

    # one spoofing method per victim number, consistent with the network simulator:
    # victims whose calls came in from abroad use the international gateway; the
    # domestic ones are split between a VoIP trunk (detectable) and full forgery (not)
    # (fixed alternating split, not random, so both domestic cases are always present; README states the split)
    mode: dict[str, str] = {}
    domestic = 0
    for n, role in truth.items():
        if role == "spoofed_victim":
            if net[n]["reported_calls_intl_origin"] >= 0.5:
                mode[n] = "intl_gateway"
            else:
                mode[n] = "domestic_trunk" if domestic % 2 == 0 else "forged"
                domestic += 1

    out = []
    for r in reports:
        if r["channel"] != "call":
            continue
        n = r["reported_number"]
        callee = rand_in_number()
        home = rng.choice(IN_OPERATORS)
        far = rng.choice([o for o in IN_OPERATORS if o != home])
        m = mode.get(n)
        if m == "intl_gateway":
            pai = rand_foreign_number() if rng.random() < 0.5 else None
            msg = invite(n, callee, pai, [rng.choice(FOREIGN_TRUNKS), rng.choice(INTL_GATEWAYS), far])
        elif m == "domestic_trunk":
            msg = invite(n, callee, rand_in_number(), [IN_TRUNKS[0], home, far])
        elif m == "forged":
            msg = invite(n, callee, n, [IN_TRUNKS[0], home, far])
        else:                                            # genuine call from this SIM
            u = rng.random()
            if u < 0.06:                                 # forwarded: PAI differs, Diversion explains it
                msg = invite(n, callee, rand_in_number(), [home, far], diversion=n)
            elif u < 0.11:                               # legacy trunk without PAI
                msg = invite(n, callee, None, [home, far])
            else:
                msg = invite(n, callee, n, [home, far])
        out.append({"report_id": r["report_id"], "reported_number": n, "invite": msg})

    with open(DATA / "sip_invites.jsonl", "w") as f:
        for o in out:
            f.write(json.dumps(o) + "\n")
    print(f"wrote {len(out)} SIP INVITEs; spoofing modes: "
          f"{ {k: list(mode.values()).count(k) for k in set(mode.values())} }")


if __name__ == "__main__":
    main()
