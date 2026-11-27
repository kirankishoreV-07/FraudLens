"""Synthetic FraudLens dataset.

Builds a realistic stream of citizen fraud reports (Chakshu-style) produced by
known scam gangs, plus innocent numbers, spoofed-caller victims and tricky
cases. Every identifier is made up. Ground truth is saved next to the data so
every metric in eval/ can be computed honestly.

Output (data/):
  reports.jsonl        one citizen report per line (what the system sees)
  truth_reports.json   report_id -> gang_id (or null) and scam_type
  truth_numbers.json   phone number -> role (scam_sim / innocent / spoofed_victim / official)
  gangs.json           gang definitions (for reference only, never read by the system)
"""
from __future__ import annotations

import hashlib
import json
import random
from datetime import datetime, timedelta
from pathlib import Path

SEED = 7
OUT = Path(__file__).parent
START = datetime(2026, 10, 1, 9, 0)
DAYS = 45

rng = random.Random(SEED)

# ---------------------------------------------------------------- templates
# {upi} {url} {cb} (callback number) {amt} placeholders.
TEMPLATES = {
    "digital_arrest": [
        "This is CBI cyber cell. A parcel in your name has illegal items. You are under digital arrest. Call {cb} immediately and transfer Rs {amt} to {upi} for verification.",
        "Mumbai Police notice: your Aadhaar is linked to money laundering. Stay on video call, do not tell family. Pay security deposit Rs {amt} to {upi}.",
        "Aapke naam par FIR darj hai. Digital arrest se bachne ke liye turant {cb} par call karein aur Rs {amt} {upi} par bhejein.",
    ],
    "fake_kyc": [
        "Dear customer your bank KYC has expired, account will be blocked today. Update KYC now: {url}",
        "ALERT: Your account is suspended due to pending KYC. Click {url} to verify PAN within 24 hrs.",
        "Priy grahak, aapka KYC update nahi hua hai. Khata band ho jayega. Abhi update karein {url}",
    ],
    "electricity_bill": [
        "Dear consumer your electricity power will be disconnected tonight at 9.30 pm because previous month bill was not updated. Call officer {cb}",
        "EB NOTICE: Your power connection will be cut today. Pay pending bill Rs {amt} to {upi} immediately to avoid disconnection.",
        "உங்கள் மின் இணைப்பு இன்று இரவு துண்டிக்கப்படும். உடனே {cb} அழைக்கவும்.",
    ],
    "courier_parcel": [
        "Your parcel is held at customs due to incomplete address. Pay redelivery fee Rs {amt} at {url}",
        "India Post: package could not be delivered. Update address and pay Rs {amt} here {url} within 12 hours.",
    ],
    "investment_trading": [
        "Join our VIP stock tips group, guaranteed 300% returns in 7 days. Start with Rs {amt}, pay to {upi}. Details {url}",
        "SEBI registered expert advice! Daily profit Rs 5000. Invest Rs {amt} via {upi} and get returns tomorrow.",
    ],
    "part_time_job": [
        "Hello, we are hiring part time work from home. Like YouTube videos and earn Rs 3000 daily. Contact {cb} on WhatsApp.",
        "Part time job offer: complete simple tasks, earn Rs 500 per task. Registration fee Rs {amt} to {upi}.",
        "Ghar baithe kamaayein Rs 2000 roz. Sirf videos like karne hain. WhatsApp karein {cb}",
    ],
    "loan_app": [
        "Instant loan approved Rs 5,00,000 without CIBIL. Pay processing fee Rs {amt} to {upi} to release amount.",
        "Pre-approved personal loan at 0% interest. Download app {url} and pay Rs {amt} file charge.",
    ],
    "lottery_prize": [
        "Congratulations! Your mobile number won Rs 25 lakh in KBC lucky draw. To claim pay tax Rs {amt} to {upi} and call {cb}",
        "You have won an iPhone in our anniversary contest. Pay delivery charge Rs {amt} at {url}",
    ],
    "trai_impersonation": [
        "This is TRAI. Your mobile number will be blocked in 2 hours due to illegal activity. Press 9 or call {cb} to stop disconnection.",
        "DoT notice: your SIM is used in cyber crime and will be deactivated today. Call {cb} for verification.",
    ],
    "sextortion_video_call": [
        "We have recorded your video call. Pay Rs {amt} to {upi} or video will be sent to your contacts.",
    ],
}

# synonym swaps so the same gang's script is not byte-identical every time
SWAPS = [
    ("immediately", "right now"), ("today", "within today"), ("blocked", "suspended"),
    ("Dear customer", "Dear user"), ("Pay", "Send"), ("Call", "Contact"), ("Click", "Open"),
    ("will be", "is going to be"), ("account", "a/c"), ("Rs", "INR"),
]

GANG_TYPES = [
    "digital_arrest", "fake_kyc", "fake_kyc", "electricity_bill", "courier_parcel",
    "investment_trading", "part_time_job", "part_time_job", "loan_app",
    "lottery_prize", "trai_impersonation", "sextortion_video_call",
]

OFFICIAL_NUMBERS = ["1930", "+911800112211", "+911800425380"]  # helpline-style (allowlisted)
OFFICIAL_DOMAINS = ["sancharsaathi.gov.in", "cybercrime.gov.in", "onlinesbi.sbi"]

used_numbers: set[str] = set()


def new_number() -> str:
    while True:
        n = "+91" + rng.choice("6789") + "".join(rng.choice("0123456789") for _ in range(9))
        if n not in used_numbers:
            used_numbers.add(n)
            return n


def new_imei() -> str:
    return "35" + "".join(rng.choice("0123456789") for _ in range(13))


def new_upi(tag: str) -> str:
    handle = rng.choice(["okfakebank", "fakepay", "demoupi", "ybldemo"])
    return f"{tag}.{rng.randint(100, 9999)}@{handle}"


def new_url(tag: str) -> str:
    return f"https://{tag}-{rng.randint(10, 99)}.{rng.choice(['example', 'test', 'invalid'])}/{rng.choice(['verify', 'pay', 'kyc', 'claim'])}"


def mutate(text: str) -> str:
    for a, b in SWAPS:
        if a in text and rng.random() < 0.35:
            text = text.replace(a, b, 1)
    if rng.random() < 0.2:
        text = text.upper() if rng.random() < 0.3 else text + rng.choice([" !!", " ⚠️", " Urgent."])
    return text


def reporter_id() -> str:
    # reporter identity is only ever stored hashed (privacy by design)
    return hashlib.sha256(f"citizen-{rng.randint(1, 60000)}".encode()).hexdigest()[:12]


def ts(day: float) -> str:
    return (START + timedelta(days=day, minutes=rng.randint(0, 600))).isoformat(timespec="minutes")


# ---------------------------------------------------------------- build gangs
gangs = []
for gi, stype in enumerate(GANG_TYPES):
    tag = stype.split("_")[0][:6] + str(gi)
    n_sims = rng.randint(4, 8)
    imeis = [new_imei() for _ in range(rng.randint(1, 2))]
    sims = []
    start = rng.uniform(0, 12)
    for s in range(n_sims):
        active_from = start + s * rng.uniform(3, 6)            # rotation: a new SIM every few days
        sims.append({
            "number": new_number(),
            "imei": rng.choice(imeis),
            "active_from": round(active_from, 2),
            "active_to": round(active_from + rng.uniform(3, 7), 2),
        })
    gangs.append({
        "gang_id": f"G{gi:02d}",
        "scam_type": stype,
        "upis": [new_upi(tag) for _ in range(rng.randint(1, 2))],
        "urls": [new_url(tag) for _ in range(rng.randint(1, 2))],
        "callbacks": [new_number() for _ in range(rng.randint(1, 2))],
        "imeis": imeis,
        "sims": sims,
        "template_ids": rng.sample(range(len(TEMPLATES[stype])), k=min(2, len(TEMPLATES[stype]))),
    })

reports: list[dict] = []
truth_reports: dict[str, dict] = {}
truth_numbers: dict[str, str] = {n: "official" for n in OFFICIAL_NUMBERS}


def add_report(day, number, channel, text, gang_id, stype, kind):
    rid = f"R{len(reports) + 1:04d}"
    reports.append({
        "report_id": rid,
        "received_at": ts(day),
        "reporter": reporter_id(),
        "channel": channel,
        "reported_number": number,
        "text": text,
    })
    truth_reports[rid] = {"gang_id": gang_id, "scam_type": stype, "kind": kind}


# Real reports are messy. Citizens often type a vague note with no identifiers,
# or retype a UPI ID with spaces. Mule accounts are sometimes shared by two gangs.
VAGUE_NOTES = {
    "digital_arrest": "Caller said he is from police and I am under arrest, asked me to stay on video call and pay money",
    "fake_kyc": "Got message that bank account will be blocked, asked to update KYC",
    "electricity_bill": "Someone called saying my current connection will be cut tonight",
    "courier_parcel": "Message about parcel stuck in customs asking for fee",
    "investment_trading": "Added to whatsapp group promising high returns on stocks",
    "part_time_job": "Whatsapp message offering part time job liking videos",
    "loan_app": "Call offering instant loan, asked processing fee first",
    "lottery_prize": "Told I won a lottery and must pay tax to claim",
    "trai_impersonation": "Recorded call said my SIM will be blocked by TRAI",
    "sextortion_video_call": "Unknown video call then threat message asking money",
}


def obfuscate_upi(text: str, upis: list[str]) -> str:
    for u in upis:
        if u in text:
            name, handle = u.split("@")
            return text.replace(u, rng.choice([f"{name} @ {handle}", f"{name} at {handle}", f"{name}@ {handle}"]))
    return text


mule = new_upi("mule")                      # one mule account used by two different gangs
gangs[3]["upis"].append(mule)
gangs[9]["upis"].append(mule)

# ---- gang reports: each active SIM gets 1-6 reports spread over its active window
for g in gangs:
    for sim in g["sims"]:
        truth_numbers[sim["number"]] = "scam_sim"
        for _ in range(rng.choice([1, 1, 2, 2, 3, 4, 6])):
            tpl = TEMPLATES[g["scam_type"]][rng.choice(g["template_ids"])]
            text = tpl.format(upi=rng.choice(g["upis"]), url=rng.choice(g["urls"]),
                              cb=rng.choice(g["callbacks"]), amt=rng.choice([499, 1999, 5000, 15000, 49999]))
            channel = rng.choice(["sms", "whatsapp", "call"])
            roll = rng.random()
            if roll < 0.18:
                text = VAGUE_NOTES[g["scam_type"]]          # no identifiers at all
            elif roll < 0.28:
                text = obfuscate_upi(text, g["upis"])       # retyped UPI that regex may miss
            day = rng.uniform(sim["active_from"], sim["active_to"])
            add_report(day, sim["number"], channel, mutate(text), g["gang_id"], g["scam_type"], "gang")
    for cb in g["callbacks"]:
        truth_numbers[cb] = "scam_sim"

# ---- spoofed victims: innocent numbers whose caller-ID was faked by a gang (calls only)
spoofed = []
for _ in range(10):
    g = rng.choice(gangs)
    victim = new_number()
    truth_numbers[victim] = "spoofed_victim"
    spoofed.append({"number": victim, "gang_id": g["gang_id"]})
    for _ in range(rng.choice([1, 2, 3])):
        tpl = TEMPLATES[g["scam_type"]][rng.choice(g["template_ids"])]
        text = tpl.format(upi=rng.choice(g["upis"]), url=rng.choice(g["urls"]),
                          cb=rng.choice(g["callbacks"]), amt=rng.choice([1999, 5000]))
        add_report(rng.uniform(5, DAYS), victim, "call", mutate(text), g["gang_id"], g["scam_type"], "spoofed")

# ---- mistaken reports: genuine messages reported by confused citizens (no gang)
GENUINE = [
    "Your OTP for login is 482913. Do not share it with anyone. -Bank",
    "Rs 2,500 debited from a/c XX1234 on 12-Oct. If not done by you, call 1930 or visit cybercrime.gov.in",
    "Your electricity bill of Rs 1,240 is due on 20th. Pay via official app only. Ignore if paid.",
    "Never share your PIN. Report fraud on sancharsaathi.gov.in. -DoT",
    "Your parcel is out for delivery today. Track on the official app.",
]
innocents = []
for _ in range(25):
    num = new_number()
    truth_numbers[num] = "innocent"
    innocents.append(num)
    add_report(rng.uniform(0, DAYS), num, rng.choice(["sms", "call"]), mutate(rng.choice(GENUINE)), None, "not_scam", "mistaken")

# ---- lone scams: real scam messages from unrelated one-off scammers (no gang link)
for _ in range(15):
    stype = rng.choice(list(TEMPLATES))
    num = new_number()
    truth_numbers[num] = "scam_sim"
    tpl = rng.choice(TEMPLATES[stype])
    text = tpl.format(upi=new_upi("solo"), url=new_url("solo"), cb=new_number(), amt=rng.choice([999, 2999]))
    add_report(rng.uniform(0, DAYS), num, rng.choice(["sms", "whatsapp"]), mutate(text), None, stype, "lone")

reports.sort(key=lambda r: r["received_at"])
# renumber in arrival order so R0001 is the first report received
_old_truth, truth_reports = truth_reports, {}
for i, r in enumerate(reports, 1):
    new_id = f"R{i:04d}"
    truth_reports[new_id] = _old_truth[r["report_id"]]
    r["report_id"] = new_id

with open(OUT / "reports.jsonl", "w") as f:
    for r in reports:
        f.write(json.dumps(r, ensure_ascii=False) + "\n")
json.dump(truth_reports, open(OUT / "truth_reports.json", "w"), indent=1, ensure_ascii=False)
json.dump(truth_numbers, open(OUT / "truth_numbers.json", "w"), indent=1)
json.dump({"gangs": gangs, "spoofed": spoofed, "innocents": innocents,
           "official_numbers": OFFICIAL_NUMBERS, "official_domains": OFFICIAL_DOMAINS},
          open(OUT / "gangs.json", "w"), indent=1, ensure_ascii=False)
json.dump({"official_numbers": OFFICIAL_NUMBERS, "official_domains": OFFICIAL_DOMAINS},
          open(OUT / "allowlist.json", "w"), indent=1)

if __name__ == "__main__":
    from collections import Counter
    kinds = Counter(t["kind"] for t in truth_reports.values())
    roles = Counter(truth_numbers.values())
    print(f"reports: {len(reports)}  {dict(kinds)}")
    print(f"numbers: {dict(roles)}")
    print(f"gangs: {len(gangs)}  sims: {sum(len(g['sims']) for g in gangs)}")
