"""Clue Extractor tool: scam type + phone numbers + UPI IDs + links.

Identifiers come from regex (deterministic, checkable). Scam type comes from a
local LLM through Ollama with a strict JSON schema, with a keyword classifier
as the fallback and as the baseline the LLM is compared against.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Literal

import ollama
from pydantic import BaseModel, Field

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
MODEL = "qwen3:4b"

ScamType = Literal[
    "digital_arrest", "fake_kyc", "electricity_bill", "courier_parcel", "investment_trading",
    "part_time_job", "loan_app", "lottery_prize", "trai_impersonation", "sextortion_video_call",
    "not_scam",
]
SCAM_TYPES = list(ScamType.__args__)

PHONE_RE = re.compile(r"(?<![\w@])(?:\+?91[\s-]?)?([6-9]\d{9})(?!\d)")
UPI_RE = re.compile(r"\b([\w.\-]{2,}@[a-zA-Z][a-zA-Z0-9]{2,})\b(?!\.[a-z])")
URL_RE = re.compile(r"\b(?:https?://|www\.)[^\s,]+|\b[a-z0-9\-]+\.(?:gov\.in|sbi|in|com|example|test|invalid)(?:/[^\s,]*)?",
                    re.IGNORECASE)


UPI_HANDLE_FIX = re.compile(r"([\w.\-]{2,})\s*(?:@|\bat\b)\s*([a-zA-Z][a-zA-Z0-9]{2,})\b(?!\.[a-z])")


def normalise(text: str) -> str:
    """Undo common citizen retyping: 'name @ bank' / 'name at bank' -> 'name@bank'."""
    def fix(m):
        name, handle = m.group(1), m.group(2)
        looks_upi = (any(ch.isalpha() for ch in name) and (any(ch.isdigit() for ch in name) or "." in name)
                     and handle.lower() not in {"http", "https", "www"}
                     and not text[m.end():m.end() + 3].startswith("://"))
        return f"{name}@{handle}" if looks_upi else m.group(0)
    return UPI_HANDLE_FIX.sub(fix, text)


def extract_ids(text: str) -> dict:
    text = normalise(text)
    phones = sorted({"+91" + m for m in PHONE_RE.findall(text)})
    upis = sorted({u.lower() for u in UPI_RE.findall(text)})
    urls = sorted({u.rstrip(".!").lower() for u in URL_RE.findall(text) if "@" not in u})
    return {"phones": phones, "upis": upis, "urls": urls}


# ------------------------------------------------------------ keyword baseline
KEYWORDS = {
    "digital_arrest": ["digital arrest", "cbi", "police", "fir", "money laundering"],
    "fake_kyc": ["kyc", "pan", "khata"],
    "electricity_bill": ["electricity", "power", "disconnect", "eb notice", "மின்"],
    "courier_parcel": ["parcel", "customs", "india post", "redelivery", "package"],
    "investment_trading": ["returns", "stock", "invest", "sebi", "profit"],
    "part_time_job": ["part time", "work from home", "task", "like youtube", "kamaayein", "videos like"],
    "loan_app": ["loan", "cibil", "processing fee"],
    "lottery_prize": ["won", "lucky draw", "kbc", "contest", "prize"],
    "trai_impersonation": ["trai", "dot notice", "sim is used", "number will be blocked"],
    "sextortion_video_call": ["recorded your video"],
}
GENUINE_HINTS = ["do not share", "never share", "official app", "ignore if paid", "out for delivery", "call 1930"]


def keyword_type(text: str) -> str:
    t = text.lower()
    if any(h in t for h in GENUINE_HINTS):
        return "not_scam"
    scores = {k: sum(w in t for w in ws) for k, ws in KEYWORDS.items()}
    best = max(scores, key=scores.get)
    return best if scores[best] > 0 else "not_scam"


# ------------------------------------------------------------ LLM classifier
class TypeOut(BaseModel):
    scam_type: ScamType
    reason: str = Field(description="one short sentence")


PROMPT = """You label citizen fraud reports for a telecom regulator in India.
Pick exactly one scam_type:
- digital_arrest: fake police/CBI/court, FIR, arrest, money laundering threats
- fake_kyc: bank KYC/PAN update, account will be blocked, verify link
- electricity_bill: power/electricity disconnection tonight, pay bill
- courier_parcel: parcel held, customs, redelivery fee
- investment_trading: stock tips, guaranteed returns, invest money
- part_time_job: work from home, like videos, tasks, registration fee
- loan_app: instant loan, no CIBIL, processing/file fee
- lottery_prize: you won a lottery, draw, contest, pay tax/delivery
- trai_impersonation: TRAI/DoT says your SIM or number will be blocked
- sextortion_video_call: threat to leak a recorded video call
- not_scam: genuine bank/OTP/utility/delivery message, or a warning to never share OTP / call 1930
Give the reason in at most 12 words.
Report text (English, Hinglish, Hindi or Tamil):
\"\"\"{text}\"\"\""""


def llm_type(text: str) -> tuple[str, str]:
    try:
        r = ollama.chat(
            model=MODEL,
            messages=[{"role": "user", "content": PROMPT.format(types=", ".join(SCAM_TYPES), text=text)}],
            format=TypeOut.model_json_schema(),
            options={"temperature": 0},
            think=False,
        )
        out = TypeOut.model_validate_json(r.message.content)
        return out.scam_type, out.reason
    except Exception as e:  # model down or bad JSON -> fall back, never crash the pipeline
        return keyword_type(text), f"fallback: {type(e).__name__}"


def extract_all(use_llm: bool = True) -> list[dict]:
    """Run the extractor on every report and cache the result in data/clues.json."""
    reports = [json.loads(l) for l in open(DATA / "reports.jsonl")]
    cache_path = DATA / "clues.json"
    cache = json.load(open(cache_path)) if cache_path.exists() else {}
    out = []
    for i, r in enumerate(reports, 1):
        c = cache.get(r["report_id"])
        if c is not None:                        # identifiers are cheap: always recompute with current regex
            c.update(extract_ids(r["text"]))
        if c is None or (use_llm and c.get("llm_type") is None):
            ids = extract_ids(r["text"])
            lt, reason = llm_type(r["text"]) if use_llm else (None, None)
            c = {"report_id": r["report_id"], **ids, "keyword_type": keyword_type(r["text"]),
                 "llm_type": lt, "llm_reason": reason}
            cache[r["report_id"]] = c
            if i % 25 == 0:
                json.dump(cache, open(cache_path, "w"), indent=1, ensure_ascii=False)
                print(f"  extracted {i}/{len(reports)}", flush=True)
        out.append(c)
    json.dump(cache, open(cache_path, "w"), indent=1, ensure_ascii=False)
    return out


if __name__ == "__main__":
    import sys
    extract_all(use_llm="--no-llm" not in sys.argv)
    print("done")
