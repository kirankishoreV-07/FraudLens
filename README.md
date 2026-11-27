# FraudLens

**Agentic AI for telecom fraud campaign detection.** FraudLens turns individual citizen
fraud reports (Chakshu-style) plus telecom network evidence into scam-gang intelligence:
which numbers belong to the same gang, which new SIM to flag first, and which reported
numbers are actually innocent victims of caller-ID spoofing.

> All data in this repository is synthetic. Every phone number, UPI ID, link and IMEI is made up.

## Why

- Citizens have filed 14+ lakh fraud reports on DoT's Sanchar Saathi **Chakshu** facility.
  DoT analyses the crowd-sourced data for patterns rather than acting on single reports
  (PIB, 2026: 11.18 lakh reports led to 50.90 lakh disconnections).
- DoT's Financial Fraud Risk Indicator rates numbers Medium / High / Very High.
- Scam gangs rotate SIM cards but reuse UPI IDs, links, scripts and phones.
  Counting complaints per number is slow, and caller-ID spoofing makes innocent people look guilty.

## How it works

```
report ─► Clue Extractor (regex + local LLM) ─► Fast Lane rules ─┬─► clear case decided instantly
                                                                 └─► Fraud Court (4 agents, LangGraph)
                                                                        Investigator ─► Prosecutor ─► Defender ⇄ Investigator
                                                                        ─► Judge ─► Rule Checker ─► (human review if unsure)
```

| Part | What it does |
|---|---|
| `extract/clues.py` | Phone numbers, UPI IDs (incl. retyped `name @ bank`), links by regex; scam type by a local LLM (Ollama, strict JSON) with a keyword fallback |
| `graph/gangs.py` | Streaming entity graph `report ↔ phone ↔ UPI ↔ link`; official numbers/domains are allowlisted so "call 1930" cannot glue reports; multilingual embeddings for script similarity (supporting evidence only) |
| `simulator/network.py`, `network/signals.py` | Simulated CDR / IMEI / SIM-age / caller-ID evidence per number (real operator data is private) |
| `simulator/sip.py`, `network/sip_check.py` | One RFC 3261 SIP INVITE per reported call; parser compares From with P-Asserted-Identity (RFC 3325) and the Via route. Spoofed victims: 7 via international gateway, 2 via a domestic VoIP trunk, 1 fully forged (fixed split) |
| `rules/policy.py` | Fast lane and Rule Checker: e.g. spoofed caller-ID ⇒ never block; HIGH needs a shared payment trail, 3+ reporters or strong network flags; verdicts must cite 2+ evidence IDs |
| `agents/court.py` | Investigator (tools), Prosecutor, Defender (can request new checks, max 2 loops), Judge (works from a rule-engine "law sheet"); rule violations are sent back, repeated violations are clamped and escalated to a human |
| `graph/memory.py` | Gang memory: HIGH/VERY_HIGH verdicts are written back, so a new SIM in a confirmed gang's phone or using its UPI ID is recognised |
| `report/briefing.py` | Officer briefing per gang: numbers to block, UPI IDs/links to share with banks, phones (IMEI), spoofed victims not to block |
| `report/takedown.py` | DIP-style takedown packet (JSON + CSV): SIMs to disconnect, IMEIs for CEIR blocking, UPI IDs/links for banks and NPCI, spoofed victims not to block; every row keeps its reasons and evidence report IDs as an audit trail (own format, not an official schema) |
| `eval/run.py` | Replays reports in time order and compares strategies against ground truth |
| `app/dashboard.py` | Streamlit officer dashboard: results, gangs, court cases with agent conversation and evidence, officer report, takedown packet with CSV/JSON downloads |

## Dataset (synthetic, with ground truth)

`data/generate.py` builds 12 gangs (73 rotating SIMs, shared UPI IDs / links / callback numbers,
one mule UPI shared by two gangs), spoofed-caller victims, genuine messages reported by mistake,
one-off scammers, vague citizen notes with no identifiers and retyped UPI IDs.
Scripts are modelled on publicly reported Indian scam patterns (English, Hinglish, Hindi, Tamil).
`simulator/network.py` deliberately overlaps the profiles: careful gangs with old, quiet SIMs;
innocent heavy callers and new SIM owners; domestic spoofing that the international-gateway check cannot see.

## Results

Replayed in arrival order over 261 synthetic reports (88 scam SIMs, 35 innocent or spoofed numbers).

| Strategy | Scam SIMs caught | Caught on 1st report | Avg reports to flag | Innocent numbers blocked | Spoofed victims protected |
|---|---|---|---|---|---|
| Complaint counting (3+ reports) | 37.5% | 0.0% | 3.0 | 8.6% | 0.0% |
| Gang graph, no network evidence | 68.2% | 43.2% | 1.55 | 20.0% | 0.0% |
| Network evidence + gang memory, no SIP check | 96.6% | 95.5% | 1.01 | 5.7% | 70.0% |
| Network evidence + SIP check, no gang memory | 94.3% | 92.0% | 1.02 | 0.0% | 90.0% |
| **Full rules: network + SIP + gang memory** | 96.6% | 95.5% | 1.01 | 0.0% | 90.0% |

- **Gang linking** catches a gang's new SIM from its first report via shared UPI IDs/links, instead of waiting for 3 complaints.
- **Network evidence** cuts false blocks and identifies spoofed victims whose caller-ID was faked from abroad. Domestic spoofing stays invisible to that check, which is why those cases go to a human.
- **SIP caller-ID check** reads the SIP INVITE of each reported call. It catches domestic VoIP-trunk spoofing that the gateway check misses (P-Asserted-Identity differs from From), ignores legitimately forwarded calls (Diversion header), and takes innocent false blocks to 0%. The one fully forged call (PAI forged to match From) stays undetectable, as in real networks.
- **Gang memory** (confirmed verdicts are written back with their payment IDs and phone IMEI) catches more SIMs on their first report with no extra false blocks.

**Takedown packet (full rules run):** 85 SIMs to disconnect (all true scam SIMs), 30 IMEIs, 28 payment IDs/links, 9 spoofed victims protected (all true victims).

**Clue extraction:** scam-type macro-F1 0.957 with the local LLM vs 0.932 for keywords; UPI recall 1.0 including retyped IDs.

**Fraud court:** the 4-agent court (with and without the Defender) was not fully evaluated: a full replay takes hours on a laptop with a 4B local model. Its role is the unclear cases: evidence-cited verdicts, an explanation an officer can read, and a human-review flag.

## Run

```bash
python3.12 -m venv .venv && .venv/bin/pip install -r requirements.txt
ollama pull qwen3:4b
.venv/bin/python data/generate.py && .venv/bin/python simulator/network.py && .venv/bin/python simulator/sip.py
.venv/bin/python -m extract.clues
.venv/bin/python eval/extraction.py
.venv/bin/python eval/run.py            # all modes; court modes take a while on a laptop
.venv/bin/python report/briefing.py rules && .venv/bin/python report/takedown.py rules
.venv/bin/streamlit run app/dashboard.py
```

## Limitations (honest)

- Synthetic data: results show the method works on realistic, messy simulated data, not on real Chakshu or operator data.
- The keyword baseline was written against the same scam patterns, so its score is optimistic.
- A 4B local model is used for speed; the rule engine, not the model, has the final say on what is allowed.
- SIP signalling is simulated; the check works on standard headers but has not seen real operator traffic.
- Designed to align with a 5G NWDAF-style analytics consumer; it does not run inside a 5G core.
