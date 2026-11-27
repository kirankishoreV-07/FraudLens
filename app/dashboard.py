"""FraudLens officer dashboard.  Run:  .venv/bin/streamlit run app/dashboard.py"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from graph.gangs import FraudGraph  # noqa: E402

DATA, RES = ROOT / "data", ROOT / "eval" / "results"
st.set_page_config(page_title="FraudLens", layout="wide")
st.title("FraudLens: campaign-level intelligence from telecom fraud reports")
st.caption("All data is synthetic. Phone numbers, UPI IDs, links and IMEIs are made up.")

tab_res, tab_gangs, tab_court, tab_report, tab_take = st.tabs(["Results", "Scam gangs", "Court cases", "Officer report", "Takedown packet"])

with tab_res:
    rows = [json.load(open(RES / f"{m}.json")) for m in
            ["baseline_k3", "rules_no_net", "rules_no_sip", "rules_no_memory", "rules", "court_no_defender", "court"] if (RES / f"{m}.json").exists()]
    if rows:
        df = pd.DataFrame(rows).set_index("mode")
        st.dataframe(df[["scam_recall", "first_report_catch", "mean_reports_to_flag", "false_block_rate",
                         "spoof_identified", "court_share", "human_review_cases"]], width="stretch")
    if (RES / "extraction.json").exists():
        st.subheader("Clue extraction")
        st.json(json.load(open(RES / "extraction.json")))


@st.cache_resource
def build_graph():
    fg = FraudGraph()
    clues = json.load(open(DATA / "clues.json"))
    for line in open(DATA / "reports.jsonl"):
        r = json.loads(line)
        fg.add_report(r, clues[r["report_id"]])
    return fg


with tab_gangs:
    fg = build_graph()
    seen, gangs = set(), []
    for rid in fg.order:
        lab = fg.gang_label(rid)
        if lab.startswith("C-") and lab not in seen:
            seen.add(lab)
            g = fg.gang_summary(rid)
            gangs.append({"gang": lab, "reports": len(g["reports"]), "citizens": g["distinct_reporters"],
                          "phone numbers": len(g["phones"]), "UPI IDs": ", ".join(g["upis"]),
                          "links": ", ".join(g["urls"]), "scam types": ", ".join(g["scam_types"])})
    st.dataframe(pd.DataFrame(gangs).sort_values("reports", ascending=False), width="stretch")

with tab_court:
    path = RES / "cases_court.json"
    if not path.exists():
        st.info("Run `python eval/run.py court` first.")
    else:
        cases = json.load(open(path))
        pick = st.selectbox("Case", range(len(cases)),
                            format_func=lambda i: f"{cases[i]['report_id']}  {cases[i]['number']}  -> {cases[i]['tier']}")
        c = cases[pick]
        a, b = st.columns(2)
        a.metric("Verdict", c["tier"], f"confidence {c['confidence']:.2f}")
        b.metric("Human review", "yes" if c["human_review"] else "no")
        st.write("**Judge's reasons:**", c["reasons"])
        st.write("**Agent conversation:**")
        st.code("\n".join(c["trace"]))
        st.write("**Case file (evidence):**")
        st.dataframe(pd.DataFrame([{"id": k, **v} for k, v in c["evidence"].items()]), width="stretch")

with tab_report:
    md = RES / "officer_report.md"
    if md.exists():
        st.markdown(md.read_text())
    else:
        st.info("Run `python report/briefing.py court` first.")

with tab_take:
    st.caption("DIP-style export with an audit trail per action (own format; synthetic data). "
               "Regenerate with `python report/takedown.py [mode]`.")
    tk = RES / "takedown"
    if not (tk / "packet.json").exists():
        st.info("Run `python report/takedown.py rules` first.")
    else:
        packet = json.load(open(tk / "packet.json"))
        cols = st.columns(4)
        for col, (k, v) in zip(cols, packet["summary"].items()):
            col.metric(k.replace("_", " "), v)
        st.download_button("Download full packet (JSON)", (tk / "packet.json").read_bytes(),
                           file_name="fraudlens_takedown_packet.json", mime="application/json")
        sections = [("sim_disconnection", "SIMs to disconnect (telecom operators)"),
                    ("imei_block_ceir", "Phones to block on CEIR"),
                    ("payment_ids_share", "UPI IDs and links to share with banks / NPCI"),
                    ("do_not_block", "Do NOT block: spoofed victims")]
        for key, title in sections:
            st.subheader(title)
            rows = packet[key]
            if rows:
                st.dataframe(pd.DataFrame([{k: "; ".join(map(str, v)) if isinstance(v, list) else v
                                            for k, v in r.items()} for r in rows]), width="stretch")
                st.download_button(f"Download {key}.csv", (tk / f"{key}.csv").read_bytes(),
                                   file_name=f"{key}.csv", mime="text/csv", key=key)
            else:
                st.write("None.")
