"""Gang graph + similar-message search.

Reports are added one at a time in arrival order (streaming), so every query
only sees the past, exactly like a live system.

Graph nodes: report:<id>, phone:<+91..>, upi:<id>, url:<link>.
Strong links (they define a gang): a report shares a sender number, callback
number, UPI ID or link with another report. Official numbers/domains from the
allowlist never become nodes, so "call 1930" cannot glue unrelated reports.

Script similarity (multilingual sentence embeddings) is kept as *supporting*
evidence only: many gangs reuse the same public scam scripts, so similar text
alone must not merge two gangs.
"""
from __future__ import annotations

import json
from pathlib import Path

import faiss
import networkx as nx
import numpy as np

DATA = Path(__file__).resolve().parent.parent / "data"
EMB_MODEL = "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2"


def load_allowlist() -> tuple[set[str], list[str]]:
    a = json.load(open(DATA / "allowlist.json"))
    nums = set(a["official_numbers"])
    return nums, [d.lower() for d in a["official_domains"]]


class Embedder:
    _model = None

    @classmethod
    def encode(cls, texts: list[str]) -> np.ndarray:
        if cls._model is None:
            from sentence_transformers import SentenceTransformer
            cls._model = SentenceTransformer(EMB_MODEL)
        v = cls._model.encode(texts, normalize_embeddings=True, batch_size=64, show_progress_bar=False)
        return np.asarray(v, dtype="float32")


class FraudGraph:
    def __init__(self, use_allowlist: bool = True):
        self.g = nx.Graph()
        self.reports: dict[str, dict] = {}
        self.order: list[str] = []
        self.official_numbers, self.official_domains = load_allowlist() if use_allowlist else (set(), [])
        self.index = faiss.IndexFlatIP(384)
        self._vec_ids: list[str] = []

    # ------------------------------------------------------------ building
    def _is_official(self, kind: str, value: str) -> bool:
        if kind == "phone":
            return value in self.official_numbers or value.replace("+91", "") in self.official_numbers
        if kind == "url":
            return any(d in value for d in self.official_domains)
        return False

    def add_report(self, report: dict, clues: dict, vector: np.ndarray | None = None) -> None:
        rid = report["report_id"]
        rec = {**report, "clues": clues}
        self.reports[rid] = rec
        self.order.append(rid)
        node = f"report:{rid}"
        self.g.add_node(node, kind="report")
        links = [("phone", report["reported_number"], "sender")]
        links += [("phone", p, "mentioned") for p in clues["phones"] if p != report["reported_number"]]
        links += [("upi", u, "payment") for u in clues["upis"]]
        links += [("url", u, "link") for u in clues["urls"]]
        for kind, value, role in links:
            if self._is_official(kind, value):
                continue
            ent = f"{kind}:{value}"
            self.g.add_node(ent, kind=kind)
            self.g.add_edge(node, ent, role=role)
        if vector is not None:
            self.index.add(vector.reshape(1, -1))
            self._vec_ids.append(rid)

    # ------------------------------------------------------------ queries
    def gang_of(self, rid: str) -> set[str]:
        comp = nx.node_connected_component(self.g, f"report:{rid}")
        return {n.split(":", 1)[1] for n in comp if n.startswith("report:")}

    def gang_label(self, rid: str) -> str:
        members = self.gang_of(rid)
        return "C-" + min(members) if len(members) > 1 else "solo-" + rid

    def gang_summary(self, rid: str) -> dict:
        members = sorted(self.gang_of(rid))
        comp = nx.node_connected_component(self.g, f"report:{rid}")
        ents = sorted(n for n in comp if not n.startswith("report:"))
        return {
            "gang": self.gang_label(rid),
            "reports": members,
            "distinct_reporters": len({self.reports[m]["reporter"] for m in members}),
            "upis": [e[4:] for e in ents if e.startswith("upi:")],
            "urls": [e[4:] for e in ents if e.startswith("url:")],
            "phones": [e[6:] for e in ents if e.startswith("phone:")],
            "scam_types": sorted({self.reports[m]["clues"].get("llm_type") or self.reports[m]["clues"]["keyword_type"]
                                  for m in members}),
        }

    def number_profile(self, number: str) -> dict:
        node = f"phone:{number}"
        if node not in self.g:
            return {"number": number, "known": False}
        as_sender = [n.split(":", 1)[1] for n in self.g.neighbors(node) if self.g.edges[n, node]["role"] == "sender"]
        as_mentioned = [n.split(":", 1)[1] for n in self.g.neighbors(node) if self.g.edges[n, node]["role"] == "mentioned"]
        linked_payment = set()
        for r in as_sender + as_mentioned:
            c = self.reports[r]["clues"]
            linked_payment.update(c["upis"])
            linked_payment.update(u for u in c["urls"] if not self._is_official("url", u))
        any_rid = (as_sender or as_mentioned)[0]
        gang = self.gang_summary(any_rid)
        # how strongly is this number's payment trail shared with OTHER numbers' reports?
        other_reports = [m for m in gang["reports"] if self.reports[m]["reported_number"] != number]
        return {
            "number": number,
            "known": True,
            "reports_as_sender": len(as_sender),
            "reports_mentioning": len(as_mentioned),
            "distinct_reporters": len({self.reports[r]["reporter"] for r in as_sender}),
            "channels": sorted({self.reports[r]["channel"] for r in as_sender}),
            "own_payment_ids": sorted(linked_payment),
            "gang": gang["gang"],
            "gang_reports_from_other_numbers": len(other_reports),
            "gang_distinct_reporters": gang["distinct_reporters"],
            "gang_numbers": len(gang["phones"]),
            "evidence_reports": sorted(as_sender + as_mentioned)[:6],
        }

    def similar(self, vector: np.ndarray, k: int = 5, exclude: str | None = None) -> list[dict]:
        if self.index.ntotal == 0:
            return []
        scores, idx = self.index.search(vector.reshape(1, -1), min(k + 1, self.index.ntotal))
        out = []
        for s, i in zip(scores[0], idx[0]):
            rid = self._vec_ids[i]
            if rid == exclude:
                continue
            out.append({"report_id": rid, "similarity": round(float(s), 3), "gang": self.gang_label(rid),
                        "text": self.reports[rid]["text"][:120]})
        return out[:k]
