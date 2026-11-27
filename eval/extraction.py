"""Scam-type and identifier extraction accuracy against ground truth."""
import json, sys
from pathlib import Path
from sklearn.metrics import f1_score
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
D = ROOT / "data"
clues = json.load(open(D / "clues.json")); truth = json.load(open(D / "truth_reports.json"))
world = json.load(open(D / "gangs.json"))
rids = sorted(clues)
y = [truth[r]["scam_type"] for r in rids]
res = {}
for k in ("keyword_type", "llm_type"):
    p = [clues[r][k] for r in rids]
    res[k] = {"macro_f1": round(f1_score(y, p, average="macro"), 3), "accuracy": round(sum(a == b for a, b in zip(y, p)) / len(y), 3)}
# UPI extraction recall on reports whose original text contained a gang UPI (incl. retyped ones)
reports = {json.loads(l)["report_id"]: json.loads(l) for l in open(D / "reports.jsonl")}
gang_upis = {u for g in world["gangs"] for u in g["upis"]}
hit = tot = 0
for r in rids:
    t = reports[r]["text"].lower().replace(" @ ", "@").replace("@ ", "@").replace(" at ", "@")
    present = {u for u in gang_upis if u in t}
    if present:
        tot += len(present); hit += len(present & set(clues[r]["upis"]))
res["upi_recall_incl_retyped"] = round(hit / tot, 3)
print(json.dumps(res, indent=1))
(ROOT / "eval" / "results").mkdir(exist_ok=True)
json.dump(res, open(ROOT / "eval" / "results" / "extraction.json", "w"), indent=1)
