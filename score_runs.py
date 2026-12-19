# score_runs.py — Day 3: score every saved run against the answer key and print a README-ready table.
# Reads data/verdicts_run*.json + data/ground_truth.json. Usage: python score_runs.py

import json
from pathlib import Path

DATA = Path("data")

# --- Answer key: alert ID -> "malicious" / "benign" ---
truth = {t["id"]: t["label"] for t in json.loads((DATA / "ground_truth.json").read_text())}

# --- Score one run: accuracy, missed attacks (false negatives), false alarms (false positives) ---
def score(path):
    verdicts = {v["alert_id"]: v["verdict"] for v in json.loads(path.read_text())}
    missed = sorted(a for a, lbl in truth.items() if lbl == "malicious" and verdicts.get(a) != "malicious")
    false_alarms = sorted(a for a, lbl in truth.items() if lbl == "benign" and verdicts.get(a) == "malicious")
    correct = sum(verdicts.get(a) == lbl for a, lbl in truth.items())
    return correct, missed, false_alarms

# --- Table: one markdown row per run file, IDs shortened to their number ---
def short(ids):
    return ", ".join(a.split("-")[1] for a in ids) or "—"

runs = sorted(DATA.glob("verdicts_run*.json"))
if not runs:
    raise SystemExit("No data/verdicts_run*.json files found — rename your run outputs first.")

n_mal = sum(v == "malicious" for v in truth.values())
n_ben = len(truth) - n_mal
print(f"| Run file | Correct | Attacks caught | False alarms | Missed IDs | False-alarm IDs |")
print(f"|---|---|---|---|---|---|")
for path in runs:
    correct, missed, fa = score(path)
    print(f"| {path.name} | {correct}/{len(truth)} | {n_mal - len(missed)}/{n_mal} | "
          f"{len(fa)}/{n_ben} | {short(missed)} | {short(fa)} |")
print(f"\nBaseline (label everything malicious): {n_mal}/{len(truth)}")