"""Group alerts by asset and flag likely false positives.
Usage: python3 analyze_logs.py [data.csv]"""
import csv, sys
from collections import Counter

ALLOWED = {"severity": {"low","medium","high"},
           "event_type": {"login","access_denied","configuration_change"},
           "decision": {"allow","deny","review"}}
FIELDS = ["event_id","asset","service","severity","event_type","decision"]
CLASSES = ["likely_false_positive","conflict_check","allowed_verify","blocked","pending_review"]

def classify(e):
    if e["decision"] == "deny": return "blocked"
    if e["decision"] == "review": return "pending_review"
    if e["event_type"] == "access_denied": return "conflict_check"
    if e["severity"] == "low": return "likely_false_positive"
    return "allowed_verify"

def load(path):
    with open(path, newline="", encoding="utf-8-sig") as f:
        r = csv.DictReader(f); rows = list(r)
    if not rows: raise ValueError("no records")
    if any(c not in r.fieldnames for c in FIELDS): raise ValueError("missing column")
    seen = set()
    for e in rows:
        for c in FIELDS:
            if not e[c]: raise ValueError(f"{e['event_id']}: empty {c}")
        for c, ok in ALLOWED.items():
            if e[c] not in ok: raise ValueError(f"{e['event_id']}: invalid {c} '{e[c]}'")
        if e["event_id"] in seen: raise ValueError(f"duplicate {e['event_id']}")
        seen.add(e["event_id"])
    return rows

def write(path, rows):
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, rows[0].keys()); w.writeheader(); w.writerows(rows)

def main(path):
    events = load(path)
    with open("asset-register.csv", newline="") as f:
        base = {r["asset"]: int(r["event_count"]) for r in csv.DictReader(f)}
    if base != dict(Counter(e["asset"] for e in events)):
        raise ValueError("event counts do not match Task 1 asset register")
    for e in events: e["classification"] = classify(e)
    events.sort(key=lambda e: (e["asset"], e["event_id"]))
    summary = []
    for a in sorted(base):
        c = Counter(e["classification"] for e in events if e["asset"] == a)
        summary.append({"asset": a, "total": base[a], **{k: c[k] for k in CLASSES}})
    write("log-analysis.csv", events); write("asset-summary.csv", summary)
    total = Counter(e["classification"] for e in events)
    fp = [e["event_id"] for e in events if e["classification"] == "likely_false_positive"]
    print(f"OK: {len(events)} events; " + ", ".join(f"{k}={total[k]}" for k in CLASSES))
    print("likely false positives:", ", ".join(sorted(fp)))

if __name__ == "__main__":
    try: main(sys.argv[1] if len(sys.argv) > 1 else "practice-data.csv")
    except (ValueError, OSError) as err: sys.exit(f"REJECTED: {err}")
