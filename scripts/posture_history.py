"""Append a posture measurement to posture/history.json.

Usage: python scripts/posture_history.py 2026-12-04
"""
import json
import pathlib
import sys

day = sys.argv[1]
data = json.load(open("posture/%s.json" % day, encoding="utf-8"))["summary"]
history = pathlib.Path("posture/history.json")
rows = json.loads(history.read_text(encoding="utf-8")) if history.exists() else []
rows = [row for row in rows if row.get("date") != day]
rows.append({"date": day, **{key: data[key] for key in sorted(data)}})
rows.sort(key=lambda row: row["date"])
history.write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")
print("%d measurements in history" % len(rows))
