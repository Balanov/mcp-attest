"""Record the public numbers of a repository once a week.

Only public data plus the traffic counters the workflow token may read for its
own repository: stars, forks, open issues, the 14-day traffic, and the download
counters the registries publish. No credential beyond the workflow token.
"""
import json
import os
import pathlib
import sys
import time
import urllib.request

TOKEN = os.environ.get("GITHUB_TOKEN", "")
REPO = os.environ.get("GITHUB_REPOSITORY", "")
OWNER = REPO.split("/")[0] if "/" in REPO else "Balanov"
NAME = REPO.split("/")[1] if "/" in REPO else ""
PYPI = ["mcp-attest"]
NPM = []


def fetch(url, auth=False):
    headers = {"User-Agent": "balanov-metrics", "Accept": "application/vnd.github+json"}
    if auth and TOKEN:
        headers["Authorization"] = "Bearer " + TOKEN
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.loads(response.read().decode())


day = time.strftime("%Y-%m-%d", time.gmtime())
record = {"date": day, "repository": REPO}

try:
    repo = fetch("https://api.github.com/repos/%s/%s" % (OWNER, NAME), auth=True)
    record["repo"] = {
        "stars": repo["stargazers_count"],
        "forks": repo["forks_count"],
        "issues": repo["open_issues_count"],
        "watchers": repo["subscribers_count"],
    }
except Exception as error:  # noqa: BLE001 - the ledger must survive an API hiccup
    record["repo"] = {"error": str(error)[:120]}

# The traffic endpoints answer 403 to the workflow token. They are recorded
# only when a user token with push access is provided as TRAFFIC_TOKEN.
traffic_token = os.environ.get("TRAFFIC_TOKEN", "")
if traffic_token:
    def traffic(path):
        request = urllib.request.Request(
            "https://api.github.com/repos/%s/%s/traffic/%s" % (OWNER, NAME, path),
            headers={"User-Agent": "balanov-metrics", "Authorization": "Bearer " + traffic_token,
                     "Accept": "application/vnd.github+json"},
        )
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.loads(response.read().decode())

    try:
        views = traffic("views")
        clones = traffic("clones")
        referrers = traffic("popular/referrers")
        record["traffic_14d"] = {
            "views": views.get("count", 0),
            "unique_views": views.get("uniques", 0),
            "clones": clones.get("count", 0),
            "unique_clones": clones.get("uniques", 0),
            "referrers": [{"referrer": r["referrer"], "count": r["count"]} for r in (referrers or [])[:8]],
        }
    except Exception as error:  # noqa: BLE001
        record["traffic_14d"] = {"error": str(error)[:120]}

record["pypi_last_month"] = {}
for package in PYPI:
    try:
        record["pypi_last_month"][package] = fetch(
            "https://pypistats.org/api/packages/%s/recent" % package
        )["data"]["last_month"]
    except Exception as error:  # noqa: BLE001
        record["pypi_last_month"][package] = {"error": str(error)[:120]}

record["npm_last_week"] = {}
for package in NPM:
    try:
        record["npm_last_week"][package] = fetch(
            "https://api.npmjs.org/downloads/point/last-week/%s" % package
        )["downloads"]
    except Exception as error:  # noqa: BLE001
        record["npm_last_week"][package] = {"error": str(error)[:120]}

pathlib.Path("metrics").mkdir(exist_ok=True)
pathlib.Path("metrics/%s.json" % day).write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
with open("metrics/history.jsonl", "a", encoding="utf-8") as handle:
    handle.write(json.dumps(record) + "\n")

print(json.dumps(record, indent=2))
