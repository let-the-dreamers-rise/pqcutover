"""For every GitHub code-search hit of a P-256 CA pin: download the file at the indexed
commit, run the pin analysis on it, and write one JSON line per pin set."""
import json, os, re, sys, time, urllib.request
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pqcutover import pins

hits = [json.loads(l) for l in open("research/gh_pin_hits.jsonl")]
files = {}
for h in hits:
    files.setdefault(h["url"], h)
out = open("research/triage.jsonl", "w")
cache = "research/files"
os.makedirs(cache, exist_ok=True)
for url, h in files.items():
    m = re.match(r"https://github.com/([^/]+/[^/]+)/blob/([0-9a-f]{40})/(.+)", url)
    if not m:
        continue
    repo, sha, path = m.groups()
    raw = f"https://raw.githubusercontent.com/{repo}/{sha}/{urllib.parse.quote(path) if False else path}"
    fn = os.path.join(cache, re.sub(r"[^A-Za-z0-9._-]", "_", f"{repo}@{sha[:10]}@{path}"))[:250]
    if not os.path.exists(fn):
        try:
            data = urllib.request.urlopen(urllib.request.Request(raw.replace(" ", "%20")), timeout=60).read()
            open(fn, "wb").write(data)
        except Exception as e:
            print("fetch fail", raw, e, file=sys.stderr)
            continue
    t = open(fn, "rb").read().decode("utf-8", "replace")
    sets = pins.scan_text(path, t)
    for s in sets:
        d = pins.to_dict(s)
        d.update(repo=repo, sha=sha, url=url)
        out.write(json.dumps(d) + "\n")
    if not sets:
        out.write(json.dumps({"repo": repo, "sha": sha, "path": path, "url": url, "verdict": "no-set"}) + "\n")
out.close()
