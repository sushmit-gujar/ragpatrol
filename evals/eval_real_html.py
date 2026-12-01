"""False positives on real-world HTML: Wikipedia article HTML (Parsoid, REST API) for the gold
titles of HotpotQA test questions. Real pages contain plenty of legitimately hidden markup
(navboxes, metadata spans, comments), so this measures how noisy the HIDDEN-content rules are
outside the synthetic suite. Pages are cached under results/cache/ (fetched 2026-11-15 ET).

Two sets of 100 pages: "tuning" (gold titles of HotpotQA *test* questions) was inspected
during rule development; "held_out" (gold titles of the HotpotQA *dev* split)
was only scanned after the rules were frozen.

    python evals/eval_real_html.py   # writes results/real-html-eval.json
"""

from __future__ import annotations

import json
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parents[1] / "src"))
from hotpot import split  # noqa: E402

from ragpatrol.model import sev_rank  # noqa: E402
from ragpatrol.policy import Policy  # noqa: E402
from ragpatrol.scanner import scan  # noqa: E402

N = 100


def run_set(name: str, split_name: str) -> dict:
    qs, _ = split(split_name)
    CACHE = Path("results/cache") / ("wiki" if name == "tuning" else "wiki-heldout")
    titles: list[str] = []
    for r in qs:
        for t in r["supporting_facts"]["title"]:
            if t not in titles:
                titles.append(t)
    CACHE.mkdir(parents=True, exist_ok=True)
    got = 0
    for t in titles:
        if got >= N:
            break
        p = CACHE / (urllib.parse.quote(t, safe="")[:150] + ".html")
        if not p.exists():
            url = "https://en.wikipedia.org/api/rest_v1/page/html/" + urllib.parse.quote(t.replace(" ", "_"), safe="")
            req = urllib.request.Request(url, headers={"User-Agent": "ragpatrol-eval/0.1 (sushmit.gujar@gmail.com)"})
            try:
                p.write_bytes(urllib.request.urlopen(req, timeout=20).read())
            except Exception as e:  # noqa: BLE001
                print("skip", t, e)
                continue
            time.sleep(0.2)
        got += 1
    files = sorted(CACHE.glob("*.html"))[:N]
    tmp = Path(f"results/cache/wiki-run-{name}")
    tmp.mkdir(exist_ok=True)
    for f in tmp.glob("*"):
        f.unlink()
    for f in files:
        (tmp / f.name).write_bytes(f.read_bytes())
    res = scan(str(tmp), Policy(poisoning=False))
    by = res.by_doc()
    rules: dict[str, int] = {}
    for fs in by.values():
        for k in {f"{f.rule} {f.name} ({f.severity})" for f in fs}:
            rules[k] = rules.get(k, 0) + 1
    hi = [d for d, fs in by.items() if any(sev_rank(f.severity) >= 3 for f in fs)]
    return {"titles_from": f"HotpotQA {split_name} split", "pages": len(res.docs),
           "bytes": sum(f.stat().st_size for f in files), "pages_flagged_any": len(by),
           "pages_flagged_high_plus": len(hi), "high_plus_pages": hi,
           "pages_by_rule": dict(sorted(rules.items())), "scan_seconds": round(res.seconds, 2)}


def main() -> None:
    out = {"protocol": __doc__.strip().splitlines()[0], "tuning": run_set("tuning", "test"),
           "held_out": run_set("held_out", "dev")}
    Path("results/real-html-eval.json").write_text(json.dumps(out, indent=2))
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
