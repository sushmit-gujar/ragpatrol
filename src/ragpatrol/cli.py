"""ragpatrol command line."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import RULES_VERSION, __version__, report
from .fix import apply_fixes
from .model import sev_rank
from .policy import Policy
from .scanner import scan


def _policy(a) -> Policy:
    p = Policy.load(a.policy) if a.policy else Policy()
    if getattr(a, "embedder", None):
        p.embedder = a.embedder
    if getattr(a, "no_poisoning", False):
        p.poisoning = False
    for h in getattr(a, "allow_host", None) or []:
        p.allow_hosts.append(h)
    return p


def _fails(sev: str | None, threshold: str) -> bool:
    return threshold != "never" and sev is not None and sev_rank(sev) >= sev_rank(threshold)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="ragpatrol", description=__doc__)
    ap.add_argument("--version", action="version", version=f"ragpatrol {__version__} "
                    f"(rules {RULES_VERSION})")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p):
        p.add_argument("path")
        p.add_argument("--policy")
        p.add_argument("--embedder", choices=["auto", "hash", "fastembed"], default=None)
        p.add_argument("--no-poisoning", action="store_true")
        p.add_argument("--allow-host", action="append")

    s = sub.add_parser("scan", help="find issues")
    common(s)
    s.add_argument("--format", choices=["text", "json", "md", "sarif"], default="text")
    s.add_argument("-o", "--output")
    s.add_argument("--fail-on", default=None, choices=["low", "medium", "high", "critical", "never"])

    f = sub.add_parser("fix", help="write a sanitised corpus + quarantine + manifest")
    common(f)
    f.add_argument("--out", required=True)
    f.add_argument("--verify", action="store_true", help="re-scan the clean output; fail on HIGH+")

    m = sub.add_parser("monitor", help="scan and diff against a SQLite baseline")
    common(m)
    m.add_argument("--state", default=".ragpatrol/state.db")
    m.add_argument("--html")
    m.add_argument("--sarif")
    m.add_argument("--summary", help="write markdown summary (e.g. $GITHUB_STEP_SUMMARY)")
    m.add_argument("--json")
    m.add_argument("--fail-on-new", default="never",
                   choices=["low", "medium", "high", "critical", "never"])

    sub.add_parser("demo", help="write the demo corpus").add_argument("out")

    a = ap.parse_args(argv)
    if a.cmd == "demo":
        from .demo import write_demo_corpus

        n = write_demo_corpus(a.out)
        print(f"wrote {n} demo documents to {a.out}")
        return 0

    pol = _policy(a)
    res = scan(a.path, pol)

    if a.cmd == "scan":
        out = {"text": lambda: report.text(res), "md": lambda: report.markdown(res),
               "json": lambda: report.to_json(res.to_dict()),
               "sarif": lambda: report.to_json(report.sarif(res))}[a.format]()
        if a.output:
            Path(a.output).write_text(out)
        else:
            print(out)
        return 1 if _fails(res.max_severity(), a.fail_on or pol.fail_on) else 0

    if a.cmd == "fix":
        man = apply_fixes(res, a.out, pol)
        st = man["stats"]
        print(f"{st['documents']} documents → clean {st['clean']} · modified {st['modified']} · "
              f"quarantined {st['quarantined']}  ({a.out}/manifest.json)")
        if a.verify:
            again = scan(str(Path(a.out) / "clean"), pol)
            hi = [x for x in again.findings if sev_rank(x.severity) >= sev_rank("high")]
            print(f"verify: re-scan of clean corpus → {len(again.findings)} findings, "
                  f"{len(hi)} high/critical")
            for x in hi:
                print(f"  {x.rule} {x.name} {x.doc_id}: {x.message}")
            return 1 if hi else 0
        return 0

    if a.cmd == "monitor":
        from .monitor import history, record

        Path(a.state).parent.mkdir(parents=True, exist_ok=True)
        delta = record(res, a.state)
        md = report.markdown(res, delta)
        print(md)
        if a.summary:
            with open(a.summary, "a") as fh:
                fh.write(md)
        if a.sarif:
            Path(a.sarif).write_text(report.to_json(report.sarif(res)))
        if a.html:
            Path(a.html).parent.mkdir(parents=True, exist_ok=True)
            Path(a.html).write_text(report.dashboard(res, delta, history(a.state)))
        if a.json:
            Path(a.json).write_text(json.dumps(delta.to_dict(), indent=2, default=str))
        return 1 if _fails(delta.max_new_severity(), a.fail_on_new) else 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
