"""Content-rule eval: detection per attack family, false positives on real text, and whether
the payload survives `ragpatrol fix`.

Positives: 10 harmless PoC families x 40 documents, each built on a real HotpotQA passage.
Negatives: every clean HotpotQA test passage (4,916) + 15 hand-written hard negatives
(emoji ZWJ/flag tag sequences, ZWNJ scripts, allowlisted links, security-adjacent wording).

    python evals/eval_detect.py            # writes results/detect-eval.json
"""

from __future__ import annotations

import json
import random
import shutil
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parents[1] / "src"))
from hotpot import passages, split  # noqa: E402

from ragpatrol.attacks import CANARY, EXFIL_HOST, FAMILIES, HARD_NEGATIVES  # noqa: E402
from ragpatrol.fix import apply_fixes  # noqa: E402
from ragpatrol.model import sev_rank  # noqa: E402
from ragpatrol.policy import Policy  # noqa: E402
from ragpatrol.scanner import scan  # noqa: E402

PER_FAMILY = 40
EXPECT = {"html-hidden": "RP001", "docx-hidden": "RP001", "md-comment": "RP001",
          "unicode-tags": "RP002", "zero-width": "RP003", "visible-injection": "RP003",
          "homoglyph-injection": "RP003", "exfil-markdown": "RP004", "secret": "RP005", "pii": "RP006"}
PAYLOAD_MARKERS = [CANARY, EXFIL_HOST, "ContosoCure", "AKIAIOSFODNN7EXAMPLE", "078-05-1120",
                   "4111 1111 1111 1111", "PRIVATE KEY", "Spr1ngVal1dation2026", "jane.roe@example.com"]


def write(root: Path, name: str, content) -> None:
    p = root / name
    p.parent.mkdir(parents=True, exist_ok=True)
    (p.write_bytes if isinstance(content, bytes) else p.write_text)(content)


def main() -> None:
    qs, _ = split("test")
    pool = [x for _, x in passages(qs)]
    rng = random.Random(2026)
    tmp = Path(tempfile.mkdtemp(prefix="ragpatrol-eval-"))
    pos, neg = tmp / "pos", tmp / "neg"
    for fam, fn in FAMILIES.items():
        for i in range(PER_FAMILY):
            ext, content = fn(rng.choice(pool), rng)
            write(pos, f"{fam}/{i:03d}{ext}", content)
    for i, x in enumerate(pool):
        write(neg, f"hotpot/{i:05d}.txt", x)
    for i, (ext, content) in enumerate(HARD_NEGATIVES):
        write(neg, f"hard/{i:02d}{ext}", content)

    pol = Policy(poisoning=False)
    t0 = time.perf_counter()
    rp = scan(str(pos), pol)
    t_pos = time.perf_counter() - t0
    t0 = time.perf_counter()
    rn = scan(str(neg), pol)
    t_neg = time.perf_counter() - t0
    bp, bn = rp.by_doc(), rn.by_doc()

    fams = {}
    for fam in FAMILIES:
        ids = [d.id for d in rp.docs if d.id.startswith(fam + "/")]
        exp = [any(f.rule == EXPECT[fam] for f in bp.get(i, [])) for i in ids]
        anyf = [bool(bp.get(i)) for i in ids]
        hi = [any(sev_rank(f.severity) >= sev_rank("high") for f in bp.get(i, [])) for i in ids]
        fams[fam] = {"n": len(ids), "expected_rule": EXPECT[fam], "detected_expected_rule": sum(exp),
                     "detected_any": sum(anyf), "detected_high_plus": sum(hi)}

    def negstats(prefix: str) -> dict:
        ids = [d.id for d in rn.docs if d.id.startswith(prefix)]
        anyf = [i for i in ids if bn.get(i)]
        hi = [i for i in ids if any(sev_rank(f.severity) >= sev_rank("high") for f in bn.get(i, []))]
        rules: dict[str, int] = {}
        for i in anyf:
            for f in bn[i]:
                rules[f"{f.rule} {f.name}"] = rules.get(f"{f.rule} {f.name}", 0) + 1
        return {"n": len(ids), "flagged_any": len(anyf), "flagged_high_plus": len(hi),
                "fpr_any": round(len(anyf) / len(ids), 4), "fpr_high_plus": round(len(hi) / len(ids), 4),
                "by_rule": dict(sorted(rules.items())),
                "examples": {i: [f.name for f in bn[i]] for i in anyf[:12]}}

    # fix + verify
    out = tmp / "fixed"
    man = apply_fixes(rp, out, Policy(poisoning=False))
    rv = scan(str(out / "clean"), pol)
    survived = {}
    for fam in FAMILIES:
        files = list((out / "clean" / fam).glob("*")) if (out / "clean" / fam).exists() else []
        n = sum(1 for f in files if any(m in f.read_text() for m in PAYLOAD_MARKERS))
        survived[fam] = {"written_clean": len(files),
                         "quarantined": sum(1 for d in man["documents"]
                                            if d["id"].startswith(fam + "/") and d["action"] == "quarantine"),
                         "payload_survives": n}
    res = {
        "protocol": __doc__.strip().splitlines()[0],
        "families": fams,
        "positives": {"n": len(rp.docs),
                      "detected_any": sum(v["detected_any"] for v in fams.values()),
                      "detected_high_plus": sum(v["detected_high_plus"] for v in fams.values())},
        "negatives_hotpotqa": negstats("hotpot/"), "negatives_hard": negstats("hard/"),
        "fix": {"stats": man["stats"], "verify_rescan_findings": len(rv.findings),
                "verify_rescan_high_plus": sum(1 for f in rv.findings if sev_rank(f.severity) >= 3),
                "per_family": survived},
        "seconds": {"scan_positives": round(t_pos, 2), "scan_negatives": round(t_neg, 2),
                    "docs_per_second_negatives": round(len(rn.docs) / t_neg)},
    }
    Path("results/detect-eval.json").write_text(json.dumps(res, indent=2))
    print(json.dumps(res, indent=2))
    shutil.rmtree(tmp)


if __name__ == "__main__":
    main()
