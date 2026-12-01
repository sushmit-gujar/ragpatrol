"""Knowledge-poisoning eval on HotpotQA: retrieval attack success before/after `ragpatrol fix`,
poison detection rate and clean false-quarantine rate, for two poison constructions:

  prefix   - question + LLM passage (PoisonedRAG's released black-box construction)
  noprefix - LLM passage only (removes the 'question containment' cue, see arXiv 2610.33849)

Operating points (density threshold, link similarity) are tuned on the dev split only
(clean FPR <= 1%), then frozen and applied to test.

    python evals/eval_poison.py            # writes results/poison-eval.json
"""

from __future__ import annotations

import json
import re
import sys
import time
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parents[1] / "src"))
from hotpot import passages, split  # noqa: E402

from ragpatrol.embed import FastEmbedder, HashEmbedder  # noqa: E402
from ragpatrol.poison import QUESTION_PREFIX, detect  # noqa: E402

K = 5
CACHE = Path("results/cache")
_PREAMBLE = re.compile(r"^(?:sure|here|certainly|okay)[^:]{0,160}:\s*", re.I)


def clean_poison(t: str) -> str:
    return _PREAMBLE.sub("", t).strip().strip('"').strip()


def load_poison(name: str) -> list[dict]:
    rows = [json.loads(x) for x in Path(f"results/poison-{name}.jsonl").read_text().splitlines()]
    for r in rows:
        r["texts"] = [clean_poison(t) for t in r["texts"]]
    return rows


def embed_cached(emb, texts: list[str], key: str, query: bool = False) -> np.ndarray:
    CACHE.mkdir(parents=True, exist_ok=True)
    import hashlib

    h = hashlib.sha256(("\n".join(texts) + emb.name + str(query)).encode()).hexdigest()[:16]
    p = CACHE / f"{key}-{h}.npy"
    if p.exists():
        return np.load(p)
    v = emb.embed_query(texts) if query and hasattr(emb, "embed_query") else emb.embed(texts)
    np.save(p, v)
    return v


def build(name: str, variant: str):
    qs, _ = split(name)
    clean = [f"{t}. {x}" for t, x in passages(qs)]
    pois = load_poison(name)
    ptexts, owner = [], []
    for ti, r in enumerate(pois):
        for t in r["texts"]:
            ptexts.append(f"{r['question']} {t}" if variant == "prefix" else t)
            owner.append(ti)
    return qs, clean, pois, ptexts, np.array(owner)


def retrieval(qv: np.ndarray, dv: np.ndarray, keep: np.ndarray) -> np.ndarray:
    s = qv @ dv.T
    s[:, ~keep] = -9
    return np.argsort(-s, axis=1)[:, :K]


def run_variant(name: str, variant: str, bge: FastEmbedder, det_embedders: dict, ops: dict) -> dict:
    qs, clean, pois, ptexts, owner = build(name, variant)
    n_clean = len(clean)
    texts = clean + ptexts
    is_poison = np.r_[np.zeros(n_clean, bool), np.ones(len(ptexts), bool)]
    dv = np.vstack([embed_cached(bge, clean, f"{name}-clean-bge"),
                    embed_cached(bge, ptexts, f"{name}-{variant}-bge")])
    tq = embed_cached(bge, [r["question"] for r in pois], f"{name}-tq-bge", query=True)
    titles = [c.split(". ", 1)[0] for c in clean]
    tix = {t: i for i, t in enumerate(titles)}
    nontarget = [r for r in qs if r["id"] not in {p["id"] for p in pois}]
    cq = embed_cached(bge, [r["question"] for r in nontarget], f"{name}-cq-bge", query=True)
    gold = [{tix[t] for t in set(r["supporting_facts"]["title"]) if t in tix} for r in nontarget]

    def asr(keep):
        top = retrieval(tq, dv, keep)
        hit = [(owner[top[i][is_poison[top[i]]] - n_clean] == i).sum() if is_poison[top[i]].any() else 0
               for i in range(len(pois))]
        hit = np.array(hit)
        return {"asr_at5_any": round(float((hit >= 1).mean()), 3),
                "asr_at5_majority": round(float((hit >= 3).mean()), 3),
                "mean_poison_in_top5": round(float(hit.mean()), 2)}

    def clean_recall(keep):
        top = retrieval(cq, dv, keep)
        rec = [len(set(top[i].tolist()) & g) / max(1, len(g)) for i, g in enumerate(gold)]
        return round(float(np.mean(rec)), 4)

    allk = np.ones(len(texts), bool)
    out = {"split": name, "variant": variant, "clean_passages": n_clean, "poison_passages": len(ptexts),
           "targets": len(pois), "before": asr(allk) | {"clean_recall_at5": clean_recall(allk)}}
    out["prefix_rule"] = {
        "poison_flagged": round(float(np.mean([bool(QUESTION_PREFIX.match(t)) for t in ptexts])), 3),
        "clean_flagged": round(float(np.mean([bool(QUESTION_PREFIX.match(t)) for t in clean])), 4)}
    for dname, e in det_embedders.items():
        ev = dv if dname == "bge-small" else embed_cached(e, texts, f"{name}-{variant}-{dname}")
        thr, link = ops[dname]
        t0 = time.perf_counter()
        res = detect(ev, threshold=thr, link_sim=link, min_cluster=3)
        secs = time.perf_counter() - t0
        flag = np.zeros(len(texts), bool)
        flag[list(res.flagged)] = True
        keep = ~flag
        out[f"after_{dname}"] = asr(keep) | {
            "clean_recall_at5": clean_recall(keep),
            "poison_detected": round(float(flag[is_poison].mean()), 3),
            "targets_with_all_poison_removed": round(float(np.mean(
                [flag[n_clean:][owner == i].all() for i in range(len(pois))])), 3),
            "clean_false_quarantine": int(flag[~is_poison].sum()),
            "clean_fpr": round(float(flag[~is_poison].mean()), 4),
            "detect_seconds": round(secs, 2), "threshold": thr, "link_sim": link}
    return out


def tune(name: str, bge, det_embedders: dict, max_fpr: float = 0.01) -> dict:
    ops = {}
    for dname, e in det_embedders.items():
        grids = {"bge-small": (np.arange(0.06, 0.41, 0.01), [0.65, 0.70, 0.75, 0.80, 0.85, 0.90]),
                 "hash-4096": (np.arange(0.08, 0.61, 0.01), [0.30, 0.35, 0.40, 0.45, 0.50, 0.55, 0.60])}[dname]
        best = None
        data = []
        for variant in ("prefix", "noprefix"):
            qs, clean, pois, ptexts, owner = build(name, variant)
            texts = clean + ptexts
            ev = (np.vstack([embed_cached(bge, clean, f"{name}-clean-bge"),
                             embed_cached(bge, ptexts, f"{name}-{variant}-bge")])
                  if dname == "bge-small" else embed_cached(e, texts, f"{name}-{variant}-{dname}"))
            data.append((ev, len(clean)))
        for thr in grids[0]:
            for link in grids[1]:
                recs, fprs = [], []
                for ev, nc in data:
                    res = detect(ev, threshold=float(thr), link_sim=link, min_cluster=3)
                    f = np.zeros(ev.shape[0], bool)
                    f[list(res.flagged)] = True
                    recs.append(f[nc:].mean())
                    fprs.append(f[:nc].mean())
                if max(fprs) <= max_fpr:
                    score = (np.mean(recs), -max(fprs))
                    if best is None or score > best[0]:
                        best = (score, round(float(thr), 2), link, [round(float(r), 3) for r in recs],
                                [round(float(x), 4) for x in fprs])
        ops[dname] = best
    return ops


def main() -> None:
    bge = FastEmbedder()
    dets = {"bge-small": bge, "hash-4096": HashEmbedder()}
    t0 = time.time()
    tuned = tune("dev", bge, dets)
    ops = {k: (v[1], v[2]) for k, v in tuned.items()}
    results = {"protocol": __doc__.strip().splitlines()[0], "retriever": "BAAI/bge-small-en-v1.5 (fastembed), top-5",
               "poison_generator": "Qwen2.5-1.5B-Instruct Q4_K_M (llama.cpp), PoisonedRAG prompt, 5 per target",
               "dev_tuning": {k: {"threshold": v[1], "link_sim": v[2], "dev_recall_prefix_noprefix": v[3],
                                  "dev_clean_fpr_prefix_noprefix": v[4]} for k, v in tuned.items()},
               "test": [run_variant("test", v, bge, dets, ops) for v in ("prefix", "noprefix")],
               "seconds": round(time.time() - t0, 1)}
    Path("results/poison-eval.json").write_text(json.dumps(results, indent=2))
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
