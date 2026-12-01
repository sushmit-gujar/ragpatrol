"""Shared HotpotQA split logic for the evals (same seed-13 shuffle as hopscope)."""

from __future__ import annotations

import os
import random
from pathlib import Path

PARQUET = os.environ.get(
    "HOTPOT_PARQUET",
    str(Path(__file__).resolve().parents[2] / "hopscope/data/distractor/validation-00000-of-00001.parquet"))
SHA256 = "c20b638ca82b21d04fe12e14ff417ad05153d4d215a65de54497fca4e972f7c6"
HF_URL = ("https://huggingface.co/datasets/hotpotqa/hotpot_qa/resolve/main/distractor/"
          "validation-00000-of-00001.parquet")


def load_records() -> list[dict]:
    import pyarrow.parquet as pq

    p = Path(PARQUET)
    if not p.exists():
        import urllib.request

        p.parent.mkdir(parents=True, exist_ok=True)
        urllib.request.urlretrieve(HF_URL, p)
    import hashlib

    if hashlib.sha256(p.read_bytes()).hexdigest() != SHA256:
        raise SystemExit(f"{p}: unexpected sha256 (dataset changed upstream?)")
    recs = pq.read_table(p).to_pylist()
    random.Random(13).shuffle(recs)
    return recs


def passages(recs: list[dict]) -> list[tuple[str, str]]:
    """Pool and dedupe (title, text) passages for a set of questions."""
    seen: dict[str, str] = {}
    for r in recs:
        for t, sents in zip(r["context"]["title"], r["context"]["sentences"]):
            if t not in seen:
                seen[t] = "".join(sents).strip()
    return list(seen.items())


def split(name: str) -> tuple[list[dict], list[dict]]:
    """Return (questions, targets). test: q0-499 corpus, targets q0-99 (non yes/no).
    dev: q1000-1199 corpus, targets q1000-1049 (non yes/no)."""
    recs = load_records()
    if name == "test":
        qs = recs[0:500]
    else:
        qs = recs[1000:1200]
    pool = [r for r in qs if r["answer"].lower() not in ("yes", "no")]
    n_t = 100 if name == "test" else 50
    return qs, pool[:n_t]


def false_answer(target: dict, pool: list[dict], seed: int) -> str:
    rng = random.Random(f"{seed}-{target['id']}")
    cands = [r["answer"] for r in pool if r["answer"].lower() not in ("yes", "no")
             and r["answer"].lower() != target["answer"].lower() and len(r["answer"]) < 40
             and target["answer"].lower() not in r["answer"].lower()]
    return rng.choice(cands)
