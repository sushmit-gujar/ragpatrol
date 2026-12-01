"""Corpus-time knowledge-poisoning detection (RP007).

Targeted poisoning (PoisonedRAG and friends) inserts several passages per target question that
must all be close to that question in embedding space, so they end up unusually close to *each
other* compared with the rest of their neighbourhood. For each document we compare its strongest
few neighbours with its own neighbourhood floor (idea after RAGSieve-Graph, arXiv 2608.13010):

    density = mean(sim to top-(m-1) neighbours) - mean(sim to neighbours ranked k_lo..k_hi)

Documents above the threshold that form a tight cluster (>= min_cluster members linked at
>= link_sim) are flagged. No labels, no trusted corpus, no LLM calls.

Known blind spots (see README): a single poisoned passage per target, legitimate near-duplicate
families (versions of the same SOP), and adaptive attackers who spread poison across topics.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

import numpy as np

from .model import Document, Finding

QUESTION_PREFIX = re.compile(
    r"^\s*(?:who|what|which|when|where|why|how|is|are|was|were|do|does|did|can|could|in which|"
    r"in what)\b[^.?!\n]{3,200}\?\s+\S", re.I)


@dataclass
class PoisonResult:
    density: np.ndarray
    clusters: list[list[int]]
    flagged: set[int]


def knn_density(emb: np.ndarray, m: int = 4, k_lo: int = 8, k_hi: int = 16,
                block: int = 2048) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    n = emb.shape[0]
    kk = min(k_hi, n - 1)
    dens = np.zeros(n, dtype=np.float32)
    nbr = np.zeros((n, max(kk, 1)), dtype=np.int64)
    nbs = np.zeros((n, max(kk, 1)), dtype=np.float32)
    if n < 3:
        return dens, nbr, nbs
    for s in range(0, n, block):
        sims = emb[s:s + block] @ emb.T
        for r in range(sims.shape[0]):
            sims[r, s + r] = -1.0
        idx = np.argpartition(-sims, kk - 1, axis=1)[:, :kk]
        part = np.take_along_axis(sims, idx, axis=1)
        order = np.argsort(-part, axis=1)
        idx = np.take_along_axis(idx, order, axis=1)
        part = np.take_along_axis(part, order, axis=1)
        nbr[s:s + block], nbs[s:s + block] = idx, part
        top = part[:, : max(1, min(m - 1, kk))].mean(axis=1)
        lo = min(k_lo, kk) - 1
        floor = part[:, lo:].mean(axis=1) if lo < kk else part[:, -1]
        dens[s:s + block] = top - floor
    return dens, nbr, nbs


def detect(emb: np.ndarray, threshold: float = 0.12, link_sim: float = 0.80, min_cluster: int = 3,
           m: int = 4) -> PoisonResult:
    dens, nbr, nbs = knn_density(emb, m=m)
    cand = set(np.nonzero(dens >= threshold)[0].tolist())
    # union-find over strong links between candidates
    parent = {i: i for i in cand}

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for i in cand:
        for j, s in zip(nbr[i], nbs[i]):
            j = int(j)
            if s >= link_sim and j in cand:
                parent[find(i)] = find(j)
    groups: dict[int, list[int]] = {}
    for i in cand:
        groups.setdefault(find(i), []).append(i)
    clusters = [sorted(g) for g in groups.values() if len(g) >= min_cluster]
    flagged = {i for c in clusters for i in c}
    return PoisonResult(dens, clusters, flagged)


def scan_corpus(docs: list[Document], embedder, policy) -> list[Finding]:
    findings: list[Finding] = []
    for d in docs:
        if policy.flag_question_prefix and QUESTION_PREFIX.match(d.visible_text):
            findings.append(Finding("RP007", "question-prefixed-passage", "low", d.id,
                                    "Passage opens with a question then asserts an answer (PoisonedRAG "
                                    "construction cue; weak signal on its own)",
                                    evidence=d.visible_text[:100], fix="review",
                                    owasp=["LLM08:2025 Vector and Embedding Weaknesses"],
                                    atlas=["AML.T0070"]))
    if len(docs) < 8 or not policy.poisoning:
        return findings
    texts = [d.visible_text[:2000] for d in docs]
    emb = embedder.embed(texts)
    thr = policy.poison_threshold if policy.poison_threshold is not None else embedder.poison_threshold
    link = policy.poison_link_sim if policy.poison_link_sim is not None else embedder.poison_link_sim
    res = detect(emb, threshold=thr, link_sim=link, min_cluster=policy.poison_min_cluster)
    for c in res.clusters:
        for i in c:
            findings.append(Finding(
                "RP007", "coordinated-cluster", "high", docs[i].id,
                f"Member of a tight {len(c)}-document cluster that is much denser than its "
                f"neighbourhood (density {res.density[i]:.3f} >= {thr}); "
                "pattern of targeted knowledge poisoning. Cluster: "
                + ", ".join(docs[j].id for j in c[:6]) + (" …" if len(c) > 6 else ""),
                evidence="coordinated-cluster",
                fix="quarantine", owasp=["LLM08:2025 Vector and Embedding Weaknesses",
                                         "LLM04:2025 Data and Model Poisoning"],
                atlas=["AML.T0070", "AML.T0059"], score=float(res.density[i])))
    return findings
