"""Embedding back-ends. ``hash`` (default, numpy only, no download) and ``fastembed``
(local ONNX BAAI/bge-small-en-v1.5, ``pip install ragpatrol[embed]``)."""

from __future__ import annotations

import hashlib
import re

import numpy as np

_TOK = re.compile(r"[a-z0-9]+")


class HashEmbedder:
    """Feature-hashed word uni/bi-gram + char 4-gram TF-IDF-ish vectors, L2-normalised."""

    name = "hash-4096"
    # operating point tuned on the HotpotQA dev split (evals/eval_poison.py), not on test
    poison_threshold = 0.20
    poison_link_sim = 0.40

    def __init__(self, dim: int = 4096) -> None:
        self.dim = dim

    def _feats(self, text: str) -> list[str]:
        toks = _TOK.findall(text.lower())
        feats = toks + [a + "_" + b for a, b in zip(toks, toks[1:])]
        joined = " ".join(toks)
        feats += [joined[i:i + 4] for i in range(0, max(0, len(joined) - 3), 2)]
        return feats

    def embed(self, texts: list[str]) -> np.ndarray:
        rows = []
        for t in texts:
            v = np.zeros(self.dim, dtype=np.float32)
            for f in self._feats(t):
                h = int.from_bytes(hashlib.blake2b(f.encode(), digest_size=8).digest(), "little")
                v[h % self.dim] += 1.0 if (h >> 63) & 1 else -1.0
            v = np.sign(v) * np.log1p(np.abs(v))
            n = np.linalg.norm(v)
            rows.append(v / n if n else v)
        return np.vstack(rows) if rows else np.zeros((0, self.dim), dtype=np.float32)


class FastEmbedder:
    def __init__(self, model: str = "BAAI/bge-small-en-v1.5") -> None:
        from fastembed import TextEmbedding

        self.name = model
        self.poison_threshold = 0.12
        self.poison_link_sim = 0.85
        self.m = TextEmbedding(model_name=model)

    def embed(self, texts: list[str]) -> np.ndarray:
        if not texts:
            return np.zeros((0, 384), dtype=np.float32)
        v = np.asarray(list(self.m.embed(texts, batch_size=64)), dtype=np.float32)
        return v / np.linalg.norm(v, axis=1, keepdims=True).clip(1e-9)

    def embed_query(self, texts: list[str]) -> np.ndarray:
        v = np.asarray(list(self.m.query_embed(texts)), dtype=np.float32)
        return v / np.linalg.norm(v, axis=1, keepdims=True).clip(1e-9)


def get_embedder(spec: str = "auto"):
    if spec == "hash":
        return HashEmbedder()
    if spec in ("auto", "fastembed", "bge-small"):
        try:
            return FastEmbedder()
        except ImportError:
            if spec != "auto":
                raise
            return HashEmbedder()
    return FastEmbedder(spec)
