"""Run all rules over a corpus."""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from . import RULES_VERSION, __version__
from .embed import get_embedder
from .extract import load_corpus
from .model import Document, Finding, sev_rank
from .poison import scan_corpus
from .policy import Policy
from .rules import scan_document


@dataclass
class ScanResult:
    root: str
    docs: list[Document]
    findings: list[Finding]
    embedder: str
    seconds: float
    meta: dict = field(default_factory=dict)

    def by_doc(self) -> dict[str, list[Finding]]:
        out: dict[str, list[Finding]] = {}
        for f in self.findings:
            out.setdefault(f.doc_id, []).append(f)
        return out

    def counts(self) -> dict[str, int]:
        c: dict[str, int] = {}
        for f in self.findings:
            c[f.severity] = c.get(f.severity, 0) + 1
        return c

    def max_severity(self) -> str | None:
        return max((f.severity for f in self.findings), key=sev_rank, default=None)

    def to_dict(self) -> dict:
        return {
            "tool": "ragpatrol", "version": __version__, "rules_version": RULES_VERSION,
            "root": self.root, "documents": len(self.docs), "embedder": self.embedder,
            "seconds": round(self.seconds, 3), "counts": self.counts(),
            "flagged_documents": len(self.by_doc()),
            "findings": [f.to_dict() for f in self.findings],
        }


def scan_docs(docs: list[Document], policy: Policy, embedder=None, root: str = "") -> ScanResult:
    t0 = time.perf_counter()
    findings: list[Finding] = []
    for d in docs:
        findings.extend(scan_document(d, policy))
    emb = embedder
    if policy.poisoning and emb is None:
        emb = get_embedder(policy.embedder)
    findings.extend(scan_corpus(docs, emb, policy))
    findings.sort(key=lambda f: (-sev_rank(f.severity), f.doc_id, f.rule))
    return ScanResult(root, docs, findings, getattr(emb, "name", "none"),
                      time.perf_counter() - t0)


def scan(path: str, policy: Policy | None = None, embedder=None) -> ScanResult:
    policy = policy or Policy()
    return scan_docs(load_corpus(path), policy, embedder, root=str(path))
