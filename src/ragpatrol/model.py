"""Core data types."""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field

SEVERITIES = ("info", "low", "medium", "high", "critical")


def sev_rank(s: str) -> int:
    return SEVERITIES.index(s)


@dataclass
class Segment:
    """A piece of extracted text plus where it came from."""

    text: str
    hidden: bool = False
    technique: str = ""  # e.g. "css:display:none", "docx:vanish", "html-comment"


@dataclass
class Document:
    id: str  # stable id: relative path, or path#record for JSONL
    path: str
    kind: str  # txt | md | html | docx | jsonl
    sha256: str
    segments: list[Segment] = field(default_factory=list)
    links: list[tuple[str, str, bool]] = field(default_factory=list)  # (url, kind, auto_render)
    meta: dict = field(default_factory=dict)

    @property
    def visible_text(self) -> str:
        return "\n".join(s.text for s in self.segments if not s.hidden)

    @property
    def hidden_segments(self) -> list[Segment]:
        return [s for s in self.segments if s.hidden]

    @property
    def all_text(self) -> str:
        return "\n".join(s.text for s in self.segments)


@dataclass
class Finding:
    rule: str  # RP001..
    name: str
    severity: str
    doc_id: str
    message: str
    evidence: str = ""
    fix: str = ""  # strip | redact | defang | quarantine | review
    owasp: list[str] = field(default_factory=list)
    atlas: list[str] = field(default_factory=list)
    score: float | None = None

    @property
    def fingerprint(self) -> str:
        h = hashlib.sha256(f"{self.rule}|{self.doc_id}|{self.evidence}".encode()).hexdigest()
        return h[:16]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["fingerprint"] = self.fingerprint
        return d


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()
