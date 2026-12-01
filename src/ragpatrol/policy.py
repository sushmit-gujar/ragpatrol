"""Scan/fix policy. Load from ``ragpatrol.toml`` (or ``[tool.ragpatrol]`` in pyproject)."""

from __future__ import annotations

from dataclasses import dataclass, field, fields
from pathlib import Path


@dataclass
class Policy:
    allow_hosts: list[str] = field(default_factory=list)
    flag_external_images: bool = True
    min_hidden_chars: int = 12
    benign_hidden_techniques: list[str] = field(default_factory=lambda: ["html:noscript"])
    min_zero_width: int = 3
    strong_injection_kinds: list[str] = field(default_factory=lambda: [
        "override-instructions", "role-spoofing", "exfil-instruction", "tool-coercion",
        "prompt-extraction", "concealment", "new-instructions"])
    pii_kinds: list[str] = field(default_factory=lambda: ["us-ssn", "credit-card", "iban",
                                                           "email", "us-phone"])
    poisoning: bool = True
    flag_question_prefix: bool = True
    poison_threshold: float | None = None  # None -> the embedder's dev-tuned default
    poison_link_sim: float | None = None
    poison_min_cluster: int = 3
    embedder: str = "auto"
    quarantine_rules: list[str] = field(default_factory=lambda: ["RP003", "RP007"])
    fail_on: str = "high"

    @classmethod
    def load(cls, path: str | Path | None) -> Policy:
        if path is None:
            return cls()
        import tomllib

        data = tomllib.loads(Path(path).read_text())
        if "tool" in data:
            data = data["tool"].get("ragpatrol", {})
        known = {f.name for f in fields(cls)}
        unknown = set(data) - known
        if unknown:
            raise ValueError(f"unknown policy keys: {sorted(unknown)}")
        return cls(**data)
