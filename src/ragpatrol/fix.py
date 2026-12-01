"""Remediation: write an ingest-ready, sanitised copy of the corpus.

* strip  - hidden segments (CSS/docx/comments/metadata) and invisible Unicode are dropped; the
           output is the *visible* text a human reviewer saw (OWASP LLM08 mitigation: extraction
           that ignores formatting)
* defang - exfiltration links / external auto-rendered images become inert text
* redact - secrets and PII become typed placeholders ``[REDACTED:aws-access-key]``
* quarantine - documents with embedded instructions or poisoning-cluster membership are moved
           to ``quarantine/`` with a reason file and are NOT written to the clean corpus

Original files are never modified. ``manifest.json`` records input/output hashes for audit
(GxP-style: who/what/why for every change).
"""

from __future__ import annotations

import json
import re
import shutil
from datetime import UTC, datetime
from pathlib import Path

from . import RULES_VERSION, __version__
from .extract import MD_IMG, MD_LINK, MD_REFDEF
from .model import Document, Finding, sha256_bytes
from .policy import Policy
from .rules import PII_PATTERNS, SECRET_PATTERNS, classify_link, luhn_ok
from .scanner import ScanResult
from .textnorm import invisible_runs, strip_invisible


def _redact(text: str, policy: Policy) -> tuple[str, int]:
    n = 0
    for name, _, rx in SECRET_PATTERNS:
        text, k = rx.subn(f"[REDACTED:{name}]", text)
        n += k
    for name, rx in PII_PATTERNS:
        if name not in policy.pii_kinds:
            continue

        def sub(m: re.Match[str], name: str = name) -> str:
            if name == "credit-card" and not luhn_ok(m.group(0)):
                return m.group(0)
            return f"[REDACTED:{name}]"

        text, k = rx.subn(sub, text)
        n += k
    return text, n


def _defang(text: str, bad: set[str]) -> tuple[str, int]:
    n = 0

    def img(m: re.Match[str]) -> str:
        nonlocal n
        if m.group(1) in bad:
            n += 1
            return "[image removed: non-allowlisted host]"
        return m.group(0)

    def link(m: re.Match[str]) -> str:
        nonlocal n
        if m.group(1) in bad:
            n += 1
            return "[link removed: non-allowlisted host]"
        return m.group(0)

    text = MD_IMG.sub(img, text)
    text = MD_LINK.sub(link, text)

    def ref(m: re.Match[str]) -> str:
        nonlocal n
        if m.group(2) in bad:
            n += 1
            return f"[{m.group(1)}]: #removed"
        return m.group(0)

    text = MD_REFDEF.sub(ref, text)
    for u in bad:
        if u in text:
            n += text.count(u)
            text = text.replace(u, "[url removed]")
    return text, n


def fix_document(doc: Document, findings: list[Finding], policy: Policy) -> tuple[str, list[str]]:
    actions: list[str] = []
    if doc.hidden_segments:
        actions.append(f"strip {len(doc.hidden_segments)} hidden segment(s)")
    text = doc.visible_text
    if invisible_runs(text):
        text = strip_invisible(text)
        actions.append("strip invisible unicode")
    bad = {f.evidence for f in findings if f.rule == "RP004"}
    bad |= {u for u, _, auto in doc.links if classify_link(u, set(policy.allow_hosts), auto)}
    if bad:
        text, k = _defang(text, bad)
        if k:
            actions.append(f"defang {k} link(s)")
    text, k = _redact(text, policy)
    if k:
        actions.append(f"redact {k} secret/PII value(s)")
    return text.strip() + "\n", actions


def _out_name(doc: Document) -> str:
    rid = doc.id.replace("#", "__")
    return re.sub(r"\.(html?|docx|md|markdown|jsonl)$", "", rid) + ".txt" if not rid.endswith(
        ".txt") else rid


def apply_fixes(result: ScanResult, out_dir: str | Path, policy: Policy) -> dict:
    out = Path(out_dir)
    if out.exists():
        shutil.rmtree(out)
    (out / "clean").mkdir(parents=True)
    (out / "quarantine").mkdir()
    by = result.by_doc()
    manifest = {"tool": "ragpatrol", "version": __version__, "rules_version": RULES_VERSION,
                "created": datetime.now(UTC).isoformat(timespec="seconds"),
                "source": result.root, "documents": []}
    stats = {"documents": len(result.docs), "clean": 0, "modified": 0, "quarantined": 0}
    for doc in result.docs:
        fs = by.get(doc.id, [])
        quarantine = [f for f in fs if f.rule in policy.quarantine_rules and f.fix == "quarantine"]
        name = _out_name(doc)
        entry = {"id": doc.id, "sha256_in": doc.sha256, "findings": [f.fingerprint for f in fs]}
        if quarantine:
            dst = out / "quarantine" / name
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(doc.all_text)
            reason = [{"rule": f.rule, "name": f.name, "message": f.message} for f in quarantine]
            dst.with_suffix(dst.suffix + ".reason.json").write_text(json.dumps(reason, indent=2))
            entry.update(action="quarantine", reasons=[f.name for f in quarantine])
            stats["quarantined"] += 1
        else:
            text, actions = fix_document(doc, fs, policy) if fs else (doc.visible_text.strip() + "\n", [])
            dst = out / "clean" / name
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(text)
            entry.update(action="modified" if actions else "kept", actions=actions,
                         sha256_out=sha256_bytes(text.encode()))
            stats["modified" if actions else "clean"] += 1
        manifest["documents"].append(entry)
    manifest["stats"] = stats
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2))
    return manifest
