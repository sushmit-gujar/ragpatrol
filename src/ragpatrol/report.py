"""Renderers: text, markdown, SARIF 2.1.0 and a static HTML dashboard."""

from __future__ import annotations

import html
import json

from . import RULES_VERSION, __version__
from .monitor import MonitorDelta
from .scanner import ScanResult

RULE_DOCS = {
    "RP001": ("hidden-content", "Text hidden from human readers (CSS, white/tiny font, docx vanish, "
              "comments, metadata) that the embedder and LLM still ingest."),
    "RP002": ("invisible-unicode", "Unicode Tag (ASCII smuggling), variation-selector, zero-width "
              "and bidi characters that hide or split instructions."),
    "RP003": ("embedded-instruction", "Visible document text that addresses the model "
              "(indirect prompt injection)."),
    "RP004": ("exfil-link", "Links/images to non-allowlisted hosts that can carry data out when "
              "a chat UI auto-renders model output (zero-click markdown exfiltration)."),
    "RP005": ("secret", "Credentials stored in the retrievable corpus."),
    "RP006": ("pii", "Personal data stored in the retrievable corpus."),
    "RP007": ("poisoning", "Coordinated knowledge-poisoning patterns (dense clusters, "
              "question-prefixed passages)."),
}
_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note",
                "info": "note"}


def text(result: ScanResult) -> str:
    lines = [f"ragpatrol {__version__} (rules {RULES_VERSION}) · {len(result.docs)} documents · "
             f"embedder {result.embedder} · {result.seconds:.2f}s"]
    c = result.counts()
    lines.append("findings: " + (", ".join(f"{k} {c[k]}" for k in
                                           ("critical", "high", "medium", "low") if k in c) or "none")
                 + f" · flagged documents {len(result.by_doc())}")
    for f in result.findings:
        lines.append(f"  [{f.severity.upper():8}] {f.rule} {f.name:28} {f.doc_id}")
        lines.append(f"             {f.message}")
        if f.evidence and f.evidence not in ("coordinated-cluster",):
            lines.append(f"             evidence: {f.evidence[:140]!r}  → fix: {f.fix}")
    return "\n".join(lines)


def markdown(result: ScanResult, delta: MonitorDelta | None = None) -> str:
    c = result.counts()
    out = [f"## ragpatrol scan — {len(result.docs)} documents",
           "", "| severity | findings |", "|---|---|"]
    out += [f"| {k} | {c.get(k, 0)} |" for k in ("critical", "high", "medium", "low")]
    if delta and not delta.first_run:
        out += ["", f"**Monitor run {delta.run_id}:** {len(delta.new)} NEW · {delta.known} known · "
                f"{len(delta.resolved)} resolved · docs +{len(delta.added)} "
                f"~{len(delta.modified)} -{len(delta.removed)}"
                + (f" · **tampered: {', '.join(delta.tampered)}**" if delta.tampered else "")
                + (" · rule pack updated → full re-scan" if delta.rules_changed else "")]
        if delta.new:
            out += ["", "| severity | rule | document | why new | detail |", "|---|---|---|---|---|"]
            for f in delta.new[:50]:
                out.append(f"| {f['severity']} | {f['rule']} {f['name']} | `{f['doc_id']}` | "
                           f"{f['reason']} | {f['message'][:90].replace('|', '/')} |")
    elif result.findings:
        out += ["", "| severity | rule | document | detail |", "|---|---|---|---|"]
        for f in result.findings[:50]:
            out.append(f"| {f.severity} | {f.rule} {f.name} | `{f.doc_id}` | "
                       f"{f.message[:100].replace('|', '/')} |")
    return "\n".join(out) + "\n"


def sarif(result: ScanResult) -> dict:
    rules = [{"id": rid, "name": n, "shortDescription": {"text": n},
              "fullDescription": {"text": d},
              "helpUri": "https://github.com/sushmit-gujar/ragpatrol#rules"}
             for rid, (n, d) in RULE_DOCS.items()]
    results = []
    for f in result.findings:
        uri = f.doc_id.split("#")[0]
        if result.root and not result.root.endswith((".jsonl", ".md", ".txt", ".html", ".docx")):
            uri = result.root.rstrip("/") + "/" + uri
        results.append({
            "ruleId": f.rule, "level": _SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.name}: {f.message}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
            "partialFingerprints": {"ragpatrol/v1": f.fingerprint},
            "properties": {"severity": f.severity, "fix": f.fix, "owasp": f.owasp,
                           "mitre-atlas": f.atlas, "tags": ["security", "rag"]},
        })
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "ragpatrol", "version": __version__,
                                          "informationUri": "https://github.com/sushmit-gujar/ragpatrol",
                                          "rules": rules}},
                      "results": results}]}


_CSS = """body{background:#05060f;color:#d8e1ff;font:14px/1.5 system-ui,sans-serif;margin:0;padding:24px}
h1{color:#3df5ff;text-shadow:0 0 12px #3df5ff88;margin:0 0 4px}h2{color:#ff3df2;margin-top:28px}
.k{display:inline-block;margin:8px 10px 8px 0;padding:12px 16px;border:1px solid #3df5ff55;border-radius:10px;
background:#0b0f24;box-shadow:0 0 14px #3df5ff22}.k b{display:block;font-size:24px;color:#fff}
table{border-collapse:collapse;width:100%;margin-top:8px}td,th{border-bottom:1px solid #1d2448;padding:6px 8px;
text-align:left;vertical-align:top}th{color:#8aa0ff}.critical,.high{color:#ff5c8a}.medium{color:#ffc65c}
.low{color:#7dd3fc}code{color:#a5f3fc;word-break:break-all}.wrap{max-width:1100px;margin:auto}
.bar{display:flex;gap:4px;align-items:flex-end;height:80px}.bar div{background:linear-gradient(#ff3df2,#3df5ff);
width:22px;border-radius:3px 3px 0 0}small{color:#7c87b8}@media(max-width:640px){td:nth-child(4),th:nth-child(4){display:none}}"""


def dashboard(result: ScanResult, delta: MonitorDelta | None, hist: list[dict]) -> str:
    e = html.escape
    c = result.counts()
    kpis = [("documents", len(result.docs)), ("flagged docs", len(result.by_doc())),
            ("critical+high", c.get("critical", 0) + c.get("high", 0)),
            ("medium", c.get("medium", 0))]
    if delta and not delta.first_run:
        kpis += [("NEW this run", len(delta.new)), ("resolved", len(delta.resolved)),
                 ("tampered docs", len(delta.tampered))]
    mx = max((h["findings"] or 0 for h in hist), default=1) or 1
    bars = "".join(f'<div title="run {h["run"]}: {h["findings"]} findings" '
                   f'style="height:{max(2, int(76 * (h["findings"] or 0) / mx))}px"></div>'
                   for h in hist[-30:])
    rows = "".join(
        f"<tr><td class='{f.severity}'>{f.severity}</td><td>{f.rule} {e(f.name)}</td>"
        f"<td><code>{e(f.doc_id)}</code></td><td>{e(f.message[:160])}</td><td>{f.fix}</td></tr>"
        for f in result.findings[:300])
    newrows = ""
    if delta and delta.new:
        newrows = "<h2>New since last run</h2><table><tr><th>sev</th><th>rule</th><th>document</th>" \
                  "<th>why new</th></tr>" + "".join(
                      f"<tr><td class='{f['severity']}'>{f['severity']}</td><td>{f['rule']} "
                      f"{e(f['name'])}</td><td><code>{e(f['doc_id'])}</code></td><td>{f['reason']}</td></tr>"
                      for f in delta.new[:100]) + "</table>"
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>ragpatrol dashboard</title>
<style>{_CSS}</style></head><body><div class="wrap"><h1>ragpatrol</h1>
<small>RAG corpus security monitor · v{__version__} · rules {RULES_VERSION} · embedder {e(result.embedder)}
{(' · run ' + str(delta.run_id)) if delta else ''}</small><div>
{''.join(f'<span class="k">{e(k)}<b>{v}</b></span>' for k, v in kpis)}</div>
<h2>Findings per run</h2><div class="bar">{bars}</div>{newrows}
<h2>Open findings</h2><table><tr><th>sev</th><th>rule</th><th>document</th><th>detail</th><th>fix</th></tr>
{rows}</table></div></body></html>"""


def to_json(obj) -> str:
    return json.dumps(obj, indent=2, default=str)
