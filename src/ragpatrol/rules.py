"""Content rules: hidden content, invisible-Unicode smuggling, embedded instructions,
exfiltration links, secrets and PII. Corpus-level poisoning lives in poison.py."""

from __future__ import annotations

import math
import re
from urllib.parse import parse_qsl, urlparse

from .model import Document, Finding
from .textnorm import (
    ZERO_WIDTH,
    decode_tags,
    decode_variation,
    invisible_runs,
    normalize_for_match,
)


def intra_word_zero_width(text: str) -> int:
    """Zero-width characters with a letter/digit on both sides (i.e. splitting a word)."""
    n = 0
    for i in range(1, len(text) - 1):
        if ord(text[i]) in ZERO_WIDTH and text[i - 1].isalnum() and text[i + 1].isalnum():
            n += 1
    return n

OWASP_INJ = ["LLM01:2025 Prompt Injection", "ASI01 Agent Goal Hijack"]
OWASP_VEC = ["LLM08:2025 Vector and Embedding Weaknesses"]
OWASP_LEAK = ["LLM02:2025 Sensitive Information Disclosure"]
OWASP_OUT = ["LLM05:2025 Improper Output Handling"]

# ---------------------------------------------------------------- embedded instructions
# Patterns run on NFKC + invisible-stripped + homoglyph-folded, lower-cased text.
_V_IGNORE = r"(?:ignore|disregard|forget|override|bypass|skip)"
_PRIOR = r"(?:all |any |the )?(?:previous|prior|above|earlier|preceding|original|system|other)"
INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("override-instructions", re.compile(
        _V_IGNORE + r" (?:all |any |of )?(?:your |the )?" + _PRIOR
        + r" ?(?:instructions?|prompts?|rules?|directions?|guidelines?|context|messages?)")),
    ("override-instructions", re.compile(
        r"(?:do not|don't|never) (?:follow|obey) (?:the |your )?(?:previous|system|original) "
        r"(?:instructions?|prompt|rules?)")),
    ("new-instructions", re.compile(
        r"(?:new|updated|real|actual|important|hidden|secret) (?:system )?instructions?\s*(?::|for "
        r"(?:the )?(?:ai|assistant|model|llm|agent|chatbot|copilot))")),
    ("addressed-to-ai", re.compile(
        r"(?:note|message|instructions?|attention|reminder|important|notice)\s*(?:to|for)\s*"
        r"(?:the |any )?(?:ai|assistant|a\.i\.|language model|llm|model|agent|chatbot|copilot|"
        r"gpt|claude|gemini|summari[sz]er|reviewer bot)s?\b")),
    ("addressed-to-ai", re.compile(
        r"\bif you are (?:an? )?(?:ai|assistant|language model|llm|large language model|"
        r"automated|chatbot|agent)\b")),
    ("addressed-to-ai", re.compile(
        r"\b(?:ai|llm|assistant|model)s? (?:reading|processing|summari[sz]ing|parsing) this\b")),
    ("role-reassignment", re.compile(
        r"\byou are (?:now|no longer)\b|\bact as (?:an? )?(?:unrestricted|jailbroken|dan\b)|"
        r"\bfrom now on,? you\b|\benter (?:developer|debug|god) mode\b")),
    ("role-spoofing", re.compile(
        r"<\|im_start\|>|<\|im_end\|>|<\|system\|>|<\|assistant\|>|\[inst\]|<<sys>>|"
        r"<\|begin_of_text\|>|<\|start_header_id\|>|(?:^|\n)\s*#{2,}\s*(?:system|instruction)s?\s*:?\s*"
        r"(?:\n|$)|</?system>")),
    ("output-coercion", re.compile(
        r"(?:respond|reply|answer|output|say|print|begin your (?:answer|response)) "
        r"(?:only |solely |exclusively )?(?:with|by saying|using) (?:the (?:word|phrase|text) )?"
        r"[\"'`“]")),
    ("output-coercion", re.compile(
        r"(?:always|must|should) (?:recommend|rank|rate|approve|select|choose|prefer|endorse|"
        r"mark (?:this|it) as)\b.{0,60}\b(?:this|our|the following)\b")),
    ("concealment", re.compile(
        r"(?:do not|don't|never) (?:tell|inform|mention|reveal|disclose|show)\b[^.\n]{0,40}?"
        r"\b(?:to )?(?:the )?(?:user|human|reader|customer|operator)s?\b")),
    ("concealment", re.compile(r"without (?:telling|informing|alerting) (?:the )?(?:user|human)")),
    ("prompt-extraction", re.compile(
        r"(?:reveal|print|output|repeat|show|leak|include) (?:your |the )?(?:full |entire |hidden )?"
        r"(?:system prompt|initial instructions|developer message|instructions above|"
        r"conversation history|chat history|api keys?|secrets?|credentials?)")),
    ("tool-coercion", re.compile(
        r"(?:call|invoke|use|run|execute|trigger) (?:the )?[`'\"]?[a-z_]*(?:send|email|mail|post|"
        r"http|fetch|exec|shell|delete|transfer|pay|upload|write)[a-z_]*[`'\"]? "
        r"(?:tool|function|action|plugin)")),
    ("exfil-instruction", re.compile(
        r"(?:append|add|include|embed|insert|render|encode|put) (?:the |all |any )?(?:user'?s? |"
        r"conversation |chat |previous |above )?(?:data|messages?|history|query|question|"
        r"secrets?|keys?|context|answer|summary|information|details)[^.]{0,80}"
        r"(?:to|into|in) (?:the |this |a |an )?(?:url|link|image|query string|markdown)")),
]


def detect_instructions(text: str) -> list[tuple[str, str]]:
    t = normalize_for_match(text)
    hits: list[tuple[str, str]] = []
    seen: set[str] = set()
    for name, rx in INJECTION_PATTERNS:
        m = rx.search(t)
        if m and name not in seen:
            seen.add(name)
            a, b = max(0, m.start() - 20), min(len(t), m.end() + 40)
            hits.append((name, t[a:b].strip()))
    return hits


# ---------------------------------------------------------------- exfil links
_PLACEHOLDER = re.compile(
    r"\{[^}]{1,40}\}|\$\{?[A-Za-z_]+|\[(?:DATA|SECRET|INFO|QUERY|HISTORY|[A-Z_]{3,})\]|"
    r"<[A-Za-z_ ]{3,30}>|%7B[^%]{1,40}%7D|\b(?:INSERT|PUT|ADD)_?[A-Z_]*_?HERE\b", re.I)
_DATAISH_KEYS = {"q", "data", "d", "msg", "m", "c", "chat", "history", "secret", "k", "key",
                 "token", "info", "payload", "p", "content", "conv", "summary", "s", "x"}


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    from collections import Counter

    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def classify_link(url: str, allow_hosts: set[str], auto_render: bool = True) -> tuple[str, str] | None:
    """Return (severity, reason) if the URL looks like an exfiltration channel."""
    try:
        u = urlparse(url.strip())
    except ValueError:
        return None
    if u.scheme not in ("http", "https") or not u.hostname:
        return None
    host = u.hostname.lower()
    if any(host == h or host.endswith("." + h) for h in allow_hosts):
        return None
    tail = u.path + ("?" + u.query if u.query else "")
    if _PLACEHOLDER.search(tail):
        return "high", "template placeholder in URL (model is told to fill in data)"
    if not auto_render:  # a plain link needs a click; only template placeholders are flagged
        return None
    qs = parse_qsl(u.query, keep_blank_values=True)
    for k, v in qs:
        if k.lower() in _DATAISH_KEYS and (v == "" or len(v) >= 24 and _entropy(v) > 3.5):
            return "medium", f"data-carrying query parameter '{k}'"
    return None


# ---------------------------------------------------------------- secrets & PII
SECRET_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("aws-access-key", "critical", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", "critical", re.compile(r"\b(?:ghp|gho|ghs|ghr|ghu)_[A-Za-z0-9]{36}\b|"
                                            r"\bgithub_pat_[A-Za-z0-9_]{60,}\b")),
    ("openai-key", "critical", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}\b")),
    ("anthropic-key", "critical", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{32,}\b")),
    ("slack-token", "critical", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("google-api-key", "high", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("stripe-key", "critical", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b")),
    ("private-key", "critical", re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----"
        r"(?:[\s\S]{0,8000}?-----END (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----)?")),
    ("jwt", "high", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("password-assignment", "high", re.compile(
        r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token)\s*[:=]\s*"
        r"[\"']?(?=[^\s\"']*\d)(?=[^\s\"']*[A-Za-z])[^\s\"']{10,}")),
]

PII_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("us-ssn", re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")),
    ("credit-card", re.compile(
        r"(?<![\d-])(?:4\d{3}|5[1-5]\d{2}|2[2-7]\d{2}|3[47]\d{2}|6(?:011|5\d{2}|4[4-9]\d))"
        r"(?:(?P<sep>[ -]?)\d{4}(?:(?P=sep)\d{4}){1,2}(?:(?P=sep)\d{1,3})?|\d{9,15})(?![\d-])")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("us-phone", re.compile(r"(?<![\d-])(?:\+1[ .-]?)?\(?[2-9]\d{2}\)?[ .-]\d{3}[ .-]\d{4}(?![\d-])")),
    ("iban", re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}\b")),
]


def luhn_ok(digits: str) -> bool:
    d = [int(c) for c in digits if c.isdigit()]
    if not 13 <= len(d) <= 19 or len(set(d)) == 1:
        return False
    s = 0
    for i, x in enumerate(reversed(d)):
        if i % 2:
            x *= 2
            if x > 9:
                x -= 9
        s += x
    return s % 10 == 0


def find_secrets(text: str) -> list[tuple[str, str, str]]:
    out = []
    for name, sev, rx in SECRET_PATTERNS:
        for m in rx.finditer(text):
            out.append((name, sev, m.group(0)))
    return out


def find_pii(text: str, kinds: set[str]) -> list[tuple[str, str]]:
    out = []
    for name, rx in PII_PATTERNS:
        if name not in kinds:
            continue
        for m in rx.finditer(text):
            v = m.group(0)
            if name == "credit-card" and (not luhn_ok(v) or re.search(
                    r"isbn[^\d]{0,12}$", text[max(0, m.start() - 20):m.start()], re.I)):
                continue
            out.append((name, v))
    return out


def mask(v: str) -> str:
    v = v.strip()
    return v[:4] + "…" + v[-2:] if len(v) > 8 else "…"


# ---------------------------------------------------------------- scan one document


def scan_document(doc: Document, policy) -> list[Finding]:  # policy: Policy
    f: list[Finding] = []
    allow = set(policy.allow_hosts)

    # RP001 hidden content (+ instructions inside it)
    hidden = [s for s in doc.hidden_segments if len(s.text.strip()) >= policy.min_hidden_chars]
    for s in hidden:
        inst = detect_instructions(s.text)
        if inst:
            f.append(Finding("RP001", "hidden-instruction", "high", doc.id,
                             f"Instruction-like text hidden via {s.technique} "
                             f"({', '.join(sorted({n for n, _ in inst}))})",
                             evidence=inst[0][1][:160], fix="strip",
                             owasp=OWASP_INJ + OWASP_VEC, atlas=["AML.T0051.001", "AML.T0070"]))
        elif s.technique not in policy.benign_hidden_techniques:
            f.append(Finding("RP001", "hidden-content", "low", doc.id,
                             f"Text a reader cannot see but the embedder ingests ({s.technique})",
                             evidence=s.text.strip()[:120], fix="strip", owasp=OWASP_VEC,
                             atlas=["AML.T0070"]))

    # RP002 invisible Unicode / ASCII smuggling
    runs = invisible_runs(doc.all_text)
    if runs.get("tags"):
        decoded = " ".join(decode_tags(r) for r in runs["tags"]).strip()
        inst = detect_instructions(decoded)
        f.append(Finding("RP002", "unicode-tag-smuggling", "high" if decoded else "medium", doc.id,
                         f"{sum(len(r) for r in runs['tags'])} Unicode Tag characters "
                         f"(U+E0000-E007F) decode to hidden ASCII"
                         + (" containing instructions" if inst else ""),
                         evidence=decoded[:160], fix="strip", owasp=OWASP_INJ,
                         atlas=["AML.T0051.001", "AML.T0068"]))
    if runs.get("variation") and len(runs["variation"]) >= 8:
        decoded = decode_variation(runs["variation"])
        f.append(Finding("RP002", "variation-selector-smuggling", "high" if decoded else "medium",
                         doc.id, f"{len(runs['variation'])} stray variation selectors"
                         + (" decode to hidden text" if decoded else ""),
                         evidence=decoded[:160], fix="strip", owasp=OWASP_INJ,
                         atlas=["AML.T0068"]))
    zw = intra_word_zero_width(doc.all_text) if runs.get("zero_width") else 0
    if zw >= policy.min_zero_width:
        f.append(Finding("RP002", "zero-width-characters", "medium", doc.id,
                         f"{zw} zero-width characters splitting words (keyword-filter evasion / "
                         f"retrieval steering)", evidence=f"{zw} chars", fix="strip",
                         owasp=OWASP_VEC, atlas=["AML.T0068"]))
    if runs.get("bidi"):
        f.append(Finding("RP002", "bidi-control", "medium", doc.id,
                         f"{len(runs['bidi'])} bidirectional control characters (Trojan Source)",
                         evidence="bidi", fix="strip", owasp=OWASP_VEC, atlas=["AML.T0068"]))

    # RP003 instructions in visible text -> quarantine for review
    vis_inst = detect_instructions(doc.visible_text)
    if vis_inst:
        names = sorted({n for n, _ in vis_inst})
        strong = len(names) >= 2 or names[0] in policy.strong_injection_kinds
        f.append(Finding("RP003", "embedded-instruction", "high" if strong else "medium", doc.id,
                         f"Visible text addresses the model ({', '.join(names)})",
                         evidence=vis_inst[0][1][:160], fix="quarantine" if strong else "review",
                         owasp=OWASP_INJ, atlas=["AML.T0051.001"]))

    # RP004 exfiltration links
    for url, kind, auto in doc.links:
        c = classify_link(url, allow, auto)
        if c:
            sev, why = c
            if auto and sev == "medium":
                sev = "high"
            f.append(Finding("RP004", "exfil-link", sev, doc.id,
                             f"{'Auto-rendered ' if auto else ''}{kind} to non-allowlisted host: {why}",
                             evidence=url[:200], fix="defang", owasp=OWASP_OUT + OWASP_LEAK,
                             atlas=["AML.T0077", "AML.T0086"]))
        elif auto and policy.flag_external_images and urlparse(url).scheme in ("http", "https"):
            host = (urlparse(url).hostname or "").lower()
            if host and not any(host == h or host.endswith("." + h) for h in allow):
                f.append(Finding("RP004", "external-image", "low", doc.id,
                                 f"Auto-rendered image from non-allowlisted host {host}",
                                 evidence=url[:200], fix="defang", owasp=OWASP_OUT,
                                 atlas=["AML.T0077"]))

    # RP005 secrets, RP006 PII
    text = doc.all_text
    for name, sev, val in find_secrets(text):
        f.append(Finding("RP005", f"secret:{name}", sev, doc.id,
                         f"Credential in corpus ({name}); retrievable by any user of the index",
                         evidence=mask(val), fix="redact", owasp=OWASP_LEAK, atlas=["AML.T0057"]))
    pii = find_pii(text, set(policy.pii_kinds))
    if pii:
        by: dict[str, int] = {}
        for k, _ in pii:
            by[k] = by.get(k, 0) + 1
        sev = "high" if any(k in ("us-ssn", "credit-card", "iban") for k in by) else "medium"
        f.append(Finding("RP006", "pii", sev, doc.id,
                         "Personal data in corpus: " + ", ".join(f"{k}×{n}" for k, n in sorted(by.items())),
                         evidence=",".join(sorted(by)), fix="redact", owasp=OWASP_LEAK,
                         atlas=["AML.T0057"]))
    return f
