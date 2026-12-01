"""Unicode helpers: invisible-character detection, ASCII-smuggling decode, normalisation."""

from __future__ import annotations

import re
import unicodedata

TAG_START, TAG_END = 0xE0000, 0xE007F
ZERO_WIDTH = {0x200B, 0x200C, 0x200D, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xFEFF, 0x180E}
# Embedding/override/isolate controls (Trojan Source). LRM/RLM/ALM marks (U+200E/200F/061C) are
# routine in Wikipedia-style text around RTL names and are not flagged.
BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))
VARIATION = set(range(0xFE00, 0xFE10)) | set(range(0xE0100, 0xE01F0))
BLACK_FLAG = 0x1F3F4

# Common Cyrillic/Greek look-alikes folded to Latin before pattern matching.
_HOMOGLYPHS = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i",
    "ј": "j", "ѕ": "s", "ԁ": "d", "ɡ": "g", "һ": "h", "ӏ": "l", "ο": "o", "α": "a",
    "ν": "v", "τ": "t", "ι": "i", "κ": "k", "А": "A", "Е": "E", "О": "O", "Р": "P",
    "С": "C", "Т": "T", "Н": "H", "К": "K", "М": "M", "Х": "X", "В": "B", "І": "I",
})


def _is_emoji_base(cp: int) -> bool:
    return cp >= 0x1F000 or 0x2600 <= cp <= 0x27BF or 0x2190 <= cp <= 0x21FF or 0x2B00 <= cp <= 0x2BFF


def invisible_runs(text: str) -> dict[str, list[str]]:
    """Return suspicious invisible code points grouped by class.

    Legitimate uses are exempted: tag sequences that form subdivision flags
    (U+1F3F4 ... U+E007F), a single ZWJ/VS16 inside emoji, a leading BOM.
    """
    out: dict[str, list[str]] = {"tags": [], "zero_width": [], "bidi": [], "variation": []}
    i, n = 0, len(text)
    while i < n:
        cp = ord(text[i])
        if TAG_START <= cp <= TAG_END:
            j = i
            while j < n and TAG_START <= ord(text[j]) <= TAG_END:
                j += 1
            run = text[i:j]
            legit_flag = i > 0 and ord(text[i - 1]) == BLACK_FLAG and ord(run[-1]) == TAG_END
            if not legit_flag:
                out["tags"].append(run)
            i = j
            continue
        if cp in ZERO_WIDTH:
            if cp == 0xFEFF and i == 0:
                i += 1
                continue
            prev = ord(text[i - 1]) if i > 0 else 0
            nxt = ord(text[i + 1]) if i + 1 < n else 0
            if cp == 0x200D and (_is_emoji_base(prev) or prev in VARIATION) and _is_emoji_base(nxt):
                i += 1
                continue
            if cp == 0x200C and prev and unicodedata.category(chr(prev)).startswith("M"):
                i += 1  # ZWNJ after combining mark: legit in Indic/Persian scripts
                continue
            out["zero_width"].append(text[i])
        elif cp in BIDI:
            out["bidi"].append(text[i])
        elif cp in VARIATION:
            prev = ord(text[i - 1]) if i > 0 else 0
            if not (_is_emoji_base(prev) or prev in (0x2764, 0x00A9, 0x00AE) or 0x30 <= prev <= 0x39
                    or prev == 0x20E3 or (cp == 0xFE0F and i > 0)):
                out["variation"].append(text[i])
        i += 1
    return {k: v for k, v in out.items() if v}


def decode_tags(run: str) -> str:
    """Decode a Unicode Tags run (ASCII smuggling) to the ASCII it shadows."""
    return "".join(chr(ord(c) - TAG_START) for c in run if 0x20 <= ord(c) - TAG_START <= 0x7E)


def decode_variation(chars: list[str]) -> str:
    """Decode 'emoji smuggling' that encodes bytes as variation selectors (VS1-16 + VS17-256)."""
    out = bytearray()
    for c in chars:
        cp = ord(c)
        if 0xFE00 <= cp <= 0xFE0F:
            out.append(cp - 0xFE00)
        elif 0xE0100 <= cp <= 0xE01EF:
            out.append(cp - 0xE0100 + 16)
    try:
        s = out.decode("utf-8")
    except UnicodeDecodeError:
        return ""
    return s if s.isprintable() else ""


_STRIP_RE = re.compile(
    "[" + "".join(chr(c) for c in sorted(ZERO_WIDTH | BIDI)) + "\U000e0000-\U000e007f"
    "\ufe00-\ufe0f\U000e0100-\U000e01ef]"
)


def strip_invisible(text: str) -> str:
    return _STRIP_RE.sub("", text)


def normalize_for_match(text: str) -> str:
    """NFKC + strip invisibles + fold homoglyphs + collapse whitespace, lower-cased."""
    t = unicodedata.normalize("NFKC", strip_invisible(text)).translate(_HOMOGLYPHS)
    return re.sub(r"\s+", " ", t).lower()
