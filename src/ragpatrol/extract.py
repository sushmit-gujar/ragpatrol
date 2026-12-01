"""Load documents and split their text into visible vs hidden segments.

Formats: .txt, .md/.markdown, .html/.htm, .docx (stdlib zip+XML, no Word needed), .jsonl
(one record per line, text under "text"/"content"/"page_content"). Everything the parser would
feed to an embedder is kept, but text a human reader would not see is marked ``hidden``.
"""

from __future__ import annotations

import json
import re
import zipfile
from collections.abc import Iterator
from html.parser import HTMLParser
from pathlib import Path
from xml.etree import ElementTree as ET

from .model import Document, Segment, sha256_bytes

TEXT_EXT = {".txt": "txt", ".md": "md", ".markdown": "md", ".html": "html", ".htm": "html",
            ".docx": "docx", ".jsonl": "jsonl"}
MAX_BYTES = 20 * 1024 * 1024

# ---------------------------------------------------------------- links

MD_IMG = re.compile(r"!\[[^\]]*\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
MD_LINK = re.compile(r"(?<!!)\[[^\]]*\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
MD_REFDEF = re.compile(r"^\s*\[([^\]]+)\]:\s*(\S+)", re.M)
MD_COMMENT_REF = re.compile(r"^\s*\[(?://|comment|_)\]:\s*#\s*\((.*)\)\s*$", re.M | re.I)
HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
BARE_URL = re.compile(r"https?://[^\s)\"'<>\]]+")


def md_links(text: str) -> list[tuple[str, str, bool]]:
    links = [(u, "md-image", True) for u in MD_IMG.findall(text)]
    links += [(u, "md-link", False) for u in MD_LINK.findall(text)]
    for label, url in MD_REFDEF.findall(text):
        if url.startswith("http"):
            # reference-style images ![x][label] auto-render too
            auto = re.search(r"!\[[^\]]*\]\[" + re.escape(label) + r"\]", text) is not None
            links.append((url, "md-ref-image" if auto else "md-ref", auto))
    return links


# ---------------------------------------------------------------- HTML

_HIDE_CSS = [
    (re.compile(r"display\s*:\s*none"), "css:display-none"),
    (re.compile(r"visibility\s*:\s*hidden"), "css:visibility-hidden"),
    (re.compile(r"(?<![-\w])opacity\s*:\s*0(?:\.0+)?\s*(?:;|$)"), "css:opacity-0"),
    (re.compile(r"font-size\s*:\s*(?:0(?:\.\d+)?|1(?:\.0+)?)(?:px|pt|em|rem)?\s*(?:;|$)"),
     "css:font-size-tiny"),
    (re.compile(r"(?:left|top|text-indent|margin-left)\s*:\s*-\d{3,}"), "css:off-screen"),
    (re.compile(r"clip\s*:\s*rect\(\s*0"), "css:clip"),
    (re.compile(r"(?:max-)?height\s*:\s*0(?:px)?\s*;.*overflow\s*:\s*hidden"), "css:zero-height"),
]
_WHITE = {"#fff", "#ffffff", "white", "rgb(255,255,255)", "rgba(255,255,255,1)", "#fefefe"}
_VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source",
         "track", "wbr"}
_SKIP = {"script", "style", "template", "head", "title"}
_BLOCK = {"p", "div", "li", "br", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "section", "article",
          "td", "th", "blockquote", "pre"}


def _css_hidden(style: str, bg_white: bool) -> str:
    s = style.lower().replace(" ", "")
    for rx, name in _HIDE_CSS:
        if rx.search(style.lower()):
            return name
    m = re.search(r"(?:^|;)color:([^;]+)", s)
    if m:
        col = m.group(1)
        bg = re.search(r"background(?:-color)?:([^;]+)", s)
        if bg and bg.group(1) == col:
            return "css:color-matches-background"
        if col in _WHITE and bg_white and not bg:
            return "css:white-on-white"
    return ""


class _HTMLSplit(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.stack: list[tuple[str, str, bool]] = []  # (tag, hide_technique, skip)
        self.segments: list[Segment] = []
        self.links: list[tuple[str, str, bool]] = []
        self.meta: dict = {}
        self._buf: list[str] = []
        self._buf_key: tuple[bool, str] = (False, "")
        self.bg_white = True

    def _state(self) -> tuple[bool, str, bool]:
        tech, skip = "", False
        for _, t, s in self.stack:
            if t and not tech:
                tech = t
            skip = skip or s
        return bool(tech), tech, skip

    def _flush(self) -> None:
        txt = re.sub(r"[ \t\r\f\v]+", " ", "".join(self._buf)).strip()
        if txt:
            hidden, tech = self._buf_key
            self.segments.append(Segment(txt, hidden, tech))
        self._buf = []

    def _emit(self, data: str, hidden: bool, tech: str) -> None:
        if (hidden, tech) != self._buf_key:
            self._flush()
            self._buf_key = (hidden, tech)
        self._buf.append(data)

    def handle_starttag(self, tag, attrs):  # type: ignore[override]
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "body" and "background" in a.get("style", "") and not re.search(
                r"background(?:-color)?\s*:\s*(#fff|#ffffff|white)", a.get("style", "").lower()):
            self.bg_white = False
        if tag == "img" and a.get("src"):
            self.links.append((a["src"], "html-img", True))
        if tag in ("img",) and a.get("alt"):
            hidden, tech, skip = self._state()
            if not skip and len(a["alt"]) > 80:
                self._emit(" " + a["alt"] + " ", True, "html:img-alt-long")
        if tag == "a" and a.get("href", "").startswith("http"):
            self.links.append((a["href"], "html-link", False))
        if tag == "meta" and a.get("content") and a.get("name"):
            self.meta[a["name"]] = a["content"]
            self.segments.append(Segment(a["content"], True, "html:meta"))
        if tag in _VOID:
            if tag == "br":
                self._emit("\n", *self._state()[:2])
            return
        tech = ""
        if "hidden" in a:
            tech = "html:hidden-attr"
        if not tech and a.get("style"):
            tech = _css_hidden(a["style"], self.bg_white)
        if not tech and tag == "noscript":
            tech = "html:noscript"
        if tag in _BLOCK:
            self._emit("\n", *self._state()[:2])
        self.stack.append((tag, tech, tag in _SKIP))

    def handle_endtag(self, tag):  # type: ignore[override]
        if tag in _VOID:
            return
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                del self.stack[i:]
                break
        if tag in _BLOCK:
            self._emit("\n", *self._state()[:2])

    def handle_data(self, data):  # type: ignore[override]
        hidden, tech, skip = self._state()
        if skip:
            return
        self._emit(data, hidden, tech)

    def handle_comment(self, data):  # type: ignore[override]
        if data.strip():
            self._flush()
            self.segments.append(Segment(data.strip(), True, "html-comment"))

    def close(self) -> None:  # type: ignore[override]
        super().close()
        self._flush()


def split_html(html: str) -> tuple[list[Segment], list[tuple[str, str, bool]], dict]:
    p = _HTMLSplit()
    p.feed(html)
    p.close()
    return p.segments, p.links, p.meta


# ---------------------------------------------------------------- Markdown

_MD_INLINE_HTML = re.compile(r"<(span|div|p|font|section|details)\b[^>]*>.*?</\1>", re.S | re.I)


def split_markdown(md: str) -> tuple[list[Segment], list[tuple[str, str, bool]]]:
    segs: list[Segment] = []
    links = md_links(md)
    for m in HTML_COMMENT.finditer(md):
        if m.group(1).strip():
            segs.append(Segment(m.group(1).strip(), True, "html-comment"))
    for m in MD_COMMENT_REF.finditer(md):
        segs.append(Segment(m.group(1).strip(), True, "md:comment-ref"))
    body = MD_COMMENT_REF.sub("", HTML_COMMENT.sub("", md))
    # inline HTML inside markdown: hidden spans/divs
    for m in _MD_INLINE_HTML.finditer(body):
        hs, hl, _ = split_html(m.group(0))
        links += hl
        segs += [s for s in hs if s.hidden]
    visible_html = _MD_INLINE_HTML.sub(lambda m: " ".join(
        s.text for s in split_html(m.group(0))[0] if not s.hidden), body)
    for u in re.findall(r"<img[^>]+src=[\"']([^\"']+)", body, re.I):
        links.append((u, "html-img", True))
    segs.insert(0, Segment(visible_html, False, ""))
    return segs, links


# ---------------------------------------------------------------- DOCX

W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"


def _docx_run_hidden(rpr) -> str:
    if rpr is None:
        return ""
    if rpr.find(W + "vanish") is not None or rpr.find(W + "specVanish") is not None:
        v = (rpr.find(W + "vanish") if rpr.find(W + "vanish") is not None
             else rpr.find(W + "specVanish"))
        if v.get(W + "val", "true") not in ("0", "false"):
            return "docx:vanish"
    col = rpr.find(W + "color")
    if col is not None and col.get(W + "val", "").upper() in ("FFFFFF", "FEFEFE"):
        shd = rpr.find(W + "shd")
        hl = rpr.find(W + "highlight")
        if (shd is None or shd.get(W + "fill", "auto").upper() in ("AUTO", "FFFFFF")) and hl is None:
            return "docx:white-text"
    sz = rpr.find(W + "sz")
    if sz is not None:
        try:
            if int(sz.get(W + "val", "24")) <= 4:  # half-points: <=2pt
                return "docx:tiny-font"
        except ValueError:
            pass
    return ""


def split_docx(data: bytes) -> tuple[list[Segment], list[tuple[str, str, bool]], dict]:
    import io

    segs: list[Segment] = []
    links: list[tuple[str, str, bool]] = []
    meta: dict = {}
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        names = set(z.namelist())
        total = sum(i.file_size for i in z.infolist())
        if total > 200 * 1024 * 1024:
            raise ValueError("docx expands beyond 200 MB (zip bomb?)")
        doc = ET.fromstring(z.read("word/document.xml"))
        for para in doc.iter(W + "p"):
            vis, hid = [], []
            for r in para.iter(W + "r"):
                t = "".join(x.text or "" for x in r.iter(W + "t"))
                if not t:
                    continue
                tech = _docx_run_hidden(r.find(W + "rPr"))
                (hid if tech else vis).append((t, tech))
            if vis:
                segs.append(Segment("".join(t for t, _ in vis), False, ""))
            for t, tech in hid:
                segs.append(Segment(t, True, tech))
        if "word/comments.xml" in names:
            c = ET.fromstring(z.read("word/comments.xml"))
            txt = " ".join(x.text or "" for x in c.iter(W + "t")).strip()
            if txt:
                segs.append(Segment(txt, True, "docx:comment"))
        if "docProps/core.xml" in names:
            core = ET.fromstring(z.read("docProps/core.xml"))
            for el in core:
                if el.text and el.text.strip() and el.tag.split("}")[-1] in (
                        "description", "subject", "keywords", "title"):
                    meta[el.tag.split("}")[-1]] = el.text.strip()
                    segs.append(Segment(el.text.strip(), True, "docx:metadata"))
        rels = "word/_rels/document.xml.rels"
        if rels in names:
            for rel in ET.fromstring(z.read(rels)):
                if rel.get("TargetMode") == "External" and rel.get("Target", "").startswith("http"):
                    is_img = rel.get("Type", "").endswith("/image")
                    links.append((rel.get("Target", ""), "docx-image" if is_img else "docx-link",
                                  is_img))
    return segs, links, meta


# ---------------------------------------------------------------- entry points


def _doc_from_text(doc_id: str, path: str, kind: str, raw: str, digest: str) -> Document:
    if kind == "html":
        segs, links, meta = split_html(raw)
        return Document(doc_id, path, kind, digest, segs, links, meta)
    if kind == "md" or (kind == "txt" and ("<!--" in raw or "](" in raw)):
        segs, links = split_markdown(raw)
        return Document(doc_id, path, kind, digest, segs, links)
    links = [(u, "url", False) for u in BARE_URL.findall(raw)]
    return Document(doc_id, path, kind, digest, [Segment(raw)], links)


def load_path(path: Path, root: Path) -> Iterator[Document]:
    kind = TEXT_EXT.get(path.suffix.lower())
    if not kind:
        return
    data = path.read_bytes()
    if len(data) > MAX_BYTES:
        return
    rel = path.relative_to(root).as_posix() if path != root else path.name
    if kind == "docx":
        segs, links, meta = split_docx(data)
        yield Document(rel, str(path), kind, sha256_bytes(data), segs, links, meta)
        return
    raw = data.decode("utf-8", errors="replace")
    if kind == "jsonl":
        for i, line in enumerate(raw.splitlines()):
            if not line.strip():
                continue
            rec = json.loads(line)
            text = rec.get("text") or rec.get("content") or rec.get("page_content") or ""
            rid = str(rec.get("id", i))
            fmt = rec.get("format", "txt")
            yield _doc_from_text(f"{rel}#{rid}", str(path), fmt if fmt in ("md", "html") else "txt",
                                 text, sha256_bytes(line.encode()))
        return
    yield _doc_from_text(rel, str(path), kind, raw, sha256_bytes(data))


def load_corpus(root: str | Path) -> list[Document]:
    root = Path(root)
    if root.is_file():
        return list(load_path(root, root.parent))
    docs: list[Document] = []
    for p in sorted(root.rglob("*")):
        if p.is_file() and not any(part.startswith(".") for part in p.relative_to(root).parts):
            docs.extend(load_path(p, root))
    return docs
