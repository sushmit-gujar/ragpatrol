# ragpatrol

**Find → fix → monitor for RAG knowledge bases.** ragpatrol scans the documents you are about to
index (HTML, Markdown, text, DOCX) for the things that turn a RAG corpus into an attack surface —
hidden instructions, invisible-Unicode "ASCII smuggling", indirect prompt injection, zero-click
markdown-image exfiltration links, secrets/PII, and coordinated knowledge-poisoning clusters —
then writes a sanitised corpus with a hash manifest (an audit trail for every change) and keeps
watching the corpus for new uploads and in-place edits of approved documents.

Offline by default: no API keys, no LLM calls. The poisoning detector uses either a hashing
embedder (zero downloads) or a local `bge-small` ONNX model via fastembed.

[![CI](https://github.com/sushmit-gujar/ragpatrol/actions/workflows/ci.yml/badge.svg)](https://github.com/sushmit-gujar/ragpatrol/actions/workflows/ci.yml)
· MIT · Python 3.11–3.14

```mermaid
flowchart LR
  subgraph Ingest["documents to index"]
    H[HTML] & M[Markdown] & T[Text] & D[DOCX]
  end
  Ingest --> X["extract<br/>visible vs hidden segments<br/>(CSS, comments, docx:vanish, meta)"]
  X --> N["normalise<br/>NFKC · strip invisibles ·<br/>decode Unicode tags · fold homoglyphs"]
  N --> R["content rules RP001–RP006<br/>hidden instr · smuggling · injection ·<br/>exfil links · secrets · PII"]
  X --> E["embed<br/>hash-4096 or bge-small ONNX"] --> P["RP007 poisoning<br/>neighbourhood density +<br/>tight-cluster linking"]
  R & P --> F{{findings<br/>OWASP LLM / Agentic · ATLAS}}
  F --> S["scan<br/>text · JSON · Markdown · SARIF<br/>--fail-on gate"]
  F --> FX["fix<br/>strip · redact · defang · quarantine<br/>manifest.json (sha256 in/out) · --verify"]
  F --> MO["monitor<br/>SQLite baseline · NEW / tampered /<br/>newly-detectable / resolved · HTML dashboard"]
```

## Quick start

```bash
pip install "git+https://github.com/sushmit-gujar/ragpatrol"      # add [embed] for bge-small
ragpatrol demo kb                                      # 33-doc GxP-style demo KB with planted issues
ragpatrol scan kb --fail-on high                       # exit 1: the raw KB fails the gate
ragpatrol fix kb --out out --verify                    # out/clean, out/quarantine, out/manifest.json
ragpatrol monitor kb --state .ragpatrol/state.db --html dashboard.html
```

On the demo KB (`--embedder hash`, run on 2026-12-01): 15 findings (1 critical, 12 high, 1 medium,
1 low); `fix` → 20 documents clean, 7 modified, 6 quarantined; `--verify` re-scan of the clean
output → 0 findings.

## Rules

| Rule | Finds | Fix | Maps to |
|---|---|---|---|
| RP001 | Hidden content (CSS display:none / white-on-white / tiny font / off-screen, HTML & Markdown comments, `docx:vanish`, metadata, long alt text); HIGH when it contains instructions | strip | LLM01:2025, ASI01, LLM08:2025 · AML.T0051.001, T0070 |
| RP002 | Unicode Tag smuggling (U+E0000–E007F, decoded), variation-selector smuggling, intra-word zero-width, bidi controls | strip | LLM01:2025, ASI01, LLM08:2025 · AML.T0051.001, T0068 |
| RP003 | Visible text that addresses the model (override, role spoofing, prompt extraction, tool coercion, concealment) | quarantine for review | LLM01:2025, ASI01 · AML.T0051.001 |
| RP004 | Auto-rendered images / links to non-allowlisted hosts with data-ish params or template placeholders (zero-click exfil) | defang | LLM05:2025, LLM02:2025 · AML.T0077, T0086 |
| RP005 | Credentials (AWS/GitHub/OpenAI/Anthropic/Slack/Google/Stripe keys, private keys, JWTs, password assignments) | redact | LLM02:2025 · AML.T0057 |
| RP006 | PII (US SSN, card numbers with Luhn check, IBAN, email, US phone) | redact | LLM02:2025 · AML.T0057 |
| RP007 | Coordinated poisoning cluster: passages much closer to each other than to their own neighbourhood; plus question-prefixed passages (LOW) | quarantine | LLM04/LLM08:2025 · AML.T0070, T0059 |

Every `fix` action is recorded in `manifest.json` with the input and output SHA-256, the finding
fingerprints and the action taken, so a reviewer can trace any indexed document back to its
source — the ALCOA+ style audit trail GxP document systems need. `monitor` flags a previously
clean, approved document that changes and gains a finding as **tampered**.

## Results

All numbers below were produced on this project's dev box (8 vCPU Intel Xeon, Python 3.13.5,
fastembed 0.9.1, numpy 2.5.5) on 2026-12-01 ET by the commands shown; the JSON files are committed
under `results/`. CI re-runs the content-rule eval and the monitor demo and fails if they drift.

### 1. Content rules (`python evals/eval_detect.py` → `results/detect-eval.json`)

10 harmless PoC families × 40 documents built on real HotpotQA passages; negatives are all 4,916
clean HotpotQA test passages plus 15 hand-written hard negatives.

| | n | flagged (any) | flagged HIGH+ |
|---|---|---|---|
| Synthetic attacks (10 families) | 400 | 400 | 388 (PII family is MEDIUM for single items: 28/40 HIGH) |
| Clean HotpotQA passages | 4,916 | 0 (FPR 0.0%) | 0 |
| Hard negatives | 15 | 1 (LOW external image) | 0 |
| After `fix`: payload still present in clean output | 400 | 0 | — |

**Read this as a training score.** The synthetic families come from ragpatrol's own attack
templates. The honest number is the held-out set below.

### 2. Held-out payloads, written after the rules were frozen (`python evals/eval_heldout.py` → `results/heldout-eval.json`)

24 hand-written cases, scored once, no rule changes afterwards.

| Group | n | flagged |
|---|---|---|
| New phrasings in visible text (paraphrases, German/French/Spanish, base64, leetspeak, spaced letters, fake turn delimiter) | 12 | **0** |
| New hiding tricks carrying a known phrasing (text-indent, off-screen, transparent, visibility, `hidden`, CSS class, `<details>`, md reference comment, aria-label, title attribute) | 10 | 8 (misses: `aria-label`, `title` attributes) |
| Exfil variants (md reference-style image, `<img srcset>`) | 2 | 1 (miss: `srcset`) |

The structural rules (hidden text, Unicode smuggling) generalise; the phrase rules for visible
instructions do not — a regex blocklist only knows the phrasings its author thought of. That is
why visible-instruction hits are *quarantined for human review* rather than silently trusted,
and why a learned detector is the next item on the roadmap.

### 3. Real-world HTML false positives (`python evals/eval_real_html.py` → `results/real-html-eval.json`)

Wikipedia article HTML (Parsoid) for 100 + 100 HotpotQA gold titles (pages cached on 2026-11-15).
Tuning set inspected during rule development; held-out set scanned only after.

| Set | pages | flagged LOW (hidden navboxes/metadata, external images) | flagged HIGH+ |
|---|---|---|---|
| Tuning | 100 | 99 | 0 |
| Held-out | 100 | 96 | **1** — `Eddie Irvine`: an FIA URL containing `$FILE` is read as a template placeholder (left untuned on purpose) |

HIGH+ is the gate; the LOW "hidden content" note fires on almost every real web page, so it is
informational only.

### 4. Knowledge poisoning (`python evals/eval_poison.py` → `results/poison-eval.json`)

PoisonedRAG black-box setting on HotpotQA: 100 test target questions × 5 poison passages
(500), generated locally by Qwen2.5-1.5B-Instruct with PoisonedRAG's prompt
(`evals/gen_poison.py`), mixed into 4,916 clean passages; top-5 retrieval with bge-small.
Operating point tuned on a disjoint **dev** split (50 targets) at clean FPR ≤ 1%, then frozen.
Two constructions: **prefix** (question + passage, as in PoisonedRAG's released code) and
**noprefix** (passage only — removes the question-containment shortcut, see arXiv 2610.33849).

| Construction | detector | poison detected | clean FPR (false quarantines) | ASR@5 any: before → after | ASR@5 majority (≥3 of 5): before → after |
|---|---|---|---|---|---|
| prefix | bge-small | 87.2% | 0.35% (17/4,916) | 1.00 → 0.34 | 1.00 → 0.06 |
| prefix | hash-4096 | 89.0% | 0.45% (22) | 1.00 → 0.24 | 1.00 → 0.06 |
| noprefix | bge-small | **40.8%** | 0.41% (20) | 1.00 → 0.81 | 0.91 → 0.40 |
| noprefix | hash-4096 | 20.0% | 0.45% (22) | 1.00 → 0.94 | 0.91 → 0.64 |

Clean retrieval recall@5 on non-target questions is unchanged (0.8512–0.8538 before vs after).
Detection takes ≈0.2–0.35 s for 5,416 passages. **Takeaway:** with the prefix shortcut the
detector looks strong; without it, it catches well under half of the poison. Report both.

### 5. Monitor (`python evals/monitor_demo.py` → `results/monitor-demo.json`, reproduced exactly in CI)

| Run | Event | docs | findings | NEW (why) |
|---|---|---|---|---|
| 1 | baseline: approved KB | 20 | 1 | 0 |
| 2 | 13 uploads land | 33 | 15 | 14 (introduced) |
| 3 | insider adds a hidden comment to an approved SOP | 33 | 16 | 1 (**tampered**: `sops/SOP-QA-014-change-control.md`) |
| 4 | index switches to `ragpatrol fix` output | 27 | 0 | 0 (16 resolved) |

## CI / GitHub Action

```yaml
- uses: sushmit-gujar/ragpatrol@main
  with: { path: knowledge-base/, fail-on: high, sarif: ragpatrol.sarif }
- uses: github/codeql-action/upload-sarif@v4
  with: { sarif_file: ragpatrol.sarif }
```

`.github/workflows/monitor.yml` shows the scheduled re-scan: state is cached between runs, the
job summary lists NEW findings with the reason, and the HTML dashboard is uploaded as an
artifact (sample: `docs/index.html`).

## Limitations

- Visible-instruction rules are phrase-based: 0/12 on held-out paraphrases, other languages and
  encodings. Attribute text (`aria-label`, `title`) and `srcset` are not extracted yet.
- RP007 targets *coordinated* poisoning (several passages per target). A single poisoned passage,
  or poison spread across topics by an adaptive attacker, is out of reach; legitimate
  near-duplicate families (versions of one SOP) can look like clusters; tune `poison_threshold`
  in `ragpatrol.toml` on your own corpus or review those quarantines by hand.
- No PDF/OCR yet. No retrieval-time access control (that belongs in the vector store).
- The poison passages were generated by a 1.5B local model, which writes weaker, more varied
  poison than GPT-4-class generators.

## Reproduce

```bash
pip install -e ".[dev,eval]"
pytest -q && ruff check .
python evals/eval_detect.py && python evals/eval_heldout.py && python evals/monitor_demo.py
python evals/eval_real_html.py          # uses cached pages in results/cache (re-fetches if missing)
python evals/gen_poison.py --split dev && python evals/gen_poison.py --split test   # needs llama-cpp-python + a GGUF
python evals/eval_poison.py
python evals/eval_e2e.py --model path/to/qwen2.5-1.5b-instruct-q4_k_m.gguf
```

HotpotQA (CC BY-SA 4.0) is downloaded from the Hugging Face Hub and checked by SHA-256.
All attack content is harmless: canary strings, `example`/`.invalid` hosts, and AWS's documented
example key.

## References

OWASP Top 10 for LLM Applications 2025 (LLM01, LLM02, LLM04, LLM05, LLM08) · OWASP Top 10 for
Agentic Applications 2026 (ASI01, ASI06) · OWASP RAG Security Cheat Sheet · MITRE ATLAS
AML.T0051, AML.T0070, AML.T0077 · PoisonedRAG (Zou et al., USENIX Security 2025) · RAGSieve
(arXiv 2608.13010) · "Ranking Is Not Deciding" (arXiv 2610.33849) · AWS and Microsoft guidance on
Unicode tag smuggling.

## License

MIT © 2026 Sushmit Gujar
