"""Continuous monitoring: compare each scan with a SQLite baseline.

Per run it reports
* documents added / modified / removed (a *modified* document that was previously clean and now
  has findings is ``tampered`` - the insider / compromised-source case from the OWASP RAG cheat
  sheet),
* findings NEW vs known vs resolved, and *why* a finding is new:
  ``introduced`` (new document), ``tampered`` (document changed), ``newly-detectable`` (unchanged
  document, but the rule pack gained a technique since the last run), ``regressed`` (was
  resolved, is back),
* a rule-pack version change, so newly published attack techniques re-scan the whole corpus.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from datetime import UTC, datetime

from . import RULES_VERSION
from .model import sev_rank
from .scanner import ScanResult

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs(id INTEGER PRIMARY KEY, ts TEXT, root TEXT, rules_version TEXT,
  documents INTEGER, findings INTEGER, new INTEGER, resolved INTEGER, summary TEXT);
CREATE TABLE IF NOT EXISTS documents(id TEXT PRIMARY KEY, sha256 TEXT, first_seen INTEGER,
  last_seen INTEGER, removed INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS findings(fingerprint TEXT PRIMARY KEY, rule TEXT, name TEXT,
  severity TEXT, doc_id TEXT, message TEXT, first_seen INTEGER, last_seen INTEGER,
  status TEXT, reason TEXT);
"""


@dataclass
class MonitorDelta:
    run_id: int
    first_run: bool
    rules_changed: bool
    added: list[str] = field(default_factory=list)
    modified: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    new: list[dict] = field(default_factory=list)
    known: int = 0
    resolved: list[dict] = field(default_factory=list)
    tampered: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return self.__dict__ | {"new_count": len(self.new), "resolved_count": len(self.resolved)}

    def max_new_severity(self) -> str | None:
        return max((f["severity"] for f in self.new), key=sev_rank, default=None)


def record(result: ScanResult, db_path: str, now: str | None = None) -> MonitorDelta:
    con = sqlite3.connect(db_path)
    con.executescript(SCHEMA)
    prev = con.execute("SELECT id, rules_version FROM runs ORDER BY id DESC LIMIT 1").fetchone()
    first = prev is None
    rules_changed = bool(prev and prev[1] != RULES_VERSION)
    ts = now or datetime.now(UTC).isoformat(timespec="seconds")
    cur = con.execute("INSERT INTO runs(ts, root, rules_version, documents) VALUES (?,?,?,?)",
                      (ts, result.root, RULES_VERSION, len(result.docs)))
    run = int(cur.lastrowid or 0)
    delta = MonitorDelta(run, first, rules_changed)

    old_docs = {r[0]: (r[1], r[2]) for r in con.execute(
        "SELECT id, sha256, removed FROM documents")}
    seen = set()
    for d in result.docs:
        seen.add(d.id)
        if d.id not in old_docs or old_docs[d.id][1]:
            if not first:
                delta.added.append(d.id)
            con.execute("INSERT OR REPLACE INTO documents VALUES (?,?,?,?,0)",
                        (d.id, d.sha256, run, run))
        elif old_docs[d.id][0] != d.sha256:
            delta.modified.append(d.id)
            con.execute("UPDATE documents SET sha256=?, last_seen=? WHERE id=?",
                        (d.sha256, run, d.id))
        else:
            con.execute("UPDATE documents SET last_seen=? WHERE id=?", (run, d.id))
    for did, (_, removed) in old_docs.items():
        if did not in seen and not removed:
            delta.removed.append(did)
            con.execute("UPDATE documents SET removed=1 WHERE id=?", (did,))

    old_f = {r[0]: r[1] for r in con.execute("SELECT fingerprint, status FROM findings")}
    prior_flagged = {r[0] for r in con.execute(
        "SELECT DISTINCT doc_id FROM findings WHERE status != 'resolved'")}
    current = set()
    added, modified = set(delta.added), set(delta.modified)
    for f in result.findings:
        fp = f.fingerprint
        current.add(fp)
        if fp in old_f and old_f[fp] != "resolved":
            delta.known += 1
            con.execute("UPDATE findings SET last_seen=? WHERE fingerprint=?", (run, fp))
            continue
        if first:
            reason = "baseline"
        elif fp in old_f:
            reason = "regressed"
        elif f.doc_id in added:
            reason = "introduced"
        elif f.doc_id in modified:
            reason = "tampered" if f.doc_id not in prior_flagged else "changed"
        else:
            reason = "newly-detectable" if rules_changed else "corpus-context"
        if reason == "tampered" and f.doc_id not in delta.tampered:
            delta.tampered.append(f.doc_id)
        con.execute("INSERT OR REPLACE INTO findings VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (fp, f.rule, f.name, f.severity, f.doc_id, f.message,
                     run, run, "open", reason))
        if not first:
            delta.new.append(f.to_dict() | {"reason": reason})
        else:
            delta.known += 1
    for fp, status in old_f.items():
        if fp not in current and status != "resolved":
            row = con.execute("SELECT rule, name, severity, doc_id FROM findings WHERE fingerprint=?",
                              (fp,)).fetchone()
            delta.resolved.append({"fingerprint": fp, "rule": row[0], "name": row[1],
                                   "severity": row[2], "doc_id": row[3]})
            con.execute("UPDATE findings SET status='resolved', last_seen=? WHERE fingerprint=?",
                        (run, fp))
    con.execute("UPDATE runs SET findings=?, new=?, resolved=?, summary=? WHERE id=?",
                (len(result.findings), len(delta.new), len(delta.resolved),
                 json.dumps({"counts": result.counts(), "added": len(delta.added),
                             "modified": len(delta.modified), "removed": len(delta.removed),
                             "tampered": len(delta.tampered)}), run))
    con.commit()
    con.close()
    return delta


def history(db_path: str) -> list[dict]:
    con = sqlite3.connect(db_path)
    rows = con.execute("SELECT id, ts, rules_version, documents, findings, new, resolved, summary "
                       "FROM runs ORDER BY id").fetchall()
    con.close()
    return [{"run": r[0], "ts": r[1], "rules_version": r[2], "documents": r[3], "findings": r[4],
             "new": r[5], "resolved": r[6], **json.loads(r[7] or "{}")} for r in rows]
