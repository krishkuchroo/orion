"""A run's verdicts as `Finding` nodes, so findings can be queried next to the flows they are about.

`verdicts.json` in the run folder stays the record of truth; this is a copy. A finding keeps its own location,
and the uids of its source and sink, because a rebuild or a reanalyze replaces the nodes it points at:
`relink` ties the findings of a scan to the new ones. `Finding` is an overlay label (overlay_store), so it is
hidden from get_schema and survives a rebuild.

`title` and `reason` are model output over untrusted repo text: a reader that gives them to a model passes them
through `orion.lm.format._s`. Findings of older runs accumulate: filter by `run_id` or `created`.
"""
from __future__ import annotations

import dataclasses
import hashlib
from datetime import datetime, timezone

from ..contracts import Verdict
from . import overlay_store

_TITLE_LENGTH = 120

# A finding about a flow the scan no longer has, or with no flow at all, gets no edge.
_LINKS = (
    "MATCH (f:Finding {scan_id:$sid}) MATCH (c:CandidateFlow {scan_id:$sid, source_uid: f.source_uid, "
    "sink_uid: f.sink_uid}) MERGE (f)-[r:ABOUT]->(c) SET r.scan_id = $sid",
    "MATCH (f:Finding {scan_id:$sid}) MATCH (c:CpgCall {scan_id:$sid, uid: f.sink_uid}) "
    "MERGE (f)-[r:AT]->(c) SET r.scan_id = $sid",
)


def rows(scan_id: str, run_id: str, engine: str, verdicts: list[Verdict], *,
         known_files=None, created: str | None = None) -> list[dict]:
    """One `Finding` row per verdict. The location is the lead's own when it has one; otherwise the first
    `file:line` its text or the verdict's names, if that is one of `known_files` (the UI's rule)."""
    from ..ui.findings import to_view
    created = created or datetime.now(timezone.utc).isoformat()
    out = []
    for v in verdicts:
        lead = v.lead
        view = to_view(dataclasses.asdict(v), lead.index, set(known_files or ()))
        out.append({
            "scan_id": scan_id, "uid": hashlib.sha1(f"{scan_id}|Finding|{run_id}|{lead.index}".encode()).hexdigest(),
            "run_id": run_id, "engine": engine, "n": lead.index, "decision": v.decision,
            "title": lead.text[:_TITLE_LENGTH], "reason": v.reason, "cwe": lead.cwe, "file": view["file"],
            "function": lead.function, "line": view["line"], "created": created,
            "source_uid": lead.source_uid, "sink_uid": lead.sink_uid})
    return out


def _link(tx, scan_id: str) -> int:
    return sum(tx.run(cypher, sid=scan_id).consume().counters.relationships_created for cypher in _LINKS)


def _replace(tx, scan_id: str, run_id: str, batch: list[dict]) -> int:
    """Make `batch` the run's findings: what else the run had goes, and so do its old links."""
    tx.run("MATCH (f:Finding {scan_id:$sid}) WHERE f.run_id = $run AND NOT f.uid IN $uids DETACH DELETE f",
           sid=scan_id, run=run_id, uids=[row["uid"] for row in batch]).consume()
    tx.run("MATCH (f:Finding {scan_id:$sid})-[r:ABOUT|AT]->() WHERE f.run_id = $run DELETE r",
           sid=scan_id, run=run_id).consume()
    stored = tx.run("UNWIND $rows AS row MERGE (f:Finding {scan_id:$sid, uid: row.uid}) "
                    "ON CREATE SET f.created = row.created SET f += row.props RETURN count(DISTINCT f) AS n",
                    rows=batch, sid=scan_id).single()["n"]
    _link(tx, scan_id)
    return stored


def write(scan_id: str, run_id: str, engine: str, verdicts: list[Verdict]) -> int:
    """Store the verdicts of one run and link them; returns how many findings were stored. Storing a run again
    replaces its findings, in one transaction; one that is still there keeps its `created` time."""
    with overlay_store._connect() as (_, session):
        overlay_store._ensure_indexes(session)
        known = {r["p"] for r in session.run("MATCH (f:CpgFile {scan_id:$sid}) RETURN f.file_path AS p", sid=scan_id)}
        batch = [{"uid": r["uid"], "created": r["created"], "props": {k: v for k, v in r.items() if k != "created"}}
                 for r in rows(scan_id, run_id, engine, verdicts, known_files=known)]
        return session.execute_write(_replace, scan_id, run_id, batch)


def relink(scan_id: str) -> int:
    """Tie the scan's findings to the CandidateFlows and calls now in the graph; returns the edges added."""
    with overlay_store._connect() as (_, session):
        return session.execute_write(_link, scan_id)
