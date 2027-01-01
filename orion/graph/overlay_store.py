"""Write the security overlay (`overlay.OverlayPlan`) onto a persisted scan, and take it off again.

The overlay is a separate stage after `persist`. It adds properties to nodes that exist, plus its own
labels and relationship types; it never creates, deletes or re-keys a base node or a FLOWS_TO edge. Its
labels are not NODE_KEY labels, so `persist._clear` does not know them: `write` calls `clear` first, which
is also what makes it safe to run again.

A MATCH on a key that is not there writes nothing and says nothing, so every write counts what Neo4j did
and compares it with the plan, like `persist`: a difference is listed in `mismatches`, and raises
`persist.PersistMismatch` in strict mode.

The names below are what `GraphDB.schema()` hides, so `get_schema` reads as if the overlay were not there.
"""
from __future__ import annotations

import json
import logging
from collections import defaultdict
from contextlib import contextmanager
from typing import TYPE_CHECKING

from neo4j import GraphDatabase

from .. import config
from . import persist, scans
from .schema import Batch

if TYPE_CHECKING:
    from .overlay import OverlayPlan

# `Finding` nodes are written by the scan engines, not by a plan; they are cleared and hidden with the rest.
OVERLAY_LABELS: tuple[str, ...] = ("Guard", "Repo", "Folder", "Finding", "Route", "TaintFlow")
OVERLAY_KEYS: dict[str, tuple[str, ...]] = {label: ("scan_id", "uid") for label in OVERLAY_LABELS}
OVERLAY_RELS: tuple[str, ...] = ("HAS_PARAM", "HAS_TEXT", "GUARDS", "STARTS_AT", "ENDS_AT", "STEP", "CONTAINS",
                                 "ABOUT", "AT", "HANDLED_BY", "TAINTS")

_ROLLED_UP = ("n_functions", "n_entry_points", "n_unguarded", "n_guard_unknown", "n_sources", "n_sinks", "n_flows",
              "n_routes", "n_routes_unguarded", "n_routes_guard_unknown", "sink_counts", "summary")
# Every overlay property on a base label, and on a base relationship type. A property missing here would
# show up in get_schema and survive `clear`; tests/test_overlay_store.py compares both with a real plan.
OVERLAY_PROPS: dict[str, tuple[str, ...]] = {
    "CpgMethod": ("line_end", "alias", *_ROLLED_UP),
    "CpgCall": ("is_source", "sink_category", "sink_match", "is_sanitizer", "reads_input"),
    "CpgParameter": ("reads_input", "line"),
    "CpgFile": _ROLLED_UP,
    "EntryPoint": ("http_method", "route", "guarded"),
    "CandidateFlow": ("sanitized", "guarded", "sink_match", "source_kind"),
}
OVERLAY_REL_PROPS: dict[str, tuple[str, ...]] = {"FLOWS_TO": ("provenance",)}

# Overlay relationships that start at a base node. The others start at an overlay node and go with it.
_FLOW_RELS = ("STARTS_AT", "ENDS_AT", "STEP")
_RELS_FROM_BASE = {"CpgMethod": ("HAS_PARAM", "HAS_TEXT"), "CandidateFlow": _FLOW_RELS,
                   "CpgCall": ("TAINTS",), "CpgParameter": ("TAINTS",)}

_log = logging.getLogger(__name__)

COMPLETE = "complete"
MISSING = "missing"


@contextmanager
def _connect():
    """(driver, session) on a driver of our own. Notifications are off: "this label does not exist yet" is
    normal for a first overlay."""
    driver = GraphDatabase.driver(config.NEO4J_URI, auth=config.NEO4J_AUTH, notifications_min_severity="OFF")
    try:
        with driver.session(database=config.NEO4J_DATABASE) as session:
            yield driver, session
    finally:
        driver.close()


def _ensure_indexes(session) -> None:
    for label, keys in OVERLAY_KEYS.items():
        props = ", ".join(f"n.`{k}`" for k in keys)
        session.run(f"CREATE RANGE INDEX `{persist._index_name(label)}` IF NOT EXISTS "
                    f"FOR (n:`{label}`) ON ({props})").consume()
    for label in OVERLAY_KEYS:
        session.run("CALL db.awaitIndex($name, 300)", name=persist._index_name(label)).consume()


# ─────────────────────────────── clear ───────────────────────────────
def _drain(session, cypher: str, scan_id: str) -> int:
    """Run a `... LIMIT $batch ... RETURN count(*) AS n` write until it finds nothing; the total."""
    total = 0
    while n := session.execute_write(
            lambda tx: tx.run(cypher, sid=scan_id, batch=scans.DELETE_BATCH_SIZE).single()["n"]):
        total += n
    return total


def _delete_rels(session, scan_id: str, label: str, rtypes) -> dict[str, int]:
    return {t: _drain(session, f"MATCH (:`{label}` {{scan_id:$sid}})-[r:`{t}`]->() WITH r LIMIT $batch "
                               "DELETE r RETURN count(*) AS n", scan_id) for t in rtypes}


def _remove_props(session, scan_id: str, pattern: str, props) -> int:
    """Remove `props` from every `x` that `pattern` matches."""
    present = " OR ".join(f"x.`{p}` IS NOT NULL" for p in props)
    names = ", ".join(f"x.`{p}`" for p in props)
    return _drain(session, f"MATCH {pattern} WHERE {present} WITH x LIMIT $batch "
                           f"REMOVE {names} RETURN count(*) AS n", scan_id)


def _clear(driver, session, scan_id: str, keep_findings: bool) -> dict:
    labels = [label for label in OVERLAY_LABELS if not (keep_findings and label == "Finding")]
    nodes = scans.delete_scan(driver, scan_id, labels)
    edges: dict[str, int] = {}
    for label, rtypes in _RELS_FROM_BASE.items():
        edges.update(_delete_rels(session, scan_id, label, rtypes))
    props = {label: _remove_props(session, scan_id, f"(x:`{label}` {{scan_id:$sid}})", names)
             for label, names in OVERLAY_PROPS.items()}
    for rtype, names in OVERLAY_REL_PROPS.items():
        props[rtype] = _remove_props(session, scan_id, f"(:CpgCall {{scan_id:$sid}})-[x:`{rtype}`]->()", names)
    return {"nodes": nodes, "edges": edges, "props": props}


def clear(scan_id: str, *, keep_findings: bool = True) -> dict:
    """Take the overlay off one scan, in batches: its nodes, its relationships, and its properties on base
    nodes and FLOWS_TO edges. `Finding` nodes, and what they point at, stay unless `keep_findings` is False.
    Returns how many of each were removed: {"nodes": {...}, "edges": {...}, "props": {...}}."""
    with _connect() as (driver, session):
        return _clear(driver, session, scan_id, keep_findings)


# ─────────────────────────────── write ───────────────────────────────
class _Writer:
    """Runs chunked UNWIND writes and keeps {expected, written} for each kind of item."""

    def __init__(self, session, scan_id: str) -> None:
        self.session, self.scan_id = session, scan_id
        self.counts: dict[str, dict[str, dict[str, int]]] = {"props": {}, "nodes": {}, "edges": {}}

    def _run(self, kind: str, name: str, cypher: str, rows: list[dict], written) -> None:
        """`written(count, counters)` is what one chunk wrote; `count` is the rows that got through."""
        def job(tx, chunk):
            result = tx.run(cypher + " RETURN count(*) AS n", rows=chunk, sid=self.scan_id)
            return written(result.single()["n"], result.consume().counters)

        tally = self.counts[kind].setdefault(name, {"expected": 0, "written": 0})
        for chunk in persist._chunks(rows, config.PERSIST_CHUNK_SIZE):
            tally["expected"] += len(chunk)
            tally["written"] += self.session.execute_write(job, chunk)

    def props(self, label: str, key: str, rows: list[dict]) -> None:
        self._run("props", label, f"UNWIND $rows AS row MATCH (n:`{label}` {{scan_id:$sid, `{key}`: row.key}}) "
                                  "SET n += row.props",
                  [{"key": r[key], "props": {k: v for k, v in r.items() if k != key}} for r in rows],
                  lambda n, _: n)

    def flows_to(self, rows: list[dict]) -> None:
        """Set `provenance` on FLOWS_TO edges. `= null` is never true, so an edge without an argument index
        needs its own test. Two calls can share a uid, and then one row covers several edges: count rows."""
        self._run("props", "FLOWS_TO",
                  "UNWIND $rows AS row MATCH (:CpgCall {scan_id:$sid, uid: row.src})-[r:FLOWS_TO]->"
                  "(:CpgCall {scan_id:$sid, uid: row.dst}) "
                  "WHERE r.arg_index = row.arg_index OR (row.arg_index IS NULL AND r.arg_index IS NULL) "
                  "SET r.provenance = row.provenance WITH DISTINCT row", rows, lambda n, _: n)

    def nodes(self, nodes: list[tuple[str, dict]]) -> None:
        by_label: dict[str, list[dict]] = defaultdict(list)
        for label, props in nodes:
            by_label[label].append(props)
        for label, rows in by_label.items():
            self._run("nodes", label, f"UNWIND $rows AS row CREATE (n:`{label}`) SET n = row", rows,
                      lambda _, counters: counters.nodes_created)

    def edges(self, edges: list[tuple]) -> None:
        """A flow can pass through one call twice, so a STEP is identified by its position `i` as well."""
        groups: dict[tuple, list[dict]] = defaultdict(list)
        for rtype, from_label, fk, to_label, tk, props in edges:
            groups[rtype, from_label, tuple(fk), to_label, tuple(tk)].append({"fk": fk, "tk": tk, "props": props})
        for (rtype, from_label, fkeys, to_label, tkeys), rows in groups.items():
            start = ", ".join(f"`{k}`: row.fk.`{k}`" for k in fkeys)
            end = ", ".join(f"`{k}`: row.tk.`{k}`" for k in tkeys)
            key = " {i: row.props.i}" if rtype == "STEP" else ""
            self._run("edges", rtype,
                      f"UNWIND $rows AS row MATCH (a:`{from_label}` {{{start}}}) MATCH (b:`{to_label}` {{{end}}}) "
                      f"MERGE (a)-[r:`{rtype}`{key}]->(b) SET r += row.props", rows,
                      lambda _, counters: counters.relationships_created)

    def result(self) -> dict:
        """{"counts", "mismatches"}; in strict mode a mismatch raises instead."""
        mismatches = [f"{kind} {name}: expected {t['expected']}, written {t['written']}"
                      for kind, tallies in self.counts.items()
                      for name, t in tallies.items() if t["expected"] != t["written"]]
        if mismatches and config.persist_strict():
            raise persist.PersistMismatch(f"the overlay of {self.scan_id} was not written as planned: "
                                          + "; ".join(mismatches))
        return {"counts": self.counts, "mismatches": mismatches}


def write(plan: OverlayPlan) -> dict:
    """Replace the scan's overlay with `plan`. The base graph must already be persisted. Returns
    {"counts": {"props" | "nodes" | "edges": {name: {"expected", "written"}}}, "mismatches": [...]}.

    HAS_TEXT is not part of a plan, because it needs the text index: run `link_text` afterwards."""
    with _connect() as (driver, session):
        _ensure_indexes(session)
        _clear(driver, session, plan.scan_id, keep_findings=True)
        w = _Writer(session, plan.scan_id)
        w.props("CpgMethod", "full_name", plan.method_props)
        w.props("CpgCall", "uid", plan.call_props)
        w.props("CpgFile", "uid", plan.file_props)
        w.props("EntryPoint", "uid", plan.entry_props)
        w.props("CandidateFlow", "uid", plan.flow_props)
        w.props("CpgParameter", "uid", plan.param_props)
        w.flows_to(plan.flows_to_props)
        w.nodes(plan.nodes)
        w.edges(plan.edges)
        return w.result()


# ─────────────────────────────── text ───────────────────────────────
def _pair_text(methods: list[dict], chunks: list[dict]) -> list[dict]:
    """[{"m": method full_name, "c": chunk id}] for each method whose file and line a chunk starts at. The
    text index stores one chunk per method, so several on one line have as many chunks, all alike: they are
    paired off in order instead of linking every one to every other."""
    at: dict[tuple, list[str]] = defaultdict(list)
    for c in sorted(chunks, key=lambda c: c["id"]):
        # span is "<file>:<first line>-<last line>", and a file name may hold ":" or "-" itself
        first = c["span"].removeprefix(f"{c['file']}:").split("-", 1)[0]
        if first.isdigit():
            at[c["file"], int(first)].append(c["id"])
    seen: dict[tuple, int] = defaultdict(int)
    pairs = []
    for m in sorted(methods, key=lambda m: m["full_name"]):
        where = (m["file"], m["line"])
        if where in at:
            pairs.append({"m": m["full_name"], "c": at[where][seen[where] % len(at[where])]})
            seen[where] += 1
    return pairs


def link_text(scan_id: str, *, mismatches: list[str] | None = None) -> int:
    """Link each function to the Chunk that holds its text: (CpgMethod)-[:HAS_TEXT]->(Chunk). Run it when
    both the graph and the text index are written; it replaces the links of an earlier run. Returns how
    many were created, 0 for a scan that was never indexed. A shortfall is logged and added to `mismatches`."""
    with _connect() as (_, session):
        chunks = [dict(r) for r in session.run(
            "MATCH (c:Chunk {scan_id:$sid}) RETURN elementId(c) AS id, c.file AS file, c.span AS span", sid=scan_id)]
        methods = [dict(r) for r in session.run(
            "MATCH (m:CpgMethod {scan_id:$sid}) RETURN m.full_name AS full_name, m.file_path AS file, "
            "m.line AS line", sid=scan_id)]
        _delete_rels(session, scan_id, "CpgMethod", ["HAS_TEXT"])
        w = _Writer(session, scan_id)
        w._run("edges", "HAS_TEXT",
               "UNWIND $rows AS row MATCH (m:CpgMethod {scan_id:$sid, full_name: row.m}) "
               "MATCH (c:Chunk) WHERE elementId(c) = row.c CREATE (m)-[:HAS_TEXT {scan_id:$sid}]->(c)",
               _pair_text(methods, chunks), lambda _, counters: counters.relationships_created)
        out = w.result()
    for m in out["mismatches"]:
        _log.warning("scan %s: %s", scan_id, m)
        if mismatches is not None:
            mismatches.append(m)
    return out["counts"]["edges"]["HAS_TEXT"]["written"]


# ─────────────────────────────── refresh and status ───────────────────────────────
def refresh_flows(scan_id: str) -> dict:
    """Redo the flow level for the CandidateFlows now in the graph (after `orion reanalyze`), from the call
    roles, routes and entry points the overlay left there. Returns the same shape as `write`.

    Only the flow level: call roles, rolled-up counts (`n_flows` too) and summaries stay as the last full build
    left them, even when the sink hints have changed since."""
    from . import overlay
    with _connect() as (_, session):
        def rows(cypher: str) -> list[dict]:
            return [dict(r) for r in session.run(cypher, sid=scan_id)]

        flows = [{**f, "path_uids": json.loads(f["path_uids"])} for f in rows(
            "MATCH (f:CandidateFlow {scan_id:$sid}) RETURN f.uid AS uid, f.source_uid AS source_uid, "
            "f.sink_uid AS sink_uid, f.path_uids AS path_uids")]
        calls = {c["uid"]: c for c in rows(
            "MATCH (c:CpgCall {scan_id:$sid}) RETURN c.uid AS uid, c.is_source AS is_source, "
            "c.sink_match AS sink_match, c.is_sanitizer AS is_sanitizer")}
        contains = [(r["m"], r["c"]) for r in rows(
            "MATCH (m:CpgMethod {scan_id:$sid})-[:CONTAINS_CALL]->(c:CpgCall) RETURN m.full_name AS m, c.uid AS c")]
        entries = {r["m"]: {"guarded": r["guarded"]} for r in rows(
            "MATCH (e:EntryPoint {scan_id:$sid}) RETURN e.method_full_name AS m, e.guarded AS guarded")}
        handled = [(r["m"], r["guarded"]) for r in rows(
            "MATCH (r:Route {scan_id:$sid})-[:HANDLED_BY]->(m:CpgMethod) RETURN m.full_name AS m, "
            "r.guarded AS guarded")]
        props, edges = overlay.flow_level(flows, calls, overlay.entry_of_calls(contains, entries, handled))
        out = Batch(scan_id)
        for edge in edges:
            out.emit_edge(*edge)        # stamps scan_id, as in build_plan
        _delete_rels(session, scan_id, "CandidateFlow", _FLOW_RELS)
        w = _Writer(session, scan_id)
        w.props("CandidateFlow", "uid", props)
        w.edges(out.edges)
        return w.result()


def error_status(exc: BaseException | str) -> str:
    """The status to record for an overlay that failed: one line, "error: ..."."""
    text = exc if isinstance(exc, str) else f"{type(exc).__name__}: {exc}"
    return "error: " + " ".join(text.split())[:500]


def status(scan_id: str) -> str:
    """"complete", "error: ...", or "missing" for a scan built without an overlay (or before there was one)."""
    record = scans.get_record(scan_id) or {}
    return record.get("overlay") or MISSING


_REDO_FAILED = tuple(f"error: {stage} failed: " for stage in ("refresh_flows", "link_text"))


def can_redo(state: str) -> bool:
    """True when `redo` can work on a scan with this status: the build wrote a whole overlay, and if anything
    has failed since, it was an earlier `redo`. Any other error needs a rebuild."""
    return state == COMPLETE or state.startswith(_REDO_FAILED)


def redo(scan_id: str, stage: str) -> tuple[str, list[str]]:
    """Run one stage again, "refresh_flows" or "link_text", because what it reads has changed. Records and
    returns (the overlay's status, mismatches). A scan `can_redo` refuses is left as it is.

    After a failed redo both stages run: the one that failed is still out of date, whichever was asked for."""
    state = status(scan_id)
    if not can_redo(state):
        return state, []
    mismatches: list[str] = []
    for name in (stage,) if state == COMPLETE else ("refresh_flows", "link_text"):
        try:
            if name == "refresh_flows":
                found = refresh_flows(scan_id)["mismatches"]
            else:
                link_text(scan_id, mismatches=(found := []))
        except Exception as exc:  # noqa: BLE001 -- the scan is good without it; the record says what is not
            state = error_status(f"{name} failed: {type(exc).__name__}: {exc}")
            break
        mismatches += found
        state = error_status(f"{name} failed: {len(found)} mismatches") if found else COMPLETE
        if found:
            break
    scans.set_overlay(scan_id, state)
    return state, mismatches
