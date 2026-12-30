"""Graph view models (Cytoscape elements) from read-only queries over one scan.

Everything drawn is a node or edge that a query returned. `db` is anything with GraphDB's
`run_cypher(scan_id, query, limit=)` -> {"rows": [...]} | {"error": ...}; the real one opens a
read-only session and binds $scan_id. Values inlined into Cypher are either sha1 uids (hard-gated by
regex) or string literals escaped by `_lit`.
"""
from __future__ import annotations

import json
import re

MAX_NODES = 60
_UID = re.compile(r"^[0-9a-f]{40}$")
_CALLS_PER_LOCATION = 6
_CALLERS_PER_METHOD = 8

_CALL_COLS = (
    "c.uid AS uid, c.name AS name, c.code AS code, c.file_path AS file, c.line AS line, "
    "c.method_full_name AS function, c.reachable_from_entry AS reachable")
_CALL_CTX = (
    "OPTIONAL MATCH (m:CpgMethod {scan_id:$scan_id})-[:CONTAINS_CALL]->(c) "
    "OPTIONAL MATCH (e:EntryPoint {scan_id:$scan_id})-[:ENTERS_AT]->(m) "
    f"RETURN {_CALL_COLS}, m.full_name AS method, m.name AS method_name, m.file_path AS method_file, "
    "m.line AS method_line, e.uid AS entry_uid, e.kind AS entry_kind, e.exposure AS entry_exposure")


class GraphError(Exception):
    pass


def _lit(value: str) -> str:
    return "'" + str(value).replace("\\", "\\\\").replace("'", "\\'") + "'"


def _rows(db, scan_id: str, query: str, limit: int) -> list[dict]:
    res = db.run_cypher(scan_id, query, limit=limit)
    if not isinstance(res, dict) or "error" in res:
        raise GraphError(str(res.get("error") if isinstance(res, dict) else res))
    return [r for r in res.get("rows") or [] if isinstance(r, dict)]


def _short(code, n: int = 48) -> str:
    text = " ".join(str(code or "").split())
    return text if len(text) <= n else text[:n - 1] + "…"


class _Builder:
    """Accumulates elements, de-duplicated, and stops adding nodes at MAX_NODES (counting what it
    was asked to draw, so the UI can say "showing N of M")."""

    def __init__(self):
        self.nodes: dict[str, dict] = {}
        self.edges: dict[str, dict] = {}
        self.asked: set[str] = set()

    def node(self, node_id: str, **data) -> bool:
        self.asked.add(node_id)
        if node_id in self.nodes:
            # A later, more specific role wins over a generic one (a caller that is also a location).
            if data.get("role") in ("source", "sink", "hop", "location"):
                self.nodes[node_id]["data"].update(role=data["role"])
            return True
        if len(self.nodes) >= MAX_NODES:
            return False
        self.nodes[node_id] = {"data": {"id": node_id, **data}}
        return True

    def edge(self, source: str, target: str, kind: str) -> None:
        if source in self.nodes and target in self.nodes:
            eid = f"{kind}:{source}>{target}"
            self.edges[eid] = {"data": {"id": eid, "source": source, "target": target, "kind": kind}}

    def call(self, row: dict, role: str) -> bool:
        uid = row.get("uid")
        if not uid:
            return False
        parent = self.method(row)
        data = {"kind": "call", "role": role, "label": _short(row.get("code") or row.get("name")),
                "name": row.get("name"), "code": row.get("code"), "file": row.get("file"),
                "line": row.get("line"), "function": row.get("function"), "reachable": row.get("reachable")}
        if parent:
            data["parent"] = parent
        return self.node(uid, **data)

    def method(self, row: dict) -> str | None:
        """The compound node for the call's containing method, plus its entry point when there is one."""
        full = row.get("method")
        if not full:
            return None
        mid = f"m:{full}"
        if not self.node(mid, kind="method", role="method", label=row.get("method_name") or full,
                         full_name=full, file=row.get("method_file"), line=row.get("method_line")):
            return None
        if row.get("entry_uid"):
            eid = f"e:{row['entry_uid']}"
            if self.node(eid, kind="entry", role="entry", label="entry point",
                         entry_kind=row.get("entry_kind"), exposure=row.get("entry_exposure"),
                         file=row.get("method_file"), line=row.get("method_line")):
                self.edge(eid, mid, "enters")
        return mid

    def out(self, kind: str, **extra) -> dict:
        return {"kind": kind, "nodes": list(self.nodes.values()), "edges": list(self.edges.values()),
                "total": len(self.asked), "shown": len(self.nodes), **extra}


# ---- attack path -----------------------------------------------------------------------------

def attack_path(db, scan_id: str, source_uid: str, sink_uid: str) -> dict:
    """The precomputed source->sink path of one CandidateFlow: its calls in path order, grouped in
    their containing methods, with the entry point that enters a method when the graph has one."""
    for uid in (source_uid, sink_uid):
        if not isinstance(uid, str) or not _UID.match(uid):
            raise GraphError("invalid node id")
    flow = _rows(db, scan_id,
                 f"MATCH (f:CandidateFlow {{scan_id:$scan_id}}) WHERE f.source_uid = '{source_uid}' "
                 f"AND f.sink_uid = '{sink_uid}' RETURN f.path_uids AS path_uids, "
                 f"f.sink_category AS sink_category, f.rank AS rank LIMIT 1", 1)
    b = _Builder()
    if not flow:
        return b.out("attack_path", reason="no candidate flow with these endpoints in this scan")
    raw = flow[0].get("path_uids")
    try:
        uids = json.loads(raw) if isinstance(raw, str) else list(raw or [])
    except ValueError:
        uids = []
    uids = [u for u in uids if isinstance(u, str) and _UID.match(u)]
    extra = {"sink_category": flow[0].get("sink_category"), "rank": flow[0].get("rank")}
    if not uids:
        return b.out("attack_path", reason="this candidate flow records no path", **extra)
    uniq = list(dict.fromkeys(uids))
    rows = _rows(db, scan_id,
                 f"MATCH (c:CpgCall {{scan_id:$scan_id}}) WHERE c.uid IN [{', '.join(_lit(u) for u in uniq)}] "
                 + _CALL_CTX, len(uniq) * 4)
    by_uid: dict[str, dict] = {}
    for r in rows:
        prev = by_uid.get(r.get("uid"))
        if prev is None or (r.get("entry_uid") and not prev.get("entry_uid")):
            by_uid[r.get("uid")] = r
    drawn: list[str] = []
    last = len(uniq) - 1
    for i, uid in enumerate(uniq):
        row = by_uid.get(uid)
        if row is None:
            continue      # in the flow record but not in the graph: reported as `missing`, never drawn
        role = "sink" if i == last else "source" if i == 0 else "hop"
        if b.call(row, role):
            drawn.append(uid)
    for a, c in zip(drawn, drawn[1:]):
        b.edge(a, c, "flow")
    out = b.out("attack_path", **extra)
    out["total"], out["shown"] = len(uniq), len(drawn)
    out["missing"] = len(uniq) - len([u for u in uniq if u in by_uid])
    return out


# ---- code context ----------------------------------------------------------------------------

def context(db, scan_id: str, locations: list[dict]) -> dict:
    """For a finding with no precomputed path: the calls on each location's line, their containing
    methods and entry points, and the call sites that resolve to those methods."""
    b = _Builder()
    located = [l for l in (locations or []) if isinstance(l, dict) and l.get("file") and isinstance(l.get("line"), int)]
    if not located:
        return b.out("context", reason="this finding names no code location that exists in the scan")
    methods: list[str] = []
    for loc in located:
        rows = _rows(db, scan_id,
                     f"MATCH (c:CpgCall {{scan_id:$scan_id}}) WHERE c.file_path = {_lit(loc['file'])} "
                     f"AND c.line = {int(loc['line'])} " + _CALL_CTX, 200)
        # Operators (<operator>.assignment …) are noise next to the real calls on the line.
        rows.sort(key=lambda r: str(r.get("name") or "").startswith("<operator>"))
        kept = 0
        for row in rows:
            if kept >= _CALLS_PER_LOCATION:
                b.asked.add(str(row.get("uid")))
                continue
            if b.call(row, "location"):
                kept += 1
                if row.get("method") and row["method"] not in methods:
                    methods.append(row["method"])
    for full in methods:
        callers = _rows(db, scan_id,
                        f"MATCH (c:CpgCall {{scan_id:$scan_id}})-[:RESOLVES_TO]->(m:CpgMethod {{scan_id:$scan_id}}) "
                        f"WHERE m.full_name = {_lit(full)} RETURN m.full_name AS method, {_CALL_COLS}", 50)
        for i, row in enumerate(callers):
            if i >= _CALLERS_PER_METHOD:
                b.asked.add(str(row.get("uid")))
                continue
            caller = dict(row, method=None)     # the caller's own method is not fetched: no parent box
            if b.call(caller, "caller"):
                b.edge(row["uid"], f"m:{full}", "calls")
    if not b.nodes:
        return b.out("context", reason="the graph has no call on the lines this finding names")
    return b.out("context")


# ---- lists and counts ------------------------------------------------------------------------

def flows(db, scan_id: str, limit: int = 100, offset: int = 0) -> dict:
    limit, offset = max(1, min(int(limit), 300)), max(0, int(offset))
    total = _rows(db, scan_id, "MATCH (f:CandidateFlow {scan_id:$scan_id}) RETURN count(f) AS n", 1)
    rows = _rows(db, scan_id,
                 "MATCH (f:CandidateFlow {scan_id:$scan_id}) RETURN f.rank AS rank, f.sink_category AS sink_category, "
                 f"f.source_uid AS source_uid, f.sink_uid AS sink_uid, f.path_uids AS path_uids "
                 f"ORDER BY f.rank SKIP {offset} LIMIT {limit}", limit)
    uids = sorted({u for r in rows for u in (r.get("source_uid"), r.get("sink_uid"))
                   if isinstance(u, str) and _UID.match(u)})
    detail: dict[str, dict] = {}
    if uids:
        for r in _rows(db, scan_id,
                       f"MATCH (c:CpgCall {{scan_id:$scan_id}}) WHERE c.uid IN [{', '.join(_lit(u) for u in uids)}] "
                       "RETURN c.uid AS uid, c.file_path AS file, c.line AS line, c.code AS code, "
                       "c.method_full_name AS function", len(uids)):
            detail[r.get("uid")] = {k: r.get(k) for k in ("file", "line", "code", "function")}
    out = []
    for r in rows:
        raw = r.get("path_uids")
        try:
            hops = len(json.loads(raw)) if isinstance(raw, str) else len(raw or [])
        except ValueError:
            hops = None
        out.append({"rank": r.get("rank"), "sink_category": r.get("sink_category"),
                    "source_uid": r.get("source_uid"), "sink_uid": r.get("sink_uid"), "hops": hops,
                    "source": detail.get(r.get("source_uid")), "sink": detail.get(r.get("sink_uid"))})
    return {"total": total[0].get("n") if total else None, "flows": out}


_SUMMARY = (("files", "CpgFile"), ("methods", "CpgMethod"), ("calls", "CpgCall"),
            ("entry_points", "EntryPoint"), ("candidate_flows", "CandidateFlow"), ("dependencies", "Dependency"))


def scan_summary(db, scan_id: str) -> dict:
    """Counts straight from the graph. A count that could not be read is None, never 0."""
    out: dict[str, int | None] = {}
    for key, label in _SUMMARY:
        try:
            rows = _rows(db, scan_id, f"MATCH (n:{label} {{scan_id:$scan_id}}) RETURN count(n) AS n", 1)
            out[key] = rows[0].get("n") if rows else None
        except GraphError:
            out[key] = None
    return out


def known_files(db, scan_id: str) -> set[str]:
    """File paths the graph attributes calls to. Some frontends stamp a package name instead of a
    path on a minority of nodes; only values that look like a file (have an extension) are kept."""
    rows = _rows(db, scan_id,
                 "MATCH (c:CpgCall {scan_id:$scan_id}) RETURN DISTINCT c.file_path AS p", 100_000)
    return {r["p"] for r in rows if isinstance(r.get("p"), str) and re.search(r"\.[A-Za-z0-9]{1,5}$", r["p"])}


def node_detail(db, scan_id: str, uid: str) -> dict | None:
    if not isinstance(uid, str) or not _UID.match(uid):
        raise GraphError("invalid node id")
    rows = _rows(db, scan_id, f"MATCH (c:CpgCall {{scan_id:$scan_id}}) WHERE c.uid = '{uid}' " + _CALL_CTX, 4)
    return rows[0] if rows else None
