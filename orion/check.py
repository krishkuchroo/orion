"""`orion check`: does the graph of one scan hold together?

Each check looks for things that must not exist and counts them, so 0 is good. A check that could not run is a
failed check. Everything goes through `GraphDB.run_cypher`, so it is read-only, and every query starts from
this scan's own nodes by label and scan_id, which are indexed. Names and paths come from the scanned repo, so
details print them with `!r`: no control character reaches the terminal.
"""
from __future__ import annotations

import hashlib
import json
import sys
from collections import Counter
from dataclasses import asdict, dataclass

from .graph import overlay_store, scans
from .graph.schema import NODE_KEY

NO_OVERLAY = "this scan has no overlay; rebuild it with: orion scan <repo>"
_FAILED_OVERLAY = "this scan's overlay failed to build ({}); rebuild it with: orion scan <repo>"
METRIC = "calls_without_function"
_ALL_ROWS = 10**9       # run_cypher returns only the first 50 rows unless told otherwise


@dataclass
class Check:
    name: str
    ok: bool
    count: int
    detail: str


def _rows(db, scan_id: str, query: str) -> list[dict]:
    out = db.run_cypher(scan_id, query, limit=_ALL_ROWS)
    if "error" in out:
        raise RuntimeError(out["error"])
    return out["rows"]


def _count(db, scan_id: str, query: str) -> int:
    return _rows(db, scan_id, query + " RETURN count(*) AS n")[0]["n"]


# ─────────────────────────────── the checks: each returns (how many are wrong, detail) ───────────────────────
def _steps_resolve(db, scan_id: str) -> tuple[int, str]:
    """The STEP edges of a flow are exactly the calls its `path_uids` lists, in order, and it has one STARTS_AT
    and one ENDS_AT, to its source and its sink."""
    end = "[(f)-[:{}]->(x) | CASE WHEN x:CpgCall AND x.scan_id = $scan_id THEN x.uid END] AS {}"
    flows = _rows(db, scan_id, "MATCH (f:CandidateFlow {scan_id:$scan_id}) "
                               "OPTIONAL MATCH (f)-[s:STEP]->(c:CpgCall {scan_id:$scan_id}) "
                               "WITH f, collect({i: s.i, uid: c.uid}) AS steps "
                               "RETURN f.path_uids AS path_uids, f.source_uid AS source_uid, f.sink_uid AS sink_uid, "
                               f"steps, {end.format('STARTS_AT', 'starts')}, {end.format('ENDS_AT', 'ends')}")
    wrong = 0
    for f in flows:
        want = Counter(enumerate(json.loads(f["path_uids"])))
        have = Counter((s["i"], s["uid"]) for s in f["steps"] if s["uid"] is not None)
        wrong += max((want - have).total(), (have - want).total())
        wrong += (f["starts"] != [f["source_uid"]]) + (f["ends"] != [f["sink_uid"]])
    return wrong, f"steps, starts or ends missing or wrong, in {len(flows)} flows"


def _steps_connected(db, scan_id: str) -> tuple[int, str]:
    return _count(db, scan_id, "MATCH (f:CandidateFlow {scan_id:$scan_id})-[a:STEP]->(x:CpgCall) "
                               "MATCH (f)-[b:STEP]->(y:CpgCall) WHERE b.i = a.i + 1 AND NOT (x)-[:FLOWS_TO]->(y) "
                               "WITH f, a"), "consecutive steps with no FLOWS_TO between them"


def _cross_scan(db, scan_id: str) -> tuple[int, str]:
    found = {label: _count(db, scan_id, f"MATCH (n:`{label}` {{scan_id:$scan_id}})-[r]-(m) "
                                        "WHERE coalesce(m.scan_id, '') <> $scan_id WITH r")
             for label in scans.SCAN_LABELS}
    where = ", ".join(f"{label} {n}" for label, n in found.items() if n)
    return sum(found.values()), "edges to a node outside this scan" + (f": {where}" if where else "")


def _text_targets(db, scan_id: str) -> tuple[int, str]:
    linked = "MATCH (m:CpgMethod {scan_id:$scan_id})-[:HAS_TEXT]->(c)"
    wrong = _count(db, scan_id, linked + " WHERE NOT (c:Chunk AND coalesce(c.scan_id = $scan_id AND c.file = m.file_path "
                                         "AND c.span STARTS WITH m.file_path + ':' + toString(m.line) + '-', false))")
    return wrong, f"HAS_TEXT edges to something else than the function's text, of {_count(db, scan_id, linked)}"


def _params(db, scan_id: str) -> tuple[int, str]:
    orphans = _count(db, scan_id, "MATCH (p:CpgParameter {scan_id:$scan_id}) "
                                  "WHERE NOT EXISTS { (:CpgMethod {scan_id:$scan_id})-[:HAS_PARAM]->(p) }")
    strays = _count(db, scan_id, "MATCH (m:CpgMethod {scan_id:$scan_id})-[:HAS_PARAM]->(p) WHERE NOT p:CpgParameter")
    return orphans + strays, "parameters with no function, or HAS_PARAM edges to something else"


# What each file's counts must say, from the nodes themselves: every column but `file` is a count.
_TRUTH = (
    "MATCH (m:CpgMethod {scan_id:$scan_id}) WHERE NOT coalesce(m.is_external, false) "
    "RETURN m.file_path AS file, count(*) AS n_functions",
    "MATCH (e:EntryPoint {scan_id:$scan_id})-[:ENTERS_AT]->(m:CpgMethod) WHERE NOT coalesce(m.is_external, false) "
    "RETURN m.file_path AS file, count(*) AS n_entry_points, count(CASE e.guarded WHEN 'false' THEN 1 END) AS n_unguarded, "
    "count(CASE e.guarded WHEN 'unknown' THEN 1 END) AS n_guard_unknown",
    "MATCH (c:CpgCall {scan_id:$scan_id}) WHERE c.is_source OR c.sink_match = 'name' "
    "RETURN c.file_path AS file, count(CASE WHEN c.is_source THEN 1 END) AS n_sources, "
    "count(CASE c.sink_match WHEN 'name' THEN 1 END) AS n_sinks",
    "MATCH (f:CandidateFlow {scan_id:$scan_id})-[:ENDS_AT]->(c:CpgCall) RETURN c.file_path AS file, count(*) AS n_flows",
    "MATCH (r:Route {scan_id:$scan_id}) RETURN r.file_path AS file, count(*) AS n_routes, "
    "count(CASE r.guarded WHEN 'false' THEN 1 END) AS n_routes_unguarded, "
    "count(CASE r.guarded WHEN 'unknown' THEN 1 END) AS n_routes_guard_unknown",
)
_SINKS = ("MATCH (c:CpgCall {scan_id:$scan_id}) WHERE c.sink_match = 'name' "
          "RETURN c.file_path AS file, c.sink_category AS category, count(*) AS n")


def _tally(props: dict) -> Counter:
    """A node's counts, its sinks by category included."""
    out = Counter({k: v for k, v in props.items() if k.startswith("n_") and v is not None})
    out.update({f"sinks {k}": n for k, n in json.loads(props.get("sink_counts") or "{}").items()})
    return out


def _roll_up(db, scan_id: str) -> tuple[int, str]:
    """A file's counts match its nodes, and a folder's or the repo's are the sum of what it contains."""
    wrong: list[str] = []

    def compare(where: str, says: Counter, truth: Counter, keys) -> None:
        wrong.extend(f"{where!r} {k} is {says[k]}, not {truth[k]}" for k in sorted(keys) if says[k] != truth[k])

    truth: dict[str, Counter] = {}
    for query in _TRUTH:
        for row in _rows(db, scan_id, query):
            truth.setdefault(row.pop("file"), Counter()).update(row)
    for row in _rows(db, scan_id, _SINKS):
        truth.setdefault(row["file"], Counter())[f"sinks {row['category']}"] += row["n"]
    names = [k for k in overlay_store.OVERLAY_PROPS["CpgFile"] if k.startswith("n_")]
    for row in _rows(db, scan_id, "MATCH (p:CpgFile {scan_id:$scan_id}) RETURN properties(p) AS p"):
        path = row["p"]["file_path"]
        says, holds = _tally(row["p"]), truth.get(path, Counter())
        compare(path, says, holds, {*names, *(k for k in says | holds if k.startswith("sinks "))})
    for label in ("Folder", "Repo"):
        for row in _rows(db, scan_id, f"MATCH (p:{label} {{scan_id:$scan_id}}) OPTIONAL MATCH (p)-[:CONTAINS]->(c) "
                                      "RETURN properties(p) AS p, [x IN collect(c) | properties(x)] AS inside"):
            says, total = _tally(row["p"]), Counter()
            for child in row["inside"]:
                total.update(_tally(child))
            compare(f"{label} {row['p'].get('path', row['p'].get('name'))}", says, total, says | total)
    return len(wrong), "counts that do not add up" + (
        f": {'; '.join(wrong[:3])}; rebuild with: orion scan <repo>" if wrong else "")


def _routes(db, scan_id: str) -> tuple[int, str]:
    values = _count(db, scan_id, "MATCH (r:Route {scan_id:$scan_id}) "
                                 "WHERE NOT coalesce(r.guarded, '') IN ['true', 'false', 'unknown']")
    handlers = _count(db, scan_id, "MATCH (r:Route {scan_id:$scan_id})-[:HANDLED_BY]->(m) "
                                   "WHERE NOT (m:CpgMethod AND coalesce(m.scan_id, '') = $scan_id)")
    return values + handlers, "routes with a bad `guarded` value, or handled by something that is no function"


_CHECKS = (("flow_steps_resolve", _steps_resolve), ("flow_steps_connected", _steps_connected),
           ("no_cross_scan_edges", _cross_scan), ("has_text_targets_exist", _text_targets),
           ("param_edges_resolve", _params), ("counts_roll_up", _roll_up), ("routes_valid", _routes))


def _overlay_present(db, scan_id: str) -> tuple[Check, bool]:
    """(the check, whether there is an overlay to look at). A build that fails clears what it wrote; a partial
    overlay (mismatches, a failed refresh) still has its Repo node, and is worth looking at."""
    try:
        found = _rows(db, scan_id, "MATCH (r:OrionScan {scan_id:$scan_id}) OPTIONAL MATCH (p:Repo {scan_id:$scan_id}) "
                                   "RETURN r.overlay AS overlay, count(p) AS repos")
    except Exception as exc:  # noqa: BLE001 -- not knowing is not the same as "no overlay"
        return Check("overlay_present", False, 1, f"could not run: {exc}"), False
    state = found[0]["overlay"] if found else None
    if state is None:
        return Check("overlay_present", False, 1, NO_OVERLAY), False
    repos = found[0]["repos"]
    if state != overlay_store.COMPLETE and not repos:
        return Check("overlay_present", False, 1, _FAILED_OVERLAY.format(repr(state))), False
    ok = state == overlay_store.COMPLETE and repos == 1
    return Check("overlay_present", ok, int(not ok), f"recorded as {state!r}, with {repos} Repo node(s)"), True


def _metric(db, scan_id: str) -> Check:
    row = _rows(db, scan_id, "MATCH (c:CpgCall {scan_id:$scan_id}) RETURN count(*) AS calls, "
                             "count(CASE WHEN NOT EXISTS { (:CpgMethod)-[:CONTAINS_CALL]->(c) } THEN 1 END) AS n")[0]
    n, calls = row["n"], row["calls"]
    return Check(METRIC, True, n, f"{n} of {calls} calls ({100 * n / calls if calls else 0:.1f}%)")


def run_checks(db, scan_id: str) -> list[Check]:
    """Every check on one scan, then the `calls_without_function` metric, which never fails. A scan with no
    overlay gets only `overlay_present`: the rest would pass on nothing."""
    first, there = _overlay_present(db, scan_id)
    out = [first]
    if not there:
        return out
    for name, fn in _CHECKS:
        try:
            count, detail = fn(db, scan_id)
            out.append(Check(name, count == 0, count, detail))
        except Exception as exc:  # noqa: BLE001 -- a check that cannot run must not look like one that passed
            out.append(Check(name, False, 1, f"could not run: {exc}"))
    try:
        out.append(_metric(db, scan_id))
    except Exception as exc:  # noqa: BLE001 -- a metric, never a failure
        out.append(Check(METRIC, True, 0, f"could not run: {exc}"))
    return out


# ─────────────────────────────── comparing two builds ───────────────────────────────
# Left out because they do not come from the build alone: the text index, findings, runtime observations and the
# scan record.
_BUILT_LABELS = (*NODE_KEY, *(label for label in overlay_store.OVERLAY_LABELS if label != "Finding"))
_NOT_BUILT = ("HAS_TEXT", "ABOUT", "AT", "OBSERVED_CALL")


def _digest(rows: list[dict]) -> str:
    return hashlib.sha1("\n".join(sorted(json.dumps(r, sort_keys=True) for r in rows)).encode()).hexdigest()


def fingerprint(db, scan_id: str) -> dict:
    """What two builds of one commit in one place must share: {"nodes": {label: count}, "relationships":
    {type: count}, "overlay": {name: sha1}, "sha1": one digest over all of it}. "overlay" covers every overlay
    node, property and edge. uids hash the scan_id, so only builds of the same scan_id can be equal."""
    nodes: dict[str, int] = {}
    relationships: Counter = Counter()
    overlay: dict[str, str] = {}
    edges: list[dict] = []
    for label in _BUILT_LABELS:
        this = f"MATCH (n:`{label}` {{scan_id:$scan_id}})"
        nodes[label] = _count(db, scan_id, this)
        for row in _rows(db, scan_id, f"{this}-[r]->() RETURN type(r) AS t, count(*) AS n"):
            if row["t"] not in _NOT_BUILT:
                relationships[row["t"]] += row["n"]
        if label in overlay_store.OVERLAY_LABELS:
            overlay[label] = _digest(_rows(db, scan_id, f"{this} RETURN properties(n) AS p"))
        elif label in overlay_store.OVERLAY_PROPS:
            names = ", ".join(f".`{p}`" for p in (NODE_KEY[label][1], *overlay_store.OVERLAY_PROPS[label]))
            overlay[label] = _digest(_rows(db, scan_id, f"{this} RETURN n {{{names}}} AS p"))
        types = "|".join(t for t in overlay_store.OVERLAY_RELS if t not in _NOT_BUILT)
        edges += _rows(db, scan_id, f"{this}-[r:{types}|FLOWS_TO]->(m) RETURN type(r) AS t, properties(r) AS p, "
                                    "coalesce(n.uid, n.full_name) AS a, coalesce(m.uid, m.full_name) AS b")
    overlay["edges"] = _digest(edges)
    out = {"nodes": nodes, "relationships": dict(sorted(relationships.items())), "overlay": overlay}
    return {**out, "sha1": _digest([out])}


# ─────────────────────────────── the command ───────────────────────────────
def render(checks: list[Check]) -> str:
    if len(checks) == 1:        # there is no overlay to check: say why, not a table
        return checks[0].detail
    return "\n".join(f"{c.name}: {c.detail}" if c.name == METRIC
                     else f"{'ok' if c.ok else 'FAIL':<4}  {c.name:<22}  {c.count:>5}  {c.detail}" for c in checks)


def main(scan_id: str, *, as_json: bool = False, as_fingerprint: bool = False) -> int:
    """`orion check`. Exit code 1 when any check fails."""
    from . import graphdb
    db = graphdb.GraphDB()
    try:
        if as_fingerprint:
            found = fingerprint(db, scan_id)
            if not any(found["nodes"].values()):
                print(f"orion check: no scan {scan_id} in the graph", file=sys.stderr)
                return 1
            print(json.dumps(found, indent=2))
            return 0
        checks = run_checks(db, scan_id)
    finally:
        db.close()
    ok = all(c.ok for c in checks)
    print(json.dumps({"scan_id": scan_id, "ok": ok, "checks": [asdict(c) for c in checks]}, indent=2) if as_json
          else render(checks))
    return 0 if ok else 1
