"""The agent's tools: ready-made questions about one scan, plus read_code and run_cypher.

`call(ctx, name, args)` is the only way in, and it never raises: anything that goes wrong comes back as
{"error": str}. Test for the `error` key, not for its text: a missing overlay, a failed one and a database that is
down all read differently. When the arguments are wrong, "arguments" (the tool's params) and "example" (valid ones) come
with the error. A list comes back as {"rows", "row_count", "truncated"}, where `row_count` is the number
of rows returned. Three rules every ready-made tool keeps:

  - It cannot see another scan: every node pattern in its Cypher carries `{scan_id:$scan_id}`. The database binds
    only that value, so any other goes in as a literal, through `slice._lit` or `int`.
  - A scan without an overlay is an error, never an empty list. `search_code` is the exception: without an overlay
    it still finds text, but cannot name the function. An overlay that is only partly there adds a "warning".
  - Names, paths and code come from the scanned repo and are returned as they are. Whoever shows a result to a
    model passes it through `orion.lm.format` first.

The descriptions and params in REGISTRY are what the model reads, so they say what an answer does not prove.
"""
from __future__ import annotations

import copy
import json
import os
import re
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, get_args

from .. import check, embed
from ..contracts import Decision
from ..graph import overlay_store, pathfind
from ..lm import tools as lm_tools
from ..lm.slice import _lit

_S = "{scan_id:$scan_id}"
_MAX_LIMIT = 1000
_CYPHER_ROWS = 15
_CHILDREN = 30
_NAMES_SHOWN = 10
_TEXT_CHARS = 600
_ERROR_CHARS = 300


@dataclass
class ToolContext:
    db: Any                 # a GraphDB, or anything with its run_cypher
    scan_id: str
    repo_path: str          # "" when the source is not at hand: the two tools that read files then say so
    search: Callable = embed.search


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    params: dict            # {name: {"type", "description", "required", "default"?, "enum"?}}
    fn: Callable[[ToolContext, dict], dict]
    example: dict | None = None     # arguments of one valid call; the prompt and a refused call both show it


class _ToolError(Exception):
    """A failure whose text is written for the model."""


class _BadArgument(_ToolError):
    """The call itself is wrong. The answer then also has the tool's `arguments` and an `example`."""


# ─────────────────────────────── queries ───────────────────────────────
def _query(ctx: ToolContext, cypher: str, limit: int = _MAX_LIMIT) -> tuple[list[dict], bool]:
    """(at most `limit` rows, whether there were more)."""
    out = ctx.db.run_cypher(ctx.scan_id, cypher, limit=limit, timeout=lm_tools.QUERY_TIMEOUT_S, bounded=True)
    if "error" in out:
        if lm_tools._timed_out(out["error"]):
            raise _ToolError(f"the query timed out after {lm_tools.QUERY_TIMEOUT_S} s: use a filter or a lower limit")
        raise RuntimeError(out["error"])
    return out["rows"], bool(out.get("truncated"))


def _listed(rows: list[dict], truncated: bool) -> dict:
    return {"rows": rows, "row_count": len(rows), "truncated": truncated}


def _where(*conditions: str | None) -> str:
    kept = [c for c in conditions if c]
    return f"WHERE {' AND '.join(kept)} " if kept else ""


def _equals(prop: str, value: str | None) -> str | None:
    return None if value is None else f"{prop} = {_lit(value)}"


def _overlay_warning(ctx: ToolContext, needed: bool) -> str | None:
    """What to add to a result when the overlay is only partly there. No overlay at all is an error if it is
    `needed`. `orion check` decides what counts as an overlay, so the two cannot disagree."""
    found, there = check._overlay_present(ctx.db, ctx.scan_id)
    if not there and needed:
        # What the check says of the overlay is short; what the database says when the check cannot run may not be.
        raise _ToolError(_one_line(found.detail, _ERROR_CHARS) if found.detail.startswith("could not run")
                         else found.detail)
    if found.ok or not there:
        return None
    state = _query(ctx, f"MATCH (r:OrionScan {_S}) RETURN r.overlay AS overlay", 1)[0][0]["overlay"]
    if state == overlay_store.COMPLETE:
        return None
    return _one_line(f"this scan's overlay is incomplete ({state}); rebuild it with: orion scan <repo>",
                     4 * _ERROR_CHARS)


# ─────────────────────────────── functions ───────────────────────────────
def _resolve(ctx: ToolContext, name: str) -> dict:
    """The one function `name` means: a full name, or the short name or alias of exactly one of the repo's
    functions."""
    rows, more = _query(ctx, f"MATCH (m:CpgMethod {_S}) WHERE m.full_name = {_lit(name)} "
                             f"OR (({_equals('m.name', name)} OR {_equals('m.alias', name)}) "
                             "AND NOT coalesce(m.is_external, false)) "
                             "RETURN m.full_name AS full_name, m.file_path AS file, m.line AS line, "
                             "m.line_end AS line_end ORDER BY full_name")
    rows = [r for r in rows if r["full_name"] == name] or rows
    if not rows:
        raise _ToolError(f"no function named {name!r} in this scan; find_function searches by part of a name")
    if len(rows) > 1:
        shown = ", ".join(r["full_name"] for r in rows[:_NAMES_SHOWN])
        rest = f" and {len(rows) - _NAMES_SHOWN} more" if len(rows) > _NAMES_SHOWN else ""
        raise _ToolError(f"{name!r} matches {'at least ' if more else ''}{len(rows)} functions; use a full name: "
                         f"{shown}{rest}")
    return rows[0]


def _find_function(ctx: ToolContext, a: dict) -> dict:
    name = _lit(a["name"])
    return _listed(*_query(
        ctx, f"MATCH (m:CpgMethod {_S}) WHERE NOT coalesce(m.is_external, false) "
             f"AND (m.full_name = {name} OR toLower(m.name) CONTAINS toLower({name}) "
             f"OR toLower(m.alias) CONTAINS toLower({name})) "
             f"OPTIONAL MATCH (e:EntryPoint {_S})-[:ENTERS_AT]->(m) "
             f"OPTIONAL MATCH (r:Route {_S})-[:HANDLED_BY]->(m) "
             "WITH m, count(e) + count(r) > 0 AS is_entry "
             "RETURN m.full_name AS function, coalesce(m.alias, m.name) AS name, m.file_path AS file, "
             "m.line AS line, m.line_end AS line_end, is_entry "
             f"ORDER BY CASE WHEN m.full_name = {name} THEN 0 WHEN {name} IN [m.name, m.alias] THEN 1 ELSE 2 END, "
             "file, line, function", a["limit"]))


def _callers(ctx: ToolContext, a: dict) -> dict:
    target = _lit(_resolve(ctx, a["function"])["full_name"])
    return _listed(*_query(
        ctx, f"MATCH (c:CpgCall {_S})-[:RESOLVES_TO]->(m:CpgMethod {_S}) WHERE m.full_name = {target} "
             f"OPTIONAL MATCH (f:CpgMethod {_S})-[:CONTAINS_CALL]->(c) "
             "RETURN DISTINCT c.file_path AS file, c.line AS line, c.code AS code, f.full_name AS in_function "
             "ORDER BY file, line, code, in_function", a["limit"]))


def _callees(ctx: ToolContext, a: dict) -> dict:
    caller = _lit(_resolve(ctx, a["function"])["full_name"])
    return _listed(*_query(
        ctx, f"MATCH (f:CpgMethod {_S})-[:CONTAINS_CALL]->(c:CpgCall {_S}) "
             f"WHERE f.full_name = {caller} OPTIONAL MATCH (c)-[:RESOLVES_TO]->(m:CpgMethod {_S}) "
             # `new Handler()` is a call named <operator>.new that resolves to Handler, so go by the target.
             "WITH c, m WHERE NOT coalesce(m.full_name, c.name) STARTS WITH '<operator' "
             "RETURN DISTINCT coalesce(m.alias, m.name, c.name) AS name, m.full_name AS function, m.file_path AS file, "
             "m.line AS line, m.is_external AS external "
             "ORDER BY coalesce(external, true), name, function", a["limit"]))


def _roots(ctx: ToolContext) -> list[str]:
    """The repo's absolute paths: some Joern frontends give a file's full path instead of a relative one."""
    return sorted({os.path.abspath(ctx.repo_path), os.path.realpath(ctx.repo_path)}) if ctx.repo_path else []


def _source(ctx: ToolContext, file: str, start: int, end: int) -> dict:
    if not ctx.repo_path:
        raise _ToolError("the source is not available: no repo path was given")
    return lm_tools.read_code(ctx.repo_path, file, start, end)


def _read_function(ctx: ToolContext, a: dict) -> dict:
    m = _resolve(ctx, a["function"])
    file, start = m["file"], m["line"]
    if file is None or start is None:
        raise _ToolError(f"{m['full_name']!r} has no source in this repo (a library function)")
    for root in _roots(ctx):
        file = file.removeprefix(root + "/")
    # Without an end line there is no knowing where it stops: show a window, and say that it is cut.
    end = m["line_end"] or start + embed.METHOD_LINE_WINDOW - 1
    out = _source(ctx, file, start, end)
    if "error" not in out and out["end"] < out["start"]:
        raise _ToolError(f"{file} has no line {start}: the source has changed since the scan")
    return out if "error" in out else {
        **out, "truncated": m["line_end"] is None or end - start >= lm_tools.MAX_WINDOW}


# ─────────────────────────────── entry points, sinks and flows ───────────────────────────────
_ENTRY_FIELDS = ("{0}.route AS route, {0}.http_method AS http_method, {0}.guarded AS guarded, guards "
                 "ORDER BY file, line, uid")


def _guard_names(target: str, label: str) -> str:
    """The guards on `target`, in the order they are written; `target` and `m` stay in scope."""
    return (f"OPTIONAL MATCH (g:Guard {_S})-[:GUARDS]->({target}:{label} {_S}) "
            f"WITH {target}, m, g ORDER BY g.file_path, g.line, g.name "
            f"WITH {target}, m, collect(DISTINCT g.name) AS guards ")


def _routes(ctx: ToolContext, limit: int, *, guarded: str | None = None, function: str | None = None):
    """One row per Route, with a null `function` when its handler is not known."""
    return _query(ctx, f"MATCH (r:Route {_S}) OPTIONAL MATCH (r)-[:HANDLED_BY]->(m:CpgMethod {_S}) "
                       f"WITH r, m {_where(_equals('r.guarded', guarded), _equals('m.full_name', function))}"
                       + _guard_names("r", "Route")
                       + "RETURN 'route' AS kind, r.uid AS uid, m.full_name AS function, r.file_path AS file, "
                       "r.line AS line, " + _ENTRY_FIELDS.format("r"), limit)


def _entries(ctx: ToolContext, limit: int, *, guarded: str | None = None, function: str | None = None):
    """One row per EntryPoint that no Route is handled by."""
    return _query(ctx, f"MATCH (e:EntryPoint {_S})-[:ENTERS_AT]->(m:CpgMethod {_S}) "
                       + _where(f"NOT (:Route {_S})-[:HANDLED_BY]->(m)", _equals("e.guarded", guarded),
                                _equals("m.full_name", function))
                       + _guard_names("e", "EntryPoint")
                       + "RETURN 'entry' AS kind, e.uid AS uid, m.full_name AS function, m.file_path AS file, "
                       "m.line AS line, " + _ENTRY_FIELDS.format("e"), limit)


def _entry_points(ctx: ToolContext, a: dict) -> dict:
    guarded = None if a["guarded"] == "any" else a["guarded"]
    rows: list[dict] = []
    truncated = False
    for kind, read in (("route", _routes), ("entry", _entries)):
        if a["kind"] in ("any", kind):
            found, more = read(ctx, a["limit"], guarded=guarded)
            rows += found
            truncated |= more
    return _listed(rows[:a["limit"]], truncated or len(rows) > a["limit"])


# The build's own severities, so the most dangerous kinds are not cut off behind the log calls.
_SEVERITY = ("CASE c.sink_category " + " ".join(f"WHEN {_lit(k)} THEN {n}" for k, n in pathfind._SINK_SEVERITY.items())
             + f" ELSE {pathfind._DEFAULT_SEVERITY} END")


def _sinks(ctx: ToolContext, a: dict) -> dict:
    match = "c.sink_match IS NOT NULL" if a["match"] == "any" else _equals("c.sink_match", a["match"])
    return _listed(*_query(
        ctx, f"MATCH (c:CpgCall {_S}) {_where(match, _equals('c.sink_category', a['category']))}"
             "RETURN c.uid AS uid, c.sink_category AS category, c.sink_match AS match, c.file_path AS file, "
             "c.line AS line, c.code AS code, coalesce(c.reachable_from_entry, false) AS reachable "
             f"ORDER BY {_SEVERITY} DESC, reachable DESC, file, line, c.column, uid", a["limit"]))


def _flow_label(ctx: ToolContext) -> str:
    """The flow layer this scan's flow tools read: TaintFlow when the build wrote the taint layer (it marks the
    Repo node), else CandidateFlow. One scan never mixes the two, so a flow_id means one thing."""
    rows, _ = _query(ctx, f"MATCH (r:Repo {_S}) RETURN coalesce(r.taint_layer, false) AS taint", 1)
    return "TaintFlow" if rows and rows[0]["taint"] else "CandidateFlow"


def _flow_rows(ctx: ToolContext, limit: int, *conditions: str | None) -> tuple[list[dict], bool]:
    # A TaintFlow starts at a call or at a parameter, and keeps where on itself; a CandidateFlow starts at a call.
    rows, more = _query(
        ctx, f"MATCH (f:{_flow_label(ctx)} {_S}) {_where(*conditions)}"
             f"OPTIONAL MATCH (f)-[:STARTS_AT]->(a:CpgCall {_S}) OPTIONAL MATCH (f)-[:ENDS_AT]->(z:CpgCall {_S}) "
             "RETURN f.rank AS rank, f.sink_category AS category, f.source_kind AS source_kind, "
             "f.sanitized AS sanitized, f.guarded AS guarded, f.sink_match AS sink_match, "
             "f.source_uid AS source_uid, f.sink_uid AS sink_uid, "
             "coalesce(f.source_file, a.file_path) AS source_file, coalesce(f.source_line, a.line) AS source_line, "
             "f.source_name AS source_code, "
             "z.file_path AS sink_file, z.line AS sink_line, z.code AS sink_code ORDER BY rank", limit)
    same = ("rank", "category", "source_kind", "sanitized", "guarded", "sink_match", "source_uid", "sink_uid")
    return [{"flow_id": f"F{r['rank']}", **{k: r[k] for k in same},
             "source": {"file": r["source_file"], "line": r["source_line"],
                        **({"code": r["source_code"]} if r.get("source_code") is not None else {})},
             "sink": {"file": r["sink_file"], "line": r["sink_line"], "code": r["sink_code"]}} for r in rows], more


def _flows(ctx: ToolContext, a: dict) -> dict:
    sanitized = None if a["sanitized"] is None else f"f.sanitized = {str(a['sanitized']).lower()}"
    guarded = None if a["guarded"] == "any" else a["guarded"]
    return _listed(*_flow_rows(ctx, a["limit"], _equals("f.sink_category", a["category"]), sanitized,
                               _equals("f.guarded", guarded)))


def _role(step: dict, last: int) -> str:
    """The ends come first: a flow of one step is its own source, and that step is the sink. A source that also
    cleans its value is a "source" here, and shows only in the flow's `sanitized`."""
    if step["i"] == last:
        return "sink"
    if step["i"] == 0:
        return "source"
    return "sanitizer" if step["is_sanitizer"] else "step"


def _flow(ctx: ToolContext, a: dict) -> dict:
    flow_id = a["flow_id"]
    if not re.fullmatch(r"F[0-9]{1,9}", flow_id):
        raise _BadArgument(f"flow_id must look like F0, not {flow_id!r}; the flows tool lists them")
    rank = f"f.rank = {int(flow_id[1:])}"
    rows, _ = _flow_rows(ctx, 1, rank)
    if not rows:
        span = _query(ctx, f"MATCH (f:{_flow_label(ctx)} {_S}) RETURN min(f.rank) AS low, max(f.rank) AS high")[0]
        if not span or span[0]["low"] is None:
            raise _ToolError(f"no flow {flow_id}: this scan has no flows")
        raise _ToolError(f"no flow {flow_id}: this scan has F{span[0]['low']} to F{span[0]['high']}")
    steps, _ = _query(
        ctx, f"MATCH (f:{_flow_label(ctx)} {_S})-[s:STEP]->(c:CpgCall {_S}) WHERE {rank} "
             f"OPTIONAL MATCH (m:CpgMethod {_S})-[:CONTAINS_CALL]->(c) "
             "WITH s, c, min(m.full_name) AS function "
             "RETURN s.i AS i, c.uid AS uid, c.file_path AS file, function, c.line AS line, c.code AS code, "
             "coalesce(c.is_sanitizer, false) AS is_sanitizer ORDER BY i")
    if not steps:
        raise _ToolError(f"the steps of {flow_id} are missing; rebuild the scan with: orion scan <repo>")
    last, function = steps[-1]["i"], steps[0]["function"]
    # A flow that starts at a parameter: the parameter is the source (it is in `source`), its function is where
    # the flow starts, and step 0 is only the first call that takes the value.
    from_param = rows[0]["source_kind"] == "param"
    if from_param:
        home, _ = _query(ctx, f"MATCH (f:{_flow_label(ctx)} {_S}) WHERE {rank} RETURN f.source_function AS function", 1)
        function = home[0]["function"] if home and home[0]["function"] is not None else function
    # A TaintFlow knows the lines the value was on before each step (assignments and expressions, which are
    # not calls and so not steps). A CandidateFlow has none.
    kept, _ = _query(ctx, f"MATCH (f:{_flow_label(ctx)} {_S}) WHERE {rank} RETURN f.path_lines AS lines", 1)
    try:
        via = json.loads(kept[0]["lines"]) if kept and isinstance(kept[0].get("lines"), str) else []
    except ValueError:
        via = []
    entry: list[dict] = []
    if function is not None:
        entry = (_routes(ctx, _MAX_LIMIT, function=function)[0]
                 or _entries(ctx, _MAX_LIMIT, function=function)[0])

    def role(step: dict) -> str:
        found = _role(step, last)
        if from_param and found == "source":
            return "sanitizer" if step["is_sanitizer"] else "step"
        return found

    return {**rows[0],
            "steps": [{"i": s["i"], "uid": s["uid"], "role": role(s), "file": s["file"],
                       "function": s["function"], "line": s["line"], "code": s["code"],
                       **({"via_lines": via[n]} if n < len(via) and via[n] else {})}
                      for n, s in enumerate(steps)],
            "entry": entry, "guards": sorted({g for e in entry for g in e["guards"]})}


def _findings(ctx: ToolContext, a: dict) -> dict:
    return _listed(*_query(
        ctx, f"MATCH (f:Finding {_S}) {_where(_equals('f.decision', a['decision']))}"
             "RETURN f.n AS n, f.decision AS decision, f.title AS title, f.file AS file, f.line AS line, "
             "f.cwe AS cwe, f.engine AS engine, f.run_id AS run_id ORDER BY f.created DESC, run_id, n", a["limit"]))


# ─────────────────────────────── overview ───────────────────────────────
def _counts(props: dict) -> dict:
    return {**{k: v for k, v in sorted(props.items()) if k.startswith("n_")},
            "sink_counts": json.loads(props.get("sink_counts") or "{}")}


def _inside(ctx: ToolContext, given: str) -> str:
    """`given` relative to the repo, "" for the repo itself. The repo's own absolute path is fine."""
    path = given.strip()
    for root in _roots(ctx):
        if path == root or path.startswith(root + "/"):
            path = path[len(root):]
            break
    path = os.path.normpath(path.lstrip("/") or ".")
    if path == ".." or path.startswith("../"):
        raise _ToolError(f"{given!r} is outside the repo")
    return "" if path == "." else path


def _overview(ctx: ToolContext, a: dict) -> dict:
    path = _inside(ctx, a["path"])
    absolute = [f"{root}/{path}" for root in _roots(ctx)]
    looks = [("repo", f"MATCH (p:Repo {_S}) RETURN '' AS path, properties(p) AS props")] if not path else [
        ("folder", f"MATCH (p:Folder {_S}) WHERE p.path = {_lit(path)} RETURN p.path AS path, properties(p) AS props"),
        ("file", f"MATCH (p:CpgFile {_S}) "
                 f"WHERE p.file_path IN [{', '.join(map(_lit, (path, a['path'], *absolute)))}] "
                 "RETURN p.file_path AS path, properties(p) AS props")]
    for kind, cypher in looks:
        rows, _ = _query(ctx, cypher, 1)
        if rows:
            break
    else:
        raise _ToolError(f"no file or folder {a['path']!r} in this scan; overview without a path lists the top level")
    node = rows[0]

    under = None
    if kind == "file":
        under = f"f.file IN [{', '.join(map(_lit, sorted({node['path'], path, *absolute})))}]"
    elif kind == "folder":
        under = "(" + " OR ".join(f"f.file STARTS WITH {_lit(p + '/')}" for p in (path, *absolute)) + ")"
    findings = _query(ctx, f"MATCH (f:Finding {_S}) {_where(under)}RETURN count(f) AS findings")[0]

    children: list[dict] = []
    if kind != "file":
        # Files at the top of the repo hang off a Folder whose path is "": they are the repo's own children.
        parent = f"(p:Repo {_S})" if kind == "repo" else f"(p:Folder {_S})"
        inside = "c.path <> ''" if kind == "repo" else f"p.path = {_lit(path)}"
        children += _query(ctx, f"MATCH {parent}-[:CONTAINS]->(c:Folder {_S}) WHERE {inside} "
                                "RETURN c.path AS path, 'folder' AS kind, c.summary AS summary ORDER BY path",
                           _CHILDREN + 1)[0]
        children += _query(ctx, f"MATCH (p:Folder {_S})-[:CONTAINS]->(c:CpgFile {_S}) WHERE p.path = {_lit(path)} "
                                "RETURN c.file_path AS path, 'file' AS kind, c.summary AS summary ORDER BY path",
                           _CHILDREN + 1)[0]
        children.sort(key=lambda c: c["path"])
    return {"path": node["path"], "kind": kind, "summary": node["props"].get("summary"),
            "counts": _counts(node["props"]), "findings": findings[0]["findings"] if findings else 0,
            "children": children[:_CHILDREN], "truncated": len(children) > _CHILDREN}


# ─────────────────────────────── text ───────────────────────────────
def _search_code(ctx: ToolContext, a: dict) -> dict:
    hits = ctx.search(a["text"], ctx.scan_id, a["k"] + 1)       # one more than asked, to know if there are more
    if not hits:
        chunks = _query(ctx, f"MATCH (c:Chunk {_S}) RETURN count(c) AS chunks")[0]
        if not chunks or not chunks[0]["chunks"]:
            raise _ToolError("this scan has no text index; rebuild it with: orion scan <repo>")
    shown = hits[:a["k"]]
    functions: dict[str, list[str]] = defaultdict(list)
    if shown:
        spans = ", ".join(_lit(s) for s in sorted({h["span"] for h in shown}))
        for r in _query(ctx, f"MATCH (m:CpgMethod {_S})-[:HAS_TEXT]->(c:Chunk {_S}) WHERE c.span IN [{spans}] "
                             "RETURN DISTINCT c.span AS span, m.full_name AS function ORDER BY span, function")[0]:
            functions[r["span"]].append(r["function"])
    rows, seen = [], defaultdict(int)
    for h in shown:
        # Functions that start on one line have a chunk each, all alike: hand them out in turn.
        names, nth = functions[h["span"]], seen[h["span"]]
        seen[h["span"]] += 1
        start, end = h["span"].rsplit(":", 1)[1].split("-")
        rows.append({"file": h["file"], "start": int(start), "end": int(end),
                     "function": names[nth % len(names)] if names else None, "score": h["score"],
                     "text": h["text"][:_TEXT_CHARS]})
    return _listed(rows, len(hits) > a["k"])


def _read_code(ctx: ToolContext, a: dict) -> dict:
    return _source(ctx, a["file"], a["start"], a["end"])


def _run_cypher(ctx: ToolContext, a: dict) -> dict:
    out = lm_tools.run_cypher(ctx.db, ctx.scan_id, a["query"], limit=_CYPHER_ROWS)
    return out if "error" in out else {**out, "truncated": bool(out.get("truncated"))}


# ─────────────────────────────── the registry ───────────────────────────────
_REQUIRED = object()


def _param(kind: str, description: str, default: Any = _REQUIRED, enum: tuple[str, ...] = ()) -> dict:
    out = {"type": kind, "description": description, "required": default is _REQUIRED}
    if default is not _REQUIRED:
        out["default"] = default
    if enum:
        out["enum"] = list(enum)
    return out


def _limit(default: int) -> dict:
    return _param("integer", f"most rows to return, 1 to {_MAX_LIMIT}", default)


_FUNCTION = _param("string", "full name, or a short name that only one function has")
_CATEGORY = _param("string", "kind of sink", None, tuple(sorted(pathfind._SINK_SEVERITY)))
_GUARDED = _param("string", "keep only this guard state", "any", ("any", "true", "false", "unknown"))
_GUARDED_MEANS = ('guarded "false" means no known guard where the route is registered, not proof that there is none; '
                  '"unknown" means Orion could not tell.')

REGISTRY: dict[str, ToolSpec] = {spec.name: spec for spec in (
    ToolSpec("overview", "Summary and counts for the repo, a folder or a file, and what is directly inside it "
                         f"({_CHILDREN} at most; truncated says if there is more). "
                         "findings counts every stored verdict of every run, rejected ones too.",
             {"path": _param("string", "folder or file; empty for the whole repo", "")}, _overview,
             {"path": "src"}),
    ToolSpec("find_function", "Find the repo's functions by name or part of a name, also the name of the property a "
                              "function is assigned to. Any other function without a name is called <lambda>N: find "
                              "those with search_code.",
             {"name": _param("string", "function name, or part of it"), "limit": _limit(10)}, _find_function,
             {"name": "login"}),
    ToolSpec("callers", "The calls to a function that the graph could resolve. An empty list does not prove that "
                        "nobody calls it: callbacks and calls through an object, such as dao.save(), often do not "
                        "resolve.",
             {"function": _FUNCTION, "limit": _limit(15)}, _callers,
             {"function": "saveUser"}),
    ToolSpec("callees", "The functions a function calls, the repo's own first; operators are left out. file and line "
                        "are where the called function is defined. function and external are null when the graph "
                        "does not know what is called.",
             {"function": _FUNCTION, "limit": _limit(15)}, _callees,
             {"function": "saveUser"}),
    ToolSpec("entry_points", "Where outside input can come in: every registered route, then the other entry functions. "
                             + _GUARDED_MEANS + " function is null when the route's handler is not known.",
             {"guarded": _GUARDED,
              "kind": _param("string", "route, or entry for functions with no known route", "any",
                             ("any", "route", "entry")),
              "limit": _limit(30)}, _entry_points,
             {"kind": "route"}),
    ToolSpec("sinks", "Dangerous calls, the most severe kinds first. match name: the call itself is a known sink. "
                      "match text: a sink's name only appears in the code, so it is often wrong. reachable false is "
                      "a hint, not proof.",
             {"category": _CATEGORY,
              "match": _param("string", "how the sink was recognised", "name", ("name", "text", "any")),
              "limit": _limit(30)}, _sinks,
             {"category": "sql"}),
    ToolSpec("flows", "Candidate paths from input to a sink, best first. They are candidates, not findings. sanitized "
                      "false means no known sanitizer on the path, not that it was checked. " + _GUARDED_MEANS,
             {"category": _CATEGORY,
              "sanitized": _param("boolean", "keep only flows with, or without, a known sanitizer", None),
              "guarded": _GUARDED, "limit": _limit(20)}, _flows,
             {"category": "sql", "sanitized": False}),
    ToolSpec("flow", "One flow step by step, with the routes or entry point it starts in and their guards. sanitized "
                     "false means no known sanitizer on the path, not that it was checked. " + _GUARDED_MEANS,
             {"flow_id": _param("string", "a flow_id from flows, such as F0")}, _flow,
             {"flow_id": "F3"}),
    ToolSpec("findings", "Stored verdicts on this scan, newest run first.",
             {"decision": _param("string", "keep only this verdict", None, get_args(Decision)), "limit": _limit(20)},
             _findings,
             {"decision": "CONFIRM"}),
    ToolSpec("search_code", "Find code by meaning. Text is cut at 600 characters.",
             {"text": _param("string", "what the code does, in words"),
              "k": _param("integer", f"how many results, 1 to {_MAX_LIMIT}", 5)}, _search_code,
             {"text": "compares a password"}),
    ToolSpec("read_function", f"The source of one function, {lm_tools.MAX_WINDOW} lines at most.",
             {"function": _FUNCTION}, _read_function,
             {"function": "saveUser"}),
    ToolSpec("read_code", f"Lines of one file, {lm_tools.MAX_WINDOW} at most.",
             {"file": _param("string", "path inside the repo"), "start": _param("integer", "first line, from 1"),
              "end": _param("integer", "last line")}, _read_code,
             {"file": "src/db.js", "start": 10, "end": 40}),
    ToolSpec("run_cypher", f"Your own read-only Cypher, {_CYPHER_ROWS} rows at most. Every node with a label needs "
                           f"{_S}.",
             {"query": _param("string", "one MATCH ... RETURN query")}, _run_cypher,
             {"query": f"MATCH (r:Route {_S}) RETURN r.route, r.file_path, r.line"}),
)}
ALL: tuple[str, ...] = tuple(REGISTRY)

_RAW = ("read_code", "run_cypher")      # these do not look at the overlay
_CLAMPED = ("limit", "k")


# ─────────────────────────────── calling a tool ───────────────────────────────
def _convert(name: str, p: dict, value: Any) -> Any:
    """`value` as the parameter's type. Models mix up 5 and "5", or false and "false"; nothing else is guessed."""
    kind = p["type"]
    if kind == "integer":
        if isinstance(value, str) and re.fullmatch(r"\s*-?[0-9]{1,18}\s*", value):
            value = int(value)
        elif isinstance(value, float) and value.is_integer():
            value = int(value)
        if isinstance(value, bool) or not isinstance(value, int):
            raise _BadArgument(f"{name} must be a whole number")
        return max(1, min(value, _MAX_LIMIT)) if name in _CLAMPED else value
    if kind == "boolean":
        if isinstance(value, str):
            value = {"true": True, "false": False}.get(value.strip().lower(), value)
        if not isinstance(value, bool):
            raise _BadArgument(f"{name} must be true or false")
        return value
    if isinstance(value, bool) and "true" in p.get("enum", ()):
        value = str(value).lower()
    if not isinstance(value, str):
        raise _BadArgument(f"{name} must be a string")
    if "enum" in p and value not in p["enum"]:
        raise _BadArgument(f"{name} must be one of: {', '.join(p['enum'])}")
    return value


def _arguments(spec: ToolSpec, args: Any) -> dict:
    if not isinstance(args, dict):
        raise _BadArgument("the arguments must be an object")
    unknown = [str(k) for k in args if k not in spec.params]
    if unknown:
        raise _BadArgument(f"{spec.name} has no argument {', '.join(unknown)}; it takes: {', '.join(spec.params)}")
    out = {}
    for name, p in spec.params.items():
        value = args.get(name)
        if value is None or value == "":
            if p["required"]:
                raise _BadArgument(f"{spec.name} needs {name}: {p['description']}")
            out[name] = p["default"]
        else:
            out[name] = _convert(name, p, value)
    return out


def call(ctx: ToolContext, name: str, args: dict) -> dict:
    """Run one tool. Never raises: a failure of any kind is {"error": one short line}."""
    try:
        spec = REGISTRY.get(name) if isinstance(name, str) else None
        if spec is None:
            raise _ToolError(f"no tool named {name!r}; the tools are: {', '.join(ALL)}")
        arguments = _arguments(spec, args)
        if name in _RAW:
            return spec.fn(ctx, arguments)
        warning = _overlay_warning(ctx, needed=name != "search_code")
        out = spec.fn(ctx, arguments)
        return {**out, "warning": warning} if warning and "error" not in out else out
    except _ToolError as exc:
        out = {"error": _one_line(str(exc), 4 * _ERROR_CHARS)}
        if isinstance(exc, _BadArgument):
            out |= {"arguments": copy.deepcopy(spec.params), "example": copy.deepcopy(spec.example)}
        return out
    except Exception as exc:  # noqa: BLE001 -- the model gets an answer it can act on, whatever broke
        return {"error": _one_line(f"{name} failed: {type(exc).__name__}: {exc}", _ERROR_CHARS)}


def _one_line(text: str, most: int) -> str:
    text = " ".join(text.split())
    return text if len(text) <= most else text[:most] + "..."
