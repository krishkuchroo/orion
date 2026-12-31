"""Taint flows: where input is really read, and the calls it reaches. An add-only layer beside CandidateFlow.

FLOWS_TO and the CandidateFlow set are frozen (the lm and Claude engines are built on them), and they have known
gaps (docs/notes/new-day-graph-gaps.md, docs/notes/taint-layer-2026-12-31.md): a source is marked at the first
call that takes the input, every call in an entry function starts a flow, `this` counts as input, a flow is
nearly always one step, and a value is lost once it has been passed to any call (`log(x); query(x)`: the walk
stops at `log`). This module leaves all of that alone and adds, from the same Joern data:

  origins   the nodes where outside input enters: a read of the request object (`req.query.x`, `request.args`,
            `request.getParameter(..)`), or a parameter of a route handler, entry function or constructor that
            nothing in the repo calls (never `this`/`self`)
  TAINTS    origin -> call, and call -> call: the value reaches that argument of that call. Only the part of
            the graph an origin can reach is kept.
  TaintFlow origin -> sink paths over TAINTS, one per (origin, sink)

What a value does once it is an argument of a call:
  - the variable stays tainted afterwards (`log(x); query(x)` reaches `query`)
  - the object the method was called on becomes tainted (`parts.append(x)` taints `parts`), the other
    arguments do not
  - the call's result is tainted, whichever argument was
  - it enters the callee through the parameter it binds to, when the callee is in the repo

Two halves. `segment_tables` runs inside the streaming build on raw Joern ids, next to `taint_summary` (which is
not changed). `plan` runs inside the overlay, walks from the origins it chooses, and returns plain data in graph
uids.

A flow ends at a call the overlay names as a sink (`sink_match == "name"`), and only when the tainted value
enters it as an argument, not as the object the method is called on. `sanitized` is true only when every path
from that origin to that sink passes through a known sanitizer.
"""
from __future__ import annotations

import hashlib
import json
from collections import deque

from . import pathfind
from . import taint_summary as T
from .joern_adapter import _is_real_call, _prop

REQUEST_NAMES = frozenset({"req", "request"})
# The first field or method after the request object when the server, not the caller, put the value there.
_SERVER_SIDE = frozenset({
    "session", "app", "res", "log", "logger", "getSession", "getServletContext", "getRequestDispatcher",
    "setAttribute", "setCharacterEncoding", "logout", "login", "logIn", "logOut", "isAuthenticated", "flash",
    "on", "once", "pipe", "destroy", "setTimeout",
})
_RECEIVERS = frozenset({"this", "self", "cls"})
# Parameters that are never an origin themselves: the receiver, and the request and response objects (what is
# read out of the request is an origin where it is read).
SKIP_PARAMS = _RECEIVERS | REQUEST_NAMES | frozenset({"res", "response", "resp", "next"})
_ACCESS = frozenset({"<operator>.fieldAccess", "<operator>.indexAccess"})
_ASSIGN = "<operator>.assignment"

MAX_DEPTH = 12
MAX_FLOWS = 500
MAX_EDGES = 200_000     # TAINTS edges one scan may hold; the walk stops there and the plan says so
_MAX_VISITED = 5000     # calls one origin may reach in the path search before it stops


# ─────────────────────────────── build time: raw Joern ids ───────────────────────────────
def _root(vid, verts: dict, arg_children: dict) -> tuple[str | None, str | None]:
    """(root identifier name, first field after it) of an access chain: `req.query.x` -> ("req", "query")."""
    cur, first, guard = vid, None, 0
    while guard < 32:
        guard += 1
        v = verts.get(cur)
        if v is None:
            return None, None
        if v["label"] == "IDENTIFIER":
            return _prop(v, "NAME"), first
        if v["label"] == "CALL" and _prop(v, "METHOD_FULL_NAME") in _ACCESS:
            field = verts.get(arg_children.get(cur, {}).get(2))
            first = None if field is None else (_prop(field, "CANONICAL_NAME") or _prop(field, "CODE"))
            cur = arg_children.get(cur, {}).get(1)
            if cur is None:
                return None, None
            continue
        return None, None
    return None, None


def _locals(verts: dict, arg_children: dict) -> set[str]:
    """Names this function assigns to: a local called `request` is not the request object."""
    out = set()
    for vid, v in verts.items():
        if v["label"] == "CALL" and _prop(v, "METHOD_FULL_NAME") == _ASSIGN:
            target = verts.get(arg_children.get(vid, {}).get(1))
            if target is not None and target["label"] == "IDENTIFIER":
                out.add(_prop(target, "NAME"))
    return out


def _reach_through(entry, rd: dict, cross_rd: dict, verts: dict, arg_parent: dict, arg_index: dict,
                   real: set) -> tuple[set, set]:
    """(direct, closure) for a value that starts at `entry`: the (real call, argument index) sites it reaches
    in this function, and the nodes of nested functions that capture it.

    Unlike `taint_summary._reach`, the walk goes on after an argument: the variable is still tainted, and so
    is the object the method was called on. It never walks through a real call: that call's result is the next
    hop, taken from the call's own entry."""
    direct: set = set()
    closure: set = set()
    seen = {entry}
    stack = [entry]
    while stack:
        n = stack.pop()
        rc, idx = T._enclosing_real_arg(n, verts, arg_parent, arg_index)
        if rc is not None and rc != entry:
            direct.add((rc, idx))
        closure.update(cross_rd.get(n, ()))
        for m in rd.get(n, ()):
            if m in seen or m in real:
                continue
            if rc is not None:
                rc2, idx2 = T._enclosing_real_arg(m, verts, arg_parent, arg_index)
                if rc2 == rc and idx2 != idx and not (idx2 == 0 and idx != 0):
                    continue        # another argument of the same call: only the receiver takes the taint
            seen.add(m)
            stack.append(m)
    return direct, closure


def segment_tables(mid, sub: dict, cross_rd: dict | None, closure_targets=()) -> dict:
    """One function's part of the taint tables:

      {"direct": {entry: [(real call, argument index), ...]}, "closure": {entry: [node, ...]},
       "params": {index: parameter id}, "origins": [{"node", "kind"}], "mid": mid}

    An entry is a real call (its result), a parameter, a node that captures a value from an enclosing function,
    or a read of the request object. Origin kinds: "read" (an access chain on the request object), "call" (a
    method called on it) and "param" (every parameter but the receiver: `plan` decides which are input)."""
    verts, rd, arg_parent, arg_index, arg_children, mparams, _ = T._intra(sub)
    cross_rd = cross_rd or {}
    real = {vid for vid, v in verts.items() if _is_real_call(v["label"], _prop(v, "METHOD_FULL_NAME"))}
    local = _locals(verts, arg_children)
    origins = []
    entries = set(real) | {t for t in closure_targets if t in verts}
    for vid, v in verts.items():
        if v["label"] != "CALL":
            continue
        full = _prop(v, "METHOD_FULL_NAME")
        if full in _ACCESS:
            parent = verts.get(arg_parent.get(vid))
            if parent is None:
                continue                # a callee expression (`req.get` in `req.get(x)`): the call is the read
            if (parent["label"] == "CALL" and _prop(parent, "METHOD_FULL_NAME") in _ACCESS
                    and arg_index.get(vid) == 1):
                continue                # `req.query` inside `req.query.x`: the outermost access is the read
            root, first = _root(vid, verts, arg_children)
            if root in REQUEST_NAMES and root not in local and first not in _SERVER_SIDE:
                origins.append({"node": vid, "kind": "read"})
                entries.add(vid)
        elif vid in real:
            receiver = verts.get(arg_children.get(vid, {}).get(0))
            if (receiver is not None and receiver["label"] == "IDENTIFIER"
                    and _prop(receiver, "NAME") in REQUEST_NAMES and _prop(receiver, "NAME") not in local
                    and _prop(v, "NAME") not in _SERVER_SIDE):
                origins.append({"node": vid, "kind": "call"})
    for _, pid in sorted(mparams.items()):
        if _prop(verts[pid], "NAME") not in _RECEIVERS:
            origins.append({"node": pid, "kind": "param"})
        entries.add(pid)
    direct, closure = {}, {}
    for e in entries:
        d, c = _reach_through(e, rd, cross_rd, verts, arg_parent, arg_index, real)
        if d:
            direct[e] = sorted(d, key=lambda t: (t[0], t[1] is None, t[1] or 0))
        if c:
            closure[e] = sorted(c)
    return {"direct": direct, "closure": closure, "params": dict(mparams), "origins": origins, "mid": mid}


def merge_tables(parts: list[dict], callee: dict, roots) -> dict:
    """The whole scan's tables from every function's `segment_tables`. `callee` maps a call id to the method
    it resolves to; `roots` holds the full names of functions nothing in the repo calls."""
    direct, closure, param_slot, origins = {}, {}, {}, []
    for part in parts:
        direct.update(part["direct"])
        closure.update(part["closure"])
        for idx, pid in part["params"].items():
            param_slot[(part["mid"], idx)] = pid
        origins += part["origins"]
    return {"direct": direct, "closure": closure, "param_slot": param_slot, "callee": callee,
            "origins": origins, "roots": sorted(roots)}


def _walk(tables: dict, starts: list) -> tuple[dict, bool]:
    """Every taint edge the origins in `starts` can reach: {(from id, to call id): (argument indexes, crossed)},
    and whether the walk stopped at MAX_EDGES. A call is the start of its own edges: to the calls its result
    reaches, and into its callee from the argument that was tainted."""
    direct, closure, callee, slot = tables["direct"], tables["closure"], tables["callee"], tables["param_slot"]
    edges: dict = {}
    expanded: set = set()
    entered: set = set()
    seen: set = set()
    stack = [(node, node, False) for node in starts]
    while stack:
        entry, frm, crossed = stack.pop()
        if (entry, frm, crossed) in seen:
            continue
        seen.add((entry, frm, crossed))
        for rc, idx in direct.get(entry, ()):
            if rc != frm:
                indexes, was = edges.get((frm, rc), (frozenset(), True))
                edges[(frm, rc)] = (indexes | {idx}, was and crossed)
                if len(edges) >= MAX_EDGES:
                    return edges, True
            if (rc, idx) not in entered:
                entered.add((rc, idx))
                m = callee.get(rc)
                param = slot.get((m, idx)) if m is not None else None
                if param is not None:
                    stack.append((param, rc, True))
            if rc not in expanded:
                expanded.add(rc)
                stack.append((rc, rc, False))
        for t in closure.get(entry, ()):
            stack.append((t, frm, crossed))
    return edges, False


# ─────────────────────────────── overlay time: graph uids ───────────────────────────────
def _flow_uid(scan_id: str, source_uid: str, sink_uid: str) -> str:
    return hashlib.sha1(f"{scan_id}|TaintFlow|{source_uid}|{sink_uid}".encode("utf-8")).hexdigest()


def _search(start: str, adjacency: dict, sinks: dict, blocked: frozenset) -> dict[str, list[str]]:
    """sink uid -> the shortest path of uids to it from `start`, `start` included. A call in `blocked` is not
    walked through. A sink counts only when the value enters it as an argument, not as the receiver."""
    parent: dict[str, str | None] = {start: None}
    dist: dict[str, int] = {start: 0}
    hit: dict[str, str] = {}
    queue: deque[str] = deque([start])
    while queue:
        u = queue.popleft()
        if dist[u] >= MAX_DEPTH or (u in blocked and u != start):
            continue
        for v, indexes in adjacency.get(u, ()):
            if v in sinks and v not in hit and v != start and any(i != 0 for i in indexes):
                hit[v] = u
            if v not in dist and len(dist) < _MAX_VISITED:
                dist[v], parent[v] = dist[u] + 1, u
                queue.append(v)
    paths = {}
    for sink, via in hit.items():
        path, cur = [sink], via
        while cur is not None:
            path.append(cur)
            cur = parent.get(cur)
        paths[sink] = path[::-1]
    return paths


def _enclosing(full: str | None, known: dict) -> str | None:
    """`full`, or the nearest function it is nested in, that `known` has: a callback inside a handler is
    guarded as the handler is."""
    guard = 0
    while full and guard < 16:
        guard += 1
        if full in known:
            return full
        cut = max(full.rfind(":"), full.rfind("."))
        if cut <= 0:
            return None
        full = full[:cut].rstrip(":.")
    return None


def plan(scan_id: str, tables: dict, *, envelope: dict, uid_of: dict, param_uid, calls: dict,
         call_rows: list[dict], methods: dict, method_of_call: dict, source_methods: set[str],
         guard_of: dict[str, str]) -> dict:
    """The taint layer of one scan as plain data:

      {"reads": {call uid}, "params": [{"uid", "reads_input": True, "line"}],
       "taints": [(from label, from uid, to call uid, {"arg_index", "provenance"})],
       "flows": [TaintFlow props], "edges": [(rel, flow uid, to label, to uid, props)],
       "n_flows_found": int, "truncated": bool}

    `tables` is `merge_tables`' output. `calls` holds CpgCall props and `call_rows` the overlay's call roles,
    both by uid; `methods` CpgMethod props by full name; `method_of_call` call uid -> the function holding it;
    `source_methods` the handlers and entry functions whose parameters are input (the functions in
    `tables["roots"]` are added); `guard_of` function -> "true" | "false" | "unknown"."""
    roles = {r["uid"]: r for r in call_rows}
    sinks = {uid: r["sink_category"] for uid, r in roles.items()
             if r.get("sink_match") == "name" and not str(calls.get(uid, {}).get("name") or "").startswith("<operator>")}
    sanitizers = frozenset(uid for uid, r in roles.items() if r.get("is_sanitizer"))
    params = {n["id"]: n["props"] for n in envelope["nodes"] if n["label"] == "METHOD_PARAMETER_IN"}
    source_methods = set(source_methods) | set(tables.get("roots", ()))

    sources: dict[str, dict] = {}       # by uid: two Joern nodes can share one (same text on one line)
    node_uid: dict = {}                 # raw origin id -> uid
    for o in tables["origins"]:
        if o["kind"] == "param":
            p = params.get(o["node"])
            owner = None if p is None else p.get("method_full_name")
            if p is None or owner not in source_methods or owner not in methods or p.get("NAME") is None \
                    or p.get("NAME") in SKIP_PARAMS \
                    or (o["node"] not in tables["direct"] and o["node"] not in tables["closure"]):
                continue
            uid = param_uid(scan_id, p)
            line = p.get("LINE_NUMBER") if isinstance(p.get("LINE_NUMBER"), int) else None
            sources.setdefault(uid, {"uid": uid, "label": "CpgParameter", "kind": "param",
                                     "file": methods[owner].get("file_path"),
                                     "line": line or methods[owner].get("line"), "name": p.get("NAME"),
                                     "function": owner})
        elif o["node"] in uid_of:
            uid = uid_of[o["node"]]
            c = calls.get(uid, {})
            sources.setdefault(uid, {"uid": uid, "label": "CpgCall", "kind": "request", "file": c.get("file_path"),
                                     "line": c.get("line"), "name": c.get("code"),
                                     "function": method_of_call.get(uid)})
        else:
            continue
        node_uid[o["node"]] = uid

    raw_edges, truncated = _walk(tables, sorted(node_uid))
    pairs: dict[tuple, tuple] = {}
    for (frm, to), (indexes, crossed) in raw_edges.items():
        a = node_uid.get(frm) or uid_of.get(frm)
        b = uid_of.get(to)
        if a is None or b is None or a == b:
            continue
        had = pairs.get((a, b))
        pairs[(a, b)] = (indexes if had is None else had[0] | indexes, crossed if had is None else had[1] and crossed)
    adjacency: dict[str, list[tuple]] = {}
    for (a, b), (indexes, _) in pairs.items():
        adjacency.setdefault(a, []).append((b, indexes))
    for dsts in adjacency.values():
        dsts.sort(key=lambda d: pathfind.location_key(calls, d[0]))

    def one_index(indexes) -> int | None:
        """The argument position a TAINTS edge shows: an argument before the receiver, the lowest first."""
        known = sorted(i for i in indexes if isinstance(i, int) and i > 0)
        return known[0] if known else (None if any(i is None or i < 0 for i in indexes) else 0)

    labels = {s["uid"]: s["label"] for s in sources.values()}
    taints = [(labels.get(a, "CpgCall"), a, b, {"arg_index": one_index(indexes),
                                                "provenance": "inferred" if crossed else "proven"})
              for (a, b), (indexes, crossed) in sorted(pairs.items())]

    order = sorted(sources.values(), key=lambda s: (str(s["file"] or ""), s["line"] or -1, str(s["name"] or ""),
                                                    s["uid"]))
    raw = []
    for s in order:
        every = _search(s["uid"], adjacency, sinks, frozenset())
        if not every:
            continue
        clean = _search(s["uid"], adjacency, sinks, sanitizers)
        home = _enclosing(s["function"], guard_of)
        for sink, path in every.items():
            sanitized = sink not in clean
            path = path if sanitized else clean[sink]
            if s["label"] == "CpgParameter":
                path = path[1:]             # steps are calls; the parameter is the flow's source
            raw.append((pathfind._severity(sinks[sink]), sanitized, len(path), s, sink, path,
                        guard_of.get(home, "unknown") if home else "unknown"))

    # Rank: severity, then unsanitized first, then shorter, then where the sink and the origin are. The best flow
    # into each sink comes before any second flow into a sink already listed.
    raw.sort(key=lambda r: (-r[0], r[1], r[2], pathfind.location_key(calls, r[4]), str(r[3]["file"] or ""),
                            r[3]["line"] or -1, r[3]["uid"]))
    seen_sinks: set[str] = set()
    primary, secondary = [], []
    for r in raw:
        (secondary if r[4] in seen_sinks else primary).append(r)
        seen_sinks.add(r[4])
    flows, edges = [], []
    for rank, (_, sanitized, _, s, sink, path, guarded) in enumerate((primary + secondary)[:MAX_FLOWS]):
        uid = _flow_uid(scan_id, s["uid"], sink)
        flows.append({"uid": uid, "source_uid": s["uid"], "source_kind": s["kind"], "source_file": s["file"],
                      "source_line": s["line"], "source_name": s["name"], "source_function": s["function"],
                      "sink_uid": sink, "sink_category": sinks[sink], "sink_match": "name",
                      "sanitized": sanitized, "guarded": guarded, "path_uids": json.dumps(path),
                      "n_steps": len(path), "rank": rank})
        edges.append(("STARTS_AT", uid, s["label"], s["uid"], {}))
        edges.append(("ENDS_AT", uid, "CpgCall", sink, {}))
        edges += [("STEP", uid, "CpgCall", u, {"i": i}) for i, u in enumerate(path)]
    return {"reads": {s["uid"] for s in order if s["label"] == "CpgCall"},
            "params": [{"uid": s["uid"], "reads_input": True, "line": s["line"]}
                       for s in order if s["label"] == "CpgParameter"],
            "taints": taints, "flows": flows, "edges": edges, "n_flows_found": len(raw), "truncated": truncated}
