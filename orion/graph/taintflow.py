"""Taint flows: where input is really read, and the calls it reaches. An add-only layer beside CandidateFlow.

FLOWS_TO and the CandidateFlow set are frozen (the lm and Claude engines are built on them), and they have known
gaps (docs/notes/new-day-graph-gaps.md, docs/notes/taint-layer-2026-12-31.md): a source is marked at the first
call that takes the input, every call in an entry function starts a flow, `this` counts as input, a flow is
nearly always one step, and a value is lost once it has been passed to any call (`log(x); query(x)`: the walk
stops at `log`). This module leaves all of that alone and adds, from the same Joern data:

  origins   the nodes where outside input enters: a read of the request object (`req.query.x`, `request.args`,
            `request.getParameter(..)`), a parameter of a route handler, entry function or other function
            outsiders call (`root_functions`; never `this`/`self`), or, as the weaker kind "stored", the result
            of a call that reads a database, another service, a file or the environment
  TAINTS    origin -> call, and call -> call: the value reaches that argument of that call. Only the part of
            the graph an origin can reach is kept.
  TaintFlow origin -> sink paths over TAINTS, one per (origin, sink)

What a value does once it is an argument of a call:
  - the variable stays tainted afterwards (`log(x); query(x)` reaches `query`)
  - the object the method was called on becomes tainted (`parts.append(x)` taints `parts`), the other
    arguments do not
  - the call's result is tainted, whichever argument was
  - it enters the callee through the parameter it binds to, when the callee is in the repo
  - it enters a function passed to that call (`keys.forEach(fn)`: `fn`'s parameters hold it)

And outside calls:
  - stored on the object (`this.url = v`), it is in every read of that field in the same file
  - read or made inside a function and returned, it is in the result of every call of that function
  - one operand of an operator does not taint the other (`a === b`); only an assignment moves a value

Two halves. `segment_tables` runs inside the streaming build on raw Joern ids, next to `taint_summary` (which is
not changed). `plan` runs inside the overlay, walks from the origins it chooses, and returns plain data in graph
uids.

A flow ends at a call the overlay names as a sink (`sink_match == "name"`), and only when the tainted value
enters it as an argument, not as the object the method is called on, unless the sink is known by the type of
that object (`path.exists()` on a `FilePath` built from input). `sanitized` is true only when every path from
that origin to that sink passes through a known sanitizer. Each TAINTS edge and flow keeps the lines the value
was on between two calls (`via_lines`, `path_lines`): assignments are not calls, so they are not steps.

One sink is not a call. In JavaScript, a write two levels into an object under keys the caller chose can
reach `__proto__` (prototype pollution): `obj[a][b] = v`, or `t = t[k]` in a loop and then `t[k] = v`, or a
recursive merge (`_key_writes`). Such an assignment ends a flow when one of its keys is tainted:
`sink_category` "prototype_pollution", `sink_match` "key_write". A single `obj[key] = v`, a literal key and a
tainted value under a fixed key do not. Such a flow is `sanitized` when the function holding the write
names `__proto__` anywhere: it checks its keys, though the layer cannot tell whether the check is complete.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections import deque

from . import pathfind
from . import taint_summary as T
from .joern_adapter import _clean, _is_real_call, _prop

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
_INDEX = "<operator>.indexAccess"
KEY_ARG = 2             # the argument index a TAINTS edge into a key write carries: the key of `obj[key]`
KEY_WRITE = "key_write"
_JS_FILES = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue")
_PROTO = "__proto__"
_NAMED = frozenset({"IDENTIFIER", "METHOD_PARAMETER_IN"})
_FIELD = "<operator>.fieldAccess"
_TEST_PATH = re.compile(
    r"(^|/)(tests?|__tests__|specs?|testing|test-?suite|fixtures?|examples?|benchmarks?|bench)(/|$)"
    r"|(^|/)(test_[^/]*\.py|[^/]*_test\.(py|go)|conftest\.py|[^/]*\.(test|spec)\.[cm]?[jt]sx?|[^/]*Tests?\.java"
    r"|[^/]*IT\.java|[^/]*TestCase\.java)$", re.I)


def is_test_path(path) -> bool:
    """Whether a file is test, example or benchmark code by its path: what calls a function from there says
    nothing about who calls it in use."""
    return bool(path) and bool(_TEST_PATH.search(str(path).replace("\\", "/")))

MAX_VIA = 16            # lines kept per TAINTS edge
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


def _computed_index(vid, verts: dict, arg_children: dict) -> bool:
    """Whether `vid` is `x[key]` with a key that is not a literal."""
    v = verts.get(vid)
    if v is None or v["label"] != "CALL" or _prop(v, "METHOD_FULL_NAME") != _INDEX:
        return False
    key = verts.get(arg_children.get(vid, {}).get(2))
    return key is not None and key["label"] != "LITERAL"


def _holds_computed_index(vid, verts: dict, arg_children: dict, depth: int = 6) -> bool:
    """Whether the expression `vid` has an `x[key]` in it, not looking inside the arguments of a real call."""
    v = verts.get(vid)
    if v is None:
        return False
    if _computed_index(vid, verts, arg_children):
        return True
    if depth == 0 or (v["label"] == "CALL" and _is_real_call(v["label"], _prop(v, "METHOD_FULL_NAME"))):
        return False
    return any(_holds_computed_index(c, verts, arg_children, depth - 1) for c in arg_children.get(vid, {}).values())


def _key_writes(verts: dict, arg_children: dict, own_name: str | None = None, params: frozenset = frozenset()) -> dict:
    """key node -> the assignment that writes under it, for the writes that can reach a prototype.

    `obj[key] = v` alone sets one property of `obj`. Prototype pollution needs a write one level further in,
    under two keys the caller chose: `obj["__proto__"]["polluted"] = v`. So a write counts when

      - its left side has two computed keys: `obj[a][b] = v`, `obj[a].x[b] = v`
      - or the object written to was itself read under a computed key in this function: `t = t[k]` in a
        loop, `x = obj[a]; x[b] = v`, or a function that returns `o[k]` (the callback of a `reduce`)
      - or it is a parameter of a function that calls itself with `a[k]` (a recursive merge)

    Every computed key of such a write is given; a literal key is not. `own_name` is the function's name and
    `params` its parameter names."""
    walking: set = set()            # variables that hold something read under a computed key
    recursive = False
    for vid, v in verts.items():
        if v["label"] == "RETURN":
            walking |= _index_bases(arg_children.get(vid, {}).get(1), verts, arg_children)
        if v["label"] != "CALL":
            continue
        full = _prop(v, "METHOD_FULL_NAME")
        if full == _ASSIGN:
            target = verts.get(arg_children.get(vid, {}).get(1))
            if (target is not None and target["label"] == "IDENTIFIER"
                    and _holds_computed_index(arg_children.get(vid, {}).get(2), verts, arg_children)):
                walking.add(_prop(target, "NAME"))
        elif own_name and _prop(v, "NAME") == own_name and _is_real_call(v["label"], full):
            recursive = recursive or any(_computed_index(a, verts, arg_children)
                                         for i, a in arg_children.get(vid, {}).items() if i != 0)
    out: dict = {}
    for vid, v in verts.items():
        if v["label"] != "CALL" or _prop(v, "METHOD_FULL_NAME") != _ASSIGN:
            continue
        keys, cur, guard = [], arg_children.get(vid, {}).get(1), 0
        while cur is not None and guard < 16:
            guard += 1
            c = verts.get(cur)
            if c is None or c["label"] != "CALL" or _prop(c, "METHOD_FULL_NAME") not in _ACCESS:
                break
            if _computed_index(cur, verts, arg_children):
                keys.append(arg_children[cur][2])
            cur = arg_children.get(cur, {}).get(1)
        root = verts.get(cur)
        name = _prop(root, "NAME") if root is not None and root["label"] == "IDENTIFIER" else None
        if keys and (len(keys) >= 2 or name in walking or (recursive and name in params)):
            for key in keys:
                out.setdefault(key, vid)
    return out


def _index_bases(vid, verts: dict, arg_children: dict, depth: int = 6) -> set:
    """Names of the variables read under a computed key somewhere in the expression `vid`: `o` in `o[k] || x`."""
    v = verts.get(vid)
    if v is None or depth == 0:
        return set()
    found: set = set()
    if _computed_index(vid, verts, arg_children):
        base = verts.get(arg_children.get(vid, {}).get(1))
        if base is not None and base["label"] == "IDENTIFIER":
            found.add(_prop(base, "NAME"))
    if not (v["label"] == "CALL" and _is_real_call(v["label"], _prop(v, "METHOD_FULL_NAME"))):
        for c in arg_children.get(vid, {}).values():
            found |= _index_bases(c, verts, arg_children, depth - 1)
    return found


def _written_key(n, key_of: dict, arg_parent: dict, real: set):
    """The assignment `n` is a key of: `n` itself, or an operator expression around it (`obj[k + "x"]`). A
    real call around `n` stops the climb: its result is that call's own entry."""
    cur, guard = n, 0
    while cur is not None and guard < 8:
        guard += 1
        if cur in key_of:
            return key_of[cur]
        cur = arg_parent.get(cur)
        if cur in real:
            return None
    return None


def _assigned_to(n, verts: dict, arg_parent: dict, arg_index: dict) -> bool:
    """Whether `n` is the left side of an assignment."""
    parent = verts.get(arg_parent.get(n))
    return (parent is not None and arg_index.get(n) == 1
            and str(_prop(parent, "METHOD_FULL_NAME") or "").startswith(_ASSIGN))


def _operand_of_same(n, m, verts: dict, arg_parent: dict) -> bool:
    """Whether `n` and `m` are two operands of one operator that is not an assignment. Joern links the
    operands of every call to each other; only an assignment moves a value from one to the other."""
    parent = arg_parent.get(n)
    if parent is None or parent != arg_parent.get(m):
        return False
    v = verts.get(parent)
    full = "" if v is None else str(_prop(v, "METHOD_FULL_NAME") or "")
    return full.startswith("<operator>.") and not full.startswith(_ASSIGN)


def _reach_through(entry, rd: dict, cross_rd: dict, verts: dict, arg_parent: dict, arg_index: dict,
                   real: set, key_of: dict | None = None, via: dict | None = None,
                   field_of: dict | None = None, fields: set | None = None, returned: list | None = None,
                   ) -> tuple[set, set]:
    """(direct, closure) for a value that starts at `entry`: the (real call, argument index) sites it reaches
    in this function, and the nodes of nested functions that capture it.

    Unlike `taint_summary._reach`, the walk goes on after an argument: the variable is still tainted, and so
    is the object the method was called on. It never walks through a real call: that call's result is the next
    hop, taken from the call's own entry. `key_of` (`_key_writes`) adds the assignments the value is a key of,
    at argument index KEY_ARG. `via`, when given, gets {call or assignment: lines the value was on between
    `entry` and it}, at most MAX_VIA lines each. `field_of` maps a `this.name` access to `name`; `fields`
    gets the names the value is stored under: `this.name = value`, or `this.name.push(value)`. `returned`
    gets one True when the value reaches a `return`."""
    direct: set = set()
    prev: dict = {}

    def note(site, n) -> None:
        if via is None:
            return
        lines, cur, guard = via.setdefault(site, set()), n, 0
        while cur is not None and guard < 64 and len(lines) < MAX_VIA:
            guard += 1
            line = _prop(verts[cur], "LINE_NUMBER") if cur in verts else None
            if isinstance(line, int):
                lines.add(line)
            cur = prev.get(cur)

    closure: set = set()
    held: dict = {}                 # name of a variable the value is in at some point of this function -> node
    seen = {entry}
    stack = [entry]
    while stack:
        n = stack.pop()
        label = verts[n]["label"] if n in verts else None
        if key_of and label in _NAMED:
            held.setdefault(_prop(verts[n], "NAME"), n)
        if returned is not None and not returned and label == "RETURN":
            returned.append(True)
        if field_of and n in field_of and n != entry and _assigned_to(n, verts, arg_parent, arg_index):
            fields.add(field_of[n])
        rc, idx = T._enclosing_real_arg(n, verts, arg_parent, arg_index)
        if rc is not None and rc != entry:
            direct.add((rc, idx))
            note(rc, n)
        if key_of:
            write = _written_key(n, key_of, arg_parent, real)
            if write is not None:
                direct.add((write, KEY_ARG))
                note(write, n)
        closure.update(cross_rd.get(n, ()))
        for m in rd.get(n, ()):
            if m in seen or m in real:
                continue
            if rc is not None:
                rc2, idx2 = T._enclosing_real_arg(m, verts, arg_parent, arg_index)
                if rc2 == rc and idx2 != idx and not (idx2 == 0 and idx != 0):
                    continue        # another argument of the same call: only the receiver takes the taint
                if field_of and rc2 == rc and idx2 == 0 and idx != 0 and m in field_of:
                    fields.add(field_of[m])
            elif _operand_of_same(n, m, verts, arg_parent):
                continue            # `a === b`, `a + b`: one operand does not put its value in the other
            seen.add(m)
            prev[m] = n
            stack.append(m)
    # Joern draws no REACHING_DEF edge into the key of `obj[key]`, so the key is matched by the variable's
    # name: any place in this function, not only after the value got there.
    for key, write in (key_of or {}).items():
        name = _prop(verts[key], "NAME") if verts[key]["label"] == "IDENTIFIER" else None
        if name in held and name not in _RECEIVERS:
            direct.add((write, KEY_ARG))
            note(write, held[name])
    return direct, closure


def segment_tables(mid, sub: dict, cross_rd: dict | None, closure_targets=()) -> dict:
    """One function's part of the taint tables:

      {"direct": {entry: [(real call, argument index), ...]}, "closure": {entry: [node, ...]},
       "params": {index: parameter id}, "origins": [{"node", "kind"}], "mid": mid,
       "key_writes": [assignment, ...], "key_checked": [assignment, ...], "via": {(entry, site): (line, ...)}}

    `via` holds the lines the value is on between an entry and a site it reaches: the assignments and
    expressions in between, which are not calls and so are not steps of a flow.

    Fields: `field_writes` {entry: [(file, name)]} is where a value is stored on the object (`this.name = v`),
    `field_reads` {(file, name): [access, ...]} the reads of `this.name` that go anywhere; each read is an
    entry. A field is known by its file and name only, so two classes in one file share `name`.

    `returns` lists the entries, other than parameters, whose value this function returns: a request read or a
    database read in a helper is in the hands of every caller.

    `key_writes` are the assignments under a computed key (`obj[k] = v`); in `direct` a value that is such a
    key reaches (assignment, KEY_ARG). `key_checked` are the ones in a function that names `__proto__`.

    An entry is a real call (its result), a parameter, a node that captures a value from an enclosing function,
    or a read of the request object. Origin kinds: "read" (an access chain on the request object), "call" (a
    method called on it) and "param" (every parameter but the receiver: `plan` decides which are input)."""
    verts, rd, arg_parent, arg_index, arg_children, mparams, _ = T._intra(sub)
    cross_rd = cross_rd or {}
    real = {vid for vid, v in verts.items() if _is_real_call(v["label"], _prop(v, "METHOD_FULL_NAME"))}
    local = _locals(verts, arg_children)
    key_of = _key_writes(verts, arg_children, _prop(verts[mid], "NAME") if mid in verts else None,
                         frozenset(_prop(verts[pid], "NAME") for pid in mparams.values()))
    home = _clean(_prop(verts[mid], "FILENAME")) if mid in verts else None
    field_of: dict = {}             # a `this.name` / `self.name` access -> name
    for vid, v in verts.items():
        if v["label"] == "CALL" and _prop(v, "METHOD_FULL_NAME") == _FIELD:
            base, field = verts.get(arg_children.get(vid, {}).get(1)), verts.get(arg_children.get(vid, {}).get(2))
            if (base is not None and field is not None and base["label"] == "IDENTIFIER"
                    and _prop(base, "NAME") in _RECEIVERS):
                name = _prop(field, "CANONICAL_NAME") or _prop(field, "CODE")
                if name:
                    field_of[vid] = name
    field_reads: dict = {}
    for vid, name in field_of.items():
        if home is not None and not _assigned_to(vid, verts, arg_parent, arg_index):
            field_reads.setdefault((home, name), []).append(vid)
    writes = sorted(set(key_of.values()))
    checked = writes if any(v["label"] == "LITERAL" and _PROTO in str(_prop(v, "CODE") or "")
                            for v in verts.values()) else []
    origins = []
    entries = set(real) | {t for t in closure_targets if t in verts} | {n for ns in field_reads.values() for n in ns}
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
    direct, closure, via, field_writes, returns = {}, {}, {}, {}, []
    for e in entries:
        found: dict = {}
        stored: set = set()
        back: list = []
        d, c = _reach_through(e, rd, cross_rd, verts, arg_parent, arg_index, real, key_of, found,
                              field_of if home is not None else None, stored, back)
        if back and e not in mparams.values():
            returns.append(e)       # a parameter that is returned needs no rule: the call's result has it
        if stored:
            field_writes[e] = sorted((home, name) for name in stored)
        if d:
            direct[e] = sorted(d, key=lambda t: (t[0], t[1] is None, t[1] or 0))
            via.update({(e, site): tuple(sorted(lines)) for site, lines in found.items() if lines})
        if c:
            closure[e] = sorted(c)
    used = {e for e in entries if e in direct or e in closure or e in field_writes}
    return {"direct": direct, "closure": closure, "params": dict(mparams), "origins": origins, "mid": mid,
            "key_writes": writes, "key_checked": checked, "via": via, "field_writes": field_writes,
            "field_reads": {key: sorted(n for n in nodes if n in used) for key, nodes in field_reads.items()
                            if any(n in used for n in nodes)},
            "returns": sorted(returns)}


def merge_tables(parts: list[dict], callee: dict, roots, callbacks: dict | None = None) -> dict:
    """The whole scan's tables from every function's `segment_tables`. `callee` maps a call id to the method
    it resolves to; `roots` holds the full names of functions nothing in the repo calls; `callbacks` maps a
    call id to the ids of the functions passed to it as arguments (`items.forEach(fn)`)."""
    direct, closure, param_slot, origins = {}, {}, {}, []
    key_writes, key_checked, via = [], [], {}
    field_writes, field_reads, returns = {}, {}, {}
    for part in parts:
        returns.update(dict.fromkeys(part.get("returns", ()), part["mid"]))
        via.update(part.get("via", {}))
        field_writes.update(part.get("field_writes", {}))
        for key, nodes in part.get("field_reads", {}).items():
            field_reads.setdefault(key, []).extend(nodes)
        key_writes += part.get("key_writes", ())
        key_checked += part.get("key_checked", ())
        direct.update(part["direct"])
        closure.update(part["closure"])
        for idx, pid in part["params"].items():
            param_slot[(part["mid"], idx)] = pid
        origins += part["origins"]
    return {"direct": direct, "closure": closure, "param_slot": param_slot, "callee": callee,
            "origins": origins, "roots": sorted(roots), "key_writes": sorted(key_writes),
            "key_checked": sorted(key_checked), "via": via, "field_writes": field_writes, "returns": returns,
            "field_reads": {key: sorted(nodes) for key, nodes in field_reads.items()},
            "callbacks": {call: sorted(mids) for call, mids in sorted((callbacks or {}).items())}}


def root_functions(method_vertices: dict, method_fullname: dict, called: set, has_param: set, passed: set,
                   callgraph: dict | None = None) -> set:
    """Full names of the functions whose parameters are input although the build's entry test leaves them out:

      - a constructor nothing in the repo calls (`new Client(url)` from outside), and an anonymous function
        nothing calls and no call is handed (`module.exports = function (obj, key) {..}`): the entry test
        skips every name that starts with "<"
      - a function that only tests, examples or itself call: a library's interface, which its own test suite
        calls and so the entry test takes for a helper

    `passed` holds the full names of the functions given to a call as an argument; `callgraph` maps a
    function id to the ids of the functions it calls."""
    def first_party(vid, v) -> bool:
        return (not bool(_prop(v, "IS_EXTERNAL")) and _clean(_prop(v, "FILENAME")) is not None
                and vid in has_param and method_fullname.get(vid) is not None)

    roots = {method_fullname[vid] for vid, v in method_vertices.items()
             if first_party(vid, v) and vid not in called
             and (_prop(v, "NAME") == "<init>"
                  or (str(_prop(v, "NAME") or "").startswith("<lambda>") and method_fullname[vid] not in passed))}
    if callgraph:
        in_tests = {vid for vid, v in method_vertices.items() if is_test_path(_clean(_prop(v, "FILENAME")))}
        used = {callee for caller, callees in callgraph.items() if caller not in in_tests
                for callee in callees if callee != caller}
        roots |= {method_fullname[vid] for vid, v in method_vertices.items()
                  if first_party(vid, v) and vid in called and vid not in used and vid not in in_tests
                  and not str(_prop(v, "NAME") or "").startswith(("<", ":program"))}
    return roots


def tables_from_graph(g: dict, callback_sites: list[dict]) -> dict:
    """`merge_tables`' output from one whole Joern graph: what the legacy `--no-stream` build has in place of
    per-function segments. Same rules as the streaming build's: the graph is cut into functions, and a
    REACHING_DEF edge between two functions is a captured value."""
    inner = T._inner(g)
    verts = {T._unwrap(v["id"]): v for v in inner.get("vertices", [])}
    own = T.owner_map(g)
    methods, callgraph = T.partition(g)
    cross: dict = {}
    targets: dict = {}
    callee: dict = {}
    called: set = set()
    has_param: set = set()
    for e in inner.get("edges", []):
        o, i = T._unwrap(e["outV"]), T._unwrap(e["inV"])
        label = e["label"]
        if label == "REACHING_DEF":
            mo, mi = own.get(o), own.get(i)
            if mo != mi and mi is not None:
                targets.setdefault(mi, []).append(i)
                if mo is not None:
                    cross.setdefault(mo, {}).setdefault(o, []).append(i)
        elif label == "CALL" and verts.get(i, {}).get("label") == "METHOD":
            callee[o] = i
            called.add(i)
        elif (label == "AST" and verts.get(o, {}).get("label") == "METHOD"
              and verts.get(i, {}).get("label") == "METHOD_PARAMETER_IN"):
            has_param.add(o)
    method_vertices = {mid: verts[mid] for mid in methods}
    fullname = {mid: _prop(v, "FULL_NAME") for mid, v in method_vertices.items()}
    by_full = {full: mid for mid, full in fullname.items() if full is not None}
    parts = [segment_tables(mid, methods[mid], cross.get(mid), list(dict.fromkeys(targets.get(mid, ()))))
             for mid in sorted(methods)]
    passed = {full for site in callback_sites for full in site["method_refs"]}
    handed = {site["call"]: {by_full[f] for f in site["method_refs"] if f in by_full} for site in callback_sites}
    return merge_tables(parts, callee,
                        root_functions(method_vertices, fullname, called, has_param, passed, callgraph),
                        {call: mids for call, mids in handed.items() if mids})


def _walk(tables: dict, starts: list) -> tuple[dict, bool]:
    """Every taint edge the origins in `starts` can reach:
    {(from id, to call id): (argument indexes, crossed, lines)}, and whether the walk stopped at MAX_EDGES. A
    call is the start of its own edges: to the calls its result reaches, into its callee from the argument that
    was tainted, and into every function passed to it (`tainted.forEach(fn)`: `fn`'s parameters hold the
    value; that is a guess about the call, so those edges are `crossed`)."""
    direct, closure, callee, slot = tables["direct"], tables["closure"], tables["callee"], tables["param_slot"]
    via, callbacks = tables.get("via", {}), tables.get("callbacks", {})
    params_of: dict = {}
    for (m, idx), pid in slot.items():
        if isinstance(idx, int) and idx >= 1:
            params_of.setdefault(m, []).append(pid)
    field_writes, field_reads = tables.get("field_writes", {}), tables.get("field_reads", {})
    returns = tables.get("returns", {})
    callers: dict = {}              # function id -> the calls that resolve to it
    if returns:
        for call, m in callee.items():
            callers.setdefault(m, []).append(call)
    handed: set = set()
    edges: dict = {}
    expanded: set = set()
    entered: set = set()
    seen: set = set()
    # `down`: the walk came into this function through a parameter. Then what the function returns is the
    # caller's business (its call's result is tainted already); only a value that starts here, or came up
    # from a helper, goes back to every caller.
    stack = [(node, node, False, False) for node in starts]
    while stack:
        entry, frm, crossed, down = stack.pop()
        if (entry, frm, crossed, down) in seen:
            continue
        seen.add((entry, frm, crossed, down))
        for rc, idx in direct.get(entry, ()):
            if rc != frm:
                indexes, was, lines = edges.get((frm, rc), (frozenset(), True, frozenset()))
                if len(lines) < MAX_VIA:
                    lines = lines | frozenset(via.get((entry, rc), ()))
                edges[(frm, rc)] = (indexes | {idx}, was and crossed, lines)
                if len(edges) >= MAX_EDGES:
                    return edges, True
            if (rc, idx) not in entered:
                entered.add((rc, idx))
                m = callee.get(rc)
                param = slot.get((m, idx)) if m is not None else None
                if param is not None:
                    stack.append((param, rc, True, True))
            if rc in callbacks and rc not in handed:
                handed.add(rc)
                for m in callbacks[rc]:
                    stack += [(pid, rc, True, True) for pid in sorted(params_of.get(m, ()))]
            if (rc, down) not in expanded:
                expanded.add((rc, down))
                stack.append((rc, rc, False, down))
        for t in closure.get(entry, ()):
            stack.append((t, frm, crossed, down))
        for key in field_writes.get(entry, ()):         # stored on the object: every read of that field has it
            stack += [(node, frm, True, down) for node in field_reads.get(key, ())]
        if entry in returns and not down:               # returned: the result of every call of this function has it
            stack += [(call, frm, True, False) for call in sorted(callers.get(returns[entry], ()))]
    return edges, False


# ─────────────────────────────── overlay time: graph uids ───────────────────────────────
def _flow_uid(scan_id: str, source_uid: str, sink_uid: str) -> str:
    return hashlib.sha1(f"{scan_id}|TaintFlow|{source_uid}|{sink_uid}".encode("utf-8")).hexdigest()


def _search(start: str, adjacency: dict, sinks: dict, blocked: frozenset,
            on_object: frozenset = frozenset(), by_object: set | None = None) -> dict[str, list[str]]:
    """sink uid -> the shortest path of uids to it from `start`, `start` included. A call in `blocked` is not
    walked through. A sink counts only when the value enters it as an argument, not as the receiver, unless it
    is in `on_object`: a sink known by the type of the object (`file.exists()` on a `File` built from input).
    `by_object` gets the sinks that were reached only that way."""
    parent: dict[str, str | None] = {start: None}
    dist: dict[str, int] = {start: 0}
    hit: dict[str, str] = {}
    queue: deque[str] = deque([start])
    while queue:
        u = queue.popleft()
        if dist[u] >= MAX_DEPTH or (u in blocked and u != start):
            continue
        for v, indexes in adjacency.get(u, ()):
            as_argument = any(i != 0 for i in indexes)
            if v in sinks and v != start and (as_argument or v in on_object):
                if v not in hit:
                    hit[v] = u
                    if by_object is not None and not as_argument:
                        by_object.add(v)
                elif by_object is not None and as_argument:
                    by_object.discard(v)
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
         guard_of: dict[str, str], stored: frozenset = frozenset(), typed_sinks: frozenset = frozenset()) -> dict:
    """The taint layer of one scan as plain data:

      {"reads": {call uid}, "params": [{"uid", "reads_input": True, "line"}],
       "taints": [(from label, from uid, to call uid, {"arg_index", "provenance"})],
       "flows": [TaintFlow props], "edges": [(rel, flow uid, to label, to uid, props)],
       "n_flows_found": int, "truncated": bool}

    `tables` is `merge_tables`' output. `calls` holds CpgCall props and `call_rows` the overlay's call roles,
    both by uid; `methods` CpgMethod props by full name; `method_of_call` call uid -> the function holding it;
    `source_methods` the handlers and entry functions whose parameters are input (the functions in
    `tables["roots"]` are added); `guard_of` function -> "true" | "false" | "unknown".

    `stored` holds the uids of calls that read what was stored or sent by someone else: a database row, another
    service's answer, a file, the environment. Their results are a third kind of source, "stored" (second-order
    input): less sure than a request read, so those flows are ranked after all the others, and the calls do not
    get `reads_input`.

    `typed_sinks` holds the uids of the sinks known by the type their method belongs to, not by its name: for
    those the tainted object itself counts (`path.exists()`), not only an argument."""
    roles = {r["uid"]: r for r in call_rows}
    sinks = {uid: r["sink_category"] for uid, r in roles.items()
             if r.get("sink_match") == "name" and not str(calls.get(uid, {}).get("name") or "").startswith("<operator>")}
    match_of = dict.fromkeys(sinks, "name")
    # A write under a computed key: a sink in JavaScript only (a Python dict key reaches no prototype). The
    # edges into the others are dropped, so a scan in another language is as it was.
    written = {uid_of[a] for a in tables.get("key_writes", ()) if a in uid_of}
    key_sinks = {u for u in written if str(calls.get(u, {}).get("file_path") or "").lower().endswith(_JS_FILES)}
    key_checked = {uid_of[a] for a in tables.get("key_checked", ()) if a in uid_of} & key_sinks
    not_sinks = written - key_sinks
    for u in key_sinks:
        sinks.setdefault(u, "prototype_pollution")
        match_of.setdefault(u, KEY_WRITE)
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
    for node in sorted(n for n, uid in uid_of.items() if uid in stored and n in tables["direct"]):
        uid = uid_of[node]
        c = calls.get(uid, {})
        if uid in sources or is_test_path(c.get("file_path")):
            continue
        sources[uid] = {"uid": uid, "label": "CpgCall", "kind": "stored", "file": c.get("file_path"),
                        "line": c.get("line"), "name": c.get("code"), "function": method_of_call.get(uid)}
        node_uid[node] = uid

    raw_edges, truncated = _walk(tables, sorted(node_uid))
    pairs: dict[tuple, tuple] = {}
    for (frm, to), (indexes, crossed, lines) in raw_edges.items():
        a = node_uid.get(frm) or uid_of.get(frm)
        b = uid_of.get(to)
        if a is None or b is None or a == b or b in not_sinks:
            continue
        had = pairs.get((a, b))
        pairs[(a, b)] = ((indexes, crossed, lines) if had is None
                         else (had[0] | indexes, had[1] and crossed, had[2] | lines))
    adjacency: dict[str, list[tuple]] = {}
    for (a, b), (indexes, _, _) in pairs.items():
        adjacency.setdefault(a, []).append((b, indexes))
    for dsts in adjacency.values():
        dsts.sort(key=lambda d: pathfind.location_key(calls, d[0]))

    def one_index(indexes) -> int | None:
        """The argument position a TAINTS edge shows: an argument before the receiver, the lowest first."""
        known = sorted(i for i in indexes if isinstance(i, int) and i > 0)
        return known[0] if known else (None if any(i is None or i < 0 for i in indexes) else 0)

    labels = {s["uid"]: s["label"] for s in sources.values()}
    def between(a: str, b: str) -> list[int]:
        """The lines the value is on between `a` and `b`, without the two lines themselves being special."""
        return sorted(pairs[(a, b)][2])[:MAX_VIA] if (a, b) in pairs else []

    taints = [(labels.get(a, "CpgCall"), a, b,
               {"arg_index": one_index(indexes), "provenance": "inferred" if crossed else "proven",
                **({"via_lines": sorted(lines)[:MAX_VIA]} if lines else {})})
              for (a, b), (indexes, crossed, lines) in sorted(pairs.items())]

    order = sorted(sources.values(), key=lambda s: (str(s["file"] or ""), s["line"] or -1, str(s["name"] or ""),
                                                    s["uid"]))
    raw = []
    for s in order:
        objects: set = set()
        every = _search(s["uid"], adjacency, sinks, frozenset(), typed_sinks, objects)
        # A tainted object is one finding per function, not one per method called on it: `file.getName()`,
        # `file.exists()`, `file.getParent()` are the first of them.
        first: dict = {}
        for sink in sorted(objects, key=lambda u: pathfind.location_key(calls, u)):
            first.setdefault((sinks[sink], method_of_call.get(sink)), sink)
        for sink in objects - set(first.values()):
            del every[sink]
        if not every:
            continue
        clean = _search(s["uid"], adjacency, sinks, sanitizers, typed_sinks)
        home = _enclosing(s["function"], guard_of)
        for sink, path in every.items():
            path = clean.get(sink, path)
            sanitized = sink not in clean or sink in key_checked
            lines = [[]] + [between(a, b) for a, b in zip(path, path[1:])]
            if s["label"] == "CpgParameter":
                path, lines = path[1:], lines[1:]       # steps are calls; the parameter is the flow's source
            raw.append((pathfind._severity(sinks[sink]), sanitized, len(path), s, sink, path,
                        guard_of.get(home, "unknown") if home else "unknown", lines))

    # Rank: severity, then unsanitized first, then shorter, then where the sink and the origin are. The best flow
    # into each sink comes before any second flow into a sink already listed. Flows from a stored source come
    # after every flow from a request or a parameter, in the same order among themselves.
    raw.sort(key=lambda r: (-r[0], r[1], r[2], pathfind.location_key(calls, r[4]), str(r[3]["file"] or ""),
                            r[3]["line"] or -1, r[3]["uid"]))
    ordered = []
    for group in ([r for r in raw if r[3]["kind"] != "stored"], [r for r in raw if r[3]["kind"] == "stored"]):
        seen_sinks: set[str] = set()
        primary, secondary = [], []
        for r in group:
            (secondary if r[4] in seen_sinks else primary).append(r)
            seen_sinks.add(r[4])
        ordered += primary + secondary
    flows, edges = [], []
    for rank, (_, sanitized, _, s, sink, path, guarded, lines) in enumerate(ordered[:MAX_FLOWS]):
        uid = _flow_uid(scan_id, s["uid"], sink)
        flows.append({"uid": uid, "source_uid": s["uid"], "source_kind": s["kind"], "source_file": s["file"],
                      "source_line": s["line"], "source_name": s["name"], "source_function": s["function"],
                      "sink_uid": sink, "sink_category": sinks[sink], "sink_match": match_of[sink],
                      "sanitized": sanitized, "guarded": guarded, "path_uids": json.dumps(path),
                      "path_lines": json.dumps(lines), "n_steps": len(path), "rank": rank})
        edges.append(("STARTS_AT", uid, s["label"], s["uid"], {}))
        edges.append(("ENDS_AT", uid, "CpgCall", sink, {}))
        edges += [("STEP", uid, "CpgCall", u, {"i": i}) for i, u in enumerate(path)]
    return {"reads": {s["uid"] for s in order if s["kind"] == "request"},
            "params": [{"uid": s["uid"], "reads_input": True, "line": s["line"]}
                       for s in order if s["label"] == "CpgParameter"],
            "taints": taints, "flows": flows, "edges": edges, "n_flows_found": len(raw), "truncated": truncated}
