"""The taint layer (graph/taintflow.py): where input is read, how a value travels, and the flows that come out.

No JVM, no Neo4j. The build-time half gets hand-built function segments in the shape Joern's producer writes;
the overlay half gets hand-built tables and an envelope. `tests/test_overlay_roles.py`'s `Env` builds the latter.
"""
from __future__ import annotations

import json

from orion.graph import joern_adapter, overlay, overlay_store, profiles, taintflow
from orion.graph import taint_summary as T
from tests.test_overlay_roles import SID, Env


class Seg:
    """One function's raw subgraph. Ids count up; `arg` hangs a node under a call at an argument index."""

    def __init__(self):
        self.vertices, self.edges, self._id = [], [], 0
        self.method = self.node("METHOD", FULL_NAME="a.js::f", NAME="f")

    def node(self, label, **props):
        self._id += 1
        self.vertices.append({"id": self._id, "label": label, "properties": props})
        return self._id

    def edge(self, label, out, in_):
        self.edges.append({"label": label, "outV": out, "inV": in_})

    def ident(self, name):
        return self.node("IDENTIFIER", NAME=name, CODE=name)

    def call(self, name, *args, receiver=None):
        """A real call (an operator when `name` starts with "<"); `args` take positions 1.., `receiver` 0."""
        cid = self.node("CALL", NAME=name.rsplit(".", 1)[-1], METHOD_FULL_NAME=name, CODE=name)
        for index, node in ([(0, receiver)] if receiver is not None else []) + list(enumerate(args, 1)):
            next(v for v in self.vertices if v["id"] == node)["properties"]["ARGUMENT_INDEX"] = index
            self.edge("ARGUMENT", cid, node)
        return cid

    def param(self, name, index=1):
        pid = self.node("METHOD_PARAMETER_IN", NAME=name, INDEX=index)
        self.edge("AST", self.method, pid)
        return pid

    def access(self, base, field):
        return self.call("<operator>.fieldAccess", base, self.node("FIELD_IDENTIFIER", CODE=field, CANONICAL_NAME=field))

    def rd(self, *chain):
        for a, b in zip(chain, chain[1:]):
            self.edge("REACHING_DEF", a, b)

    def sub(self):
        return {"vertices": self.vertices, "edges": self.edges}

    def tables(self, **kw):
        return taintflow.segment_tables(self.method, self.sub(), None, **kw)


# ─────────────────────────────── how a value travels ───────────────────────────────
def test_a_value_is_still_tainted_after_it_was_passed_to_a_call():
    """`x = p; log(x); query(x)`: the old walk stops at `log`; this one goes on to `query`."""
    s = Seg()
    p = s.param("p")
    x1, x2 = s.ident("x"), s.ident("x")
    log, query = s.call("log", x1), s.call("query", x2)
    s.rd(p, x1, x2)
    s.rd(x1, log)
    s.rd(x2, query)
    assert s.tables()["direct"][p] == [(log, 1), (query, 1)]
    verts, rd, arg_parent, arg_index, *_ = T._intra(s.sub())
    assert T._reach(p, rd, verts, arg_parent, arg_index) == {(log, 1)}        # the gap, as it stays in FLOWS_TO


def test_a_method_call_taints_its_receiver_and_not_its_other_arguments():
    """`parts.append(x); join(parts)` reaches `join`; `db.query(q)` with a tainted `db` does not taint `q`."""
    s = Seg()
    x, db = s.param("x", 1), s.param("db", 2)
    x1, parts1, parts2 = s.ident("x"), s.ident("parts"), s.ident("parts")
    append = s.call("list.append", x1, receiver=parts1)
    join = s.call("join", parts2)
    db1, q1, q2 = s.ident("db"), s.ident("q"), s.ident("q")
    query = s.call("db.query", q1, receiver=db1)
    send = s.call("send", q2)
    s.rd(x, x1, parts1, parts2)          # Joern links an argument to the call's other arguments
    s.rd(db, db1, q1, q2)
    direct = s.tables()["direct"]
    assert direct[x] == [(append, 0), (append, 1), (join, 1)]
    assert direct[db] == [(query, 0)] and send not in {c for c, _ in direct[db]}


def test_a_real_call_is_a_hop_and_a_nested_call_reaches_the_call_around_it():
    """`sink(clean(x))`: x reaches `clean` only; `clean`'s result reaches `sink`."""
    s = Seg()
    p = s.param("p")
    x = s.ident("x")
    clean = s.call("clean", x)
    sink = s.call("sink", clean)
    s.rd(p, x, clean)
    direct = s.tables()["direct"]
    assert direct[p] == [(clean, 1)]
    assert direct[clean] == [(sink, 1)]


# ─────────────────────────────── where input is read ───────────────────────────────
def test_the_outermost_access_on_the_request_object_is_the_read():
    s = Seg()
    inner = s.access(s.ident("req"), "query")
    outer = s.access(inner, "id")
    s.call("<operator>.assignment", s.ident("id"), outer)
    session = s.access(s.access(s.ident("req"), "session"), "user")
    s.call("<operator>.assignment", s.ident("u"), session)
    callee = s.access(s.ident("req"), "get")              # `req.get` in `req.get("host")`: no argument of anything
    get = s.call("req.get", s.node("LITERAL", CODE='"host"'), receiver=s.ident("req"))
    logout = s.call("req.logout", receiver=s.ident("req"))
    origins = {(o["node"], o["kind"]) for o in s.tables()["origins"]}
    assert origins == {(outer, "read"), (get, "call")}
    assert callee not in {n for n, _ in origins} and logout not in {n for n, _ in origins}


def test_a_local_called_request_is_not_the_request_object():
    s = Seg()
    s.call("<operator>.assignment", s.ident("request"), s.call("urllib.Request"))
    read = s.access(s.ident("request"), "data")
    s.call("<operator>.assignment", s.ident("d"), read)
    assert s.tables()["origins"] == []


def test_every_parameter_but_the_receiver_is_a_possible_origin():
    s = Seg()
    this, name = s.param("this", 0), s.param("name", 1)
    assert s.tables()["origins"] == [{"node": name, "kind": "param"}]
    assert s.tables()["params"] == {0: this, 1: name}


# ─────────────────────────────── the walk across functions ───────────────────────────────
def _tables(direct, *, closure=None, callee=None, slot=None, origins=(), roots=(), key_writes=(), key_checked=(),
            via=None, callbacks=None, field_writes=None, field_reads=None):
    return {"direct": direct, "closure": closure or {}, "callee": callee or {}, "param_slot": slot or {},
            "origins": list(origins), "roots": list(roots), "key_writes": list(key_writes),
            "key_checked": list(key_checked), "via": via or {}, "callbacks": callbacks or {},
            "field_writes": field_writes or {}, "field_reads": field_reads or {}}


def test_the_walk_enters_a_callee_through_the_parameter_the_argument_binds_to():
    tables = _tables({"o": [("helper", 2)], "p2": [("sink", 1)], "p1": [("other", 1)]},
                     callee={"helper": "m"}, slot={("m", 1): "p1", ("m", 2): "p2"})
    edges, truncated = taintflow._walk(tables, ["o"])
    assert not truncated
    none = frozenset()
    assert edges == {("o", "helper"): (frozenset({2}), False, none), ("helper", "sink"): (frozenset({1}), True, none)}


def test_the_walk_enters_a_function_passed_to_a_call_that_holds_the_value():
    """`keys.reduce((o, k) => { o[k] = 1 })`: the callback's parameters hold what `keys` held. A guess, so the
    edge is `crossed` (shown as "inferred")."""
    tables = _tables({"o": [("reduce", 0)], "k": [("write", 2)]}, slot={("cb", 1): "o1", ("cb", 2): "k"},
                     callbacks={"reduce": ["cb"]}, via={("k", "write"): (4, 5)})
    edges, _ = taintflow._walk(tables, ["o"])
    assert edges[("reduce", "write")] == (frozenset({2}), True, frozenset({4, 5}))
    assert ("reduce", "write") not in taintflow._walk({**tables, "callbacks": {}}, ["o"])[0]


def test_the_walk_follows_a_call_result_and_a_captured_value():
    tables = _tables({"o": [("a", 1)], "a": [("b", 1)], "t": [("c", 1)]}, closure={"o": ["t"]})
    edges, _ = taintflow._walk(tables, ["o"])
    assert set(edges) == {("o", "a"), ("a", "b"), ("o", "c")}
    assert all(not crossed for _, crossed, _ in edges.values())


def test_the_walk_goes_from_a_field_that_was_written_to_every_read_of_it():
    """`this.url = url` in one method, `fetch(this.url)` in another: a guess (two classes in one file can share
    a field name), so `crossed`."""
    tables = _tables({"read": [("fetch", 1)]}, field_writes={"o": [("a.js", "url")]},
                     field_reads={("a.js", "url"): ["read"], ("a.js", "other"): ["no"]})
    edges, _ = taintflow._walk(tables, ["o"])
    assert edges == {("o", "fetch"): (frozenset({1}), True, frozenset())}


def test_a_value_read_in_a_helper_goes_back_to_every_caller_but_an_argument_does_not():
    """`function id(req) { return req.query.id }` and `db.query(id(req))`: the read is in the helper, the sink
    in the caller. A value that came in as an argument does not go back out to the other callers."""
    tables = _tables({"call_a": [("sink_a", 1)], "call_b": [("sink_b", 1)], "o": [("call_a", 1)], "p": [("inner", 1)]},
                     callee={"call_a": "helper", "call_b": "helper"}, slot={("helper", 1): "p"})
    tables["returns"] = {"read": "helper", "inner": "helper"}
    up, _ = taintflow._walk(tables, ["read"])                  # starts in the helper: both callers have it
    assert set(up) == {("read", "sink_a"), ("read", "sink_b")} and all(crossed for _, crossed, _ in up.values())
    down, _ = taintflow._walk(tables, ["o"])                   # passed in by one caller: only that caller
    assert ("inner", "sink_b") not in down and ("o", "sink_b") not in down and ("call_a", "sink_a") in down


def test_a_function_says_which_of_its_own_values_it_returns():
    s = Seg()
    p = s.param("p")
    read = s.call("load")
    kept = s.ident("row")
    out = s.node("RETURN", CODE="return row")
    passed = s.node("RETURN", CODE="return p")
    s.rd(read, kept, out)
    s.rd(p, passed)
    assert s.tables()["returns"] == [read]                     # a returned parameter needs no rule


def test_the_walk_stops_at_the_edge_limit(monkeypatch):
    monkeypatch.setattr(taintflow, "MAX_EDGES", 2)
    edges, truncated = taintflow._walk(_tables({"o": [("a", 1), ("b", 1), ("c", 1)]}), ["o"])
    assert truncated and len(edges) == 2


# ─────────────────────────────── a value kept on the object ───────────────────────────────
def test_a_value_stored_in_a_field_and_the_reads_of_that_field():
    s = Seg()
    next(v for v in s.vertices if v["id"] == s.method)["properties"]["FILENAME"] = "a.js"
    url = s.param("url")
    value = s.ident("url")
    target = s.access(s.ident("this"), "url")
    s.call("<operator>.assignment", target, value)
    s.rd(url, value, target)
    read = s.access(s.ident("this"), "host")
    fetch = s.call("fetch", read)
    idle = s.access(s.ident("this"), "unused")             # read, but it goes nowhere
    s.call("<operator>.assignment", s.ident("x"), idle)
    t = s.tables()
    assert t["field_writes"] == {url: [("a.js", "url")]}
    assert t["field_reads"] == {("a.js", "host"): [read]} and t["direct"][read] == [(fetch, 1)]


def test_a_method_call_on_a_field_with_a_tainted_argument_stores_the_value():
    """`this.items.push(x)`: the list on the object now holds `x`."""
    s = Seg()
    next(v for v in s.vertices if v["id"] == s.method)["properties"]["FILENAME"] = "a.py"
    x = s.param("x")
    arg, items = s.ident("x"), s.access(s.ident("self"), "items")
    push = s.call("push", arg, receiver=items)
    s.rd(x, arg, items)
    assert s.tables()["field_writes"] == {x: [("a.py", "items")]}


# ─────────────────────────────── whose parameters are input ───────────────────────────────
def test_a_function_only_tests_or_itself_call_is_a_root():
    def method(name, path):
        return {"label": "METHOD", "properties": {"NAME": name, "FILENAME": path, "IS_EXTERNAL": False}}

    vertices = {1: method("merge", "lib/merge.js"), 2: method("helper", "lib/merge.js"),
                3: method("check", "test/merge.test.js"), 4: method("<lambda>0", "lib/index.js"),
                5: method("<lambda>1", "lib/index.js"), 6: method("<init>", "lib/Client.java")}
    full = {i: f"m{i}" for i in vertices}
    # merge: called by the test and by itself. helper: called by merge. check: a test. <lambda>0: exported.
    # <lambda>1: handed to a call. <init>: never called.
    roots = taintflow.root_functions(vertices, full, called={1, 2}, has_param={1, 2, 3, 4, 5, 6}, passed={"m5"},
                                     callgraph={3: {1}, 1: {1, 2}})
    assert roots == {"m1", "m4", "m6"}
    assert taintflow.root_functions(vertices, full, {1, 2}, {1, 2, 3, 4, 5, 6}, {"m5"}) == {"m4", "m6"}


def test_test_paths():
    yes = ["test/a.js", "src/__tests__/a.ts", "tests/unit/x.py", "pkg/test_x.py", "x_test.go", "a.spec.ts",
           "src/test/java/FooTest.java", "FooIT.java", "examples/run.js", "bench/mutable.js"]
    no = ["src/index.js", "lib/latest.js", "app/contest.py", "src/main/java/Attestation.java", "protest/a.js"]
    assert all(taintflow.is_test_path(p) for p in yes) and not any(taintflow.is_test_path(p) for p in no)


# ─────────────────────────────── a write under a key the caller chose ───────────────────────────────
def _index(s, base, key):
    return s.call("<operator>.indexAccess", base, key)


def test_a_tainted_key_of_a_write_two_levels_in_is_reached():
    """`obj[a][b] = v` with a key from outside can reach `__proto__`. `obj[k] = v` alone sets one property."""
    s = Seg()
    a, v = s.param("a"), s.param("v", 2)
    ka, value = s.ident("a"), s.ident("v")
    write = s.call("<operator>.assignment", _index(s, _index(s, s.ident("obj"), ka), s.ident("b")), value)
    flat_key = s.ident("a")
    flat = s.call("<operator>.assignment", _index(s, s.ident("obj"), flat_key), s.ident("v"))
    s.rd(a, ka, flat_key)
    s.rd(v, value)
    t = s.tables()
    assert t["direct"][a] == [(write, 2)] and t["key_writes"] == [write] and t["key_checked"] == []
    assert v not in t["direct"] and flat not in t["key_writes"]     # a tainted value under a key is not this sink


def test_every_key_on_the_way_to_the_write_counts_and_a_literal_key_does_not():
    """`obj[a][b].c = v`: either key can name `__proto__`. `obj[a]["x"] = v` has one key to choose."""
    s = Seg()
    a, b = s.param("a"), s.param("b", 2)
    ka, kb = s.ident("a"), s.ident("b")
    inner = _index(s, _index(s, s.ident("obj"), ka), kb)
    write = s.call("<operator>.assignment", s.access(inner, "c"), s.ident("v"))
    fixed = s.call("<operator>.assignment",
                   _index(s, _index(s, s.ident("obj"), s.ident("a")), s.node("LITERAL", CODE='"x"')), s.ident("v"))
    s.rd(a, ka)
    s.rd(b, kb)
    t = s.tables()
    assert t["direct"][a] == [(write, 2)] and t["direct"][b] == [(write, 2)] and t["key_writes"] == [write]
    assert fixed not in t["key_writes"]


def test_a_write_into_an_object_that_was_read_under_a_key_counts():
    """`t = t[k]` in a loop, then `t[k] = v`: the walk goes one level in each time round."""
    s = Seg()
    keys = s.param("keys")
    read = _index(s, s.ident("keys"), s.ident("i"))
    k = s.ident("k")
    s.call("<operator>.assignment", k, read)
    s.call("<operator>.assignment", s.ident("t"), _index(s, s.ident("t"), s.ident("k")))      # t = t[k]
    write = s.call("<operator>.assignment", _index(s, s.ident("t"), s.ident("k")), s.ident("v"))
    other = s.call("<operator>.assignment", _index(s, s.ident("u"), s.ident("k")), s.ident("v"))
    s.rd(keys, read, k)
    t = s.tables()
    # Joern draws no REACHING_DEF edge into the key of `t[k]`: it is found by the variable's name.
    assert t["direct"][keys] == [(write, 2)] and t["key_writes"] == [write] and other not in t["key_writes"]


def test_a_recursive_merge_and_a_reduce_callback_walk_into_the_object():
    s = Seg()
    next(v for v in s.vertices if v["id"] == s.method)["properties"]["NAME"] = "merge"
    a, k = s.param("a"), s.param("k", 2)
    write = s.call("<operator>.assignment", _index(s, s.ident("a"), s.ident("k")), s.ident("v"))
    s.call("merge", _index(s, s.ident("a"), s.ident("k")), s.ident("b"))                       # merge(a[k], b)
    local = s.call("<operator>.assignment", _index(s, s.ident("tmp"), s.ident("k")), s.ident("v"))
    assert s.tables()["key_writes"] == [write] and local not in s.tables()["key_writes"]

    r = Seg()                                                   # (o, k) => o[k] || (o[k] = {})
    r.param("o")
    kept = r.call("<operator>.assignment", _index(r, r.ident("o"), r.ident("k")), r.ident("fresh"))
    out = r.node("RETURN", CODE="return o[k]")
    back = _index(r, r.ident("o"), r.ident("k"))
    next(v for v in r.vertices if v["id"] == back)["properties"]["ARGUMENT_INDEX"] = 1
    r.edge("ARGUMENT", out, back)
    assert r.tables()["key_writes"] == [kept]


def test_the_lines_between_an_entry_and_what_it_reaches_are_kept():
    """`x = p` on line 2, `y = x` on line 3, `run(y)` on line 4: the value was on 2 and 3 before the call."""
    s = Seg()
    p = s.param("p")
    x, y = s.node("IDENTIFIER", NAME="x", LINE_NUMBER=2), s.node("IDENTIFIER", NAME="y", LINE_NUMBER=3)
    use = s.node("IDENTIFIER", NAME="y", LINE_NUMBER=4)
    run = s.call("run", use)
    s.rd(p, x, y, use)
    assert s.tables()["via"] == {(p, run): (2, 3, 4)}


def test_one_operand_of_a_comparison_does_not_taint_the_other():
    """Joern links `a` to `b` in `a === b`. Only an assignment moves a value across."""
    s = Seg()
    a = s.param("a")
    left, right, later = s.ident("a"), s.ident("b"), s.ident("b")
    s.call("<operator>.equals", left, right)
    sink = s.call("query", later)
    s.rd(a, left, right, later)
    assert a not in s.tables()["direct"]
    target, value = s.ident("x"), s.ident("a")
    s.call("<operator>.assignment", target, value)
    use = s.ident("x")
    run = s.call("run", use)
    s.rd(a, value, target, use)
    assert s.tables()["direct"][a] == [(run, 1)] and sink not in [c for c, _ in s.tables()["direct"][a]]


def test_a_read_under_a_tainted_key_is_not_a_write():
    s = Seg()
    k = s.param("k")
    key = s.ident("k")
    s.call("<operator>.assignment", s.ident("x"), _index(s, s.ident("obj"), key))
    s.rd(k, key)
    t = s.tables()
    assert k not in t["direct"] and t["key_writes"] == []


def test_a_function_that_names_proto_has_checked_its_key_writes():
    s = Seg()
    k = s.param("k")
    key = s.ident("k")
    write = s.call("<operator>.assignment", _index(s, _index(s, s.ident("obj"), key), s.ident("j")), s.ident("v"))
    s.call("<operator>.equals", s.ident("k"), s.node("LITERAL", CODE="'__proto__'"))
    s.rd(k, key)
    assert s.tables()["key_checked"] == [write]



# ─────────────────────────────── the plan ───────────────────────────────
def _layer(env: Env, tables: dict, repo, *, sources=(), guards=None):
    envelope = env.build()
    batch = joern_adapter.normalize(envelope, SID)
    calls = {p["uid"]: p for label, p in batch.nodes if label == "CpgCall"}
    methods = {p["full_name"]: p for label, p in batch.nodes if label == "CpgMethod"}
    rows = overlay._call_props(calls, batch, profiles.role_vocab(profiles.EXPRESS, repo))
    uid_of = {n["id"]: joern_adapter.call_uid(SID, n["props"]) for n in envelope["nodes"] if n["label"] == "CALL"}
    return taintflow.plan(SID, tables, envelope=envelope, uid_of=uid_of, param_uid=joern_adapter.param_uid,
                          calls=calls, call_rows=rows, methods=methods, method_of_call={},
                          source_methods=set(sources), guard_of=guards or {})


def test_a_flow_runs_from_the_read_to_the_sink(tmp_path):
    e = Env()
    read = e.call("<operator>.fieldAccess", "req.query.id", line=3)
    log = e.call("debug", "debug(id)", line=4)
    sink = e.call("query", "db.query(sql)", line=5)
    tables = _tables({read: [(log, 1), (sink, 1)]}, origins=[{"node": read, "kind": "read"}])
    out = _layer(e, tables, tmp_path)
    (flow,) = out["flows"]
    assert (flow["source_uid"], flow["sink_uid"], flow["sink_category"]) == (e.uid(read), e.uid(sink), "sql")
    assert (flow["source_kind"], flow["source_line"], flow["sanitized"], flow["rank"]) == ("request", 3, False, 0)
    assert json.loads(flow["path_uids"]) == [e.uid(read), e.uid(sink)]
    assert out["reads"] == {e.uid(read)}
    assert ("CpgCall", e.uid(read), e.uid(sink), {"arg_index": 1, "provenance": "proven"}) in out["taints"]
    assert [x[0] for x in out["edges"]] == ["STARTS_AT", "ENDS_AT", "STEP", "STEP"]
    assert json.loads(flow["path_lines"]) == [[], []]


def test_a_flow_says_which_lines_the_value_was_on_between_its_steps(tmp_path):
    e = Env()
    e.method("a.js::handler", "handler", "a.js", line=1)
    props = e.param("a.js::handler", "id", line=1)
    pid = next(n["id"] for n in e.nodes if n["props"] is props)
    build = e.call("format", "format(id)", path="a.js", line=4)
    sink = e.call("eval", "eval(code)", path="a.js", line=9)
    tables = _tables({pid: [(build, 1)], build: [(sink, 1)]}, origins=[{"node": pid, "kind": "param"}],
                     via={(pid, build): (2, 3), (build, sink): (6, 7)})
    out = _layer(e, tables, tmp_path, sources={"a.js::handler"})
    (flow,) = out["flows"]
    assert json.loads(flow["path_uids"]) == [e.uid(build), e.uid(sink)]
    assert json.loads(flow["path_lines"]) == [[2, 3], [6, 7]]          # into step 0, then into step 1
    assert ("CpgCall", e.uid(build), e.uid(sink),
            {"arg_index": 1, "provenance": "proven", "via_lines": [6, 7]}) in out["taints"]


def test_a_sink_reached_only_as_the_receiver_is_no_flow(tmp_path):
    e = Env()
    read = e.call("<operator>.fieldAccess", "req.body.q", line=1)
    sink = e.call("query", "q.query(sql)", line=2)
    out = _layer(e, _tables({read: [(sink, 0)]}, origins=[{"node": read, "kind": "read"}]), tmp_path)
    assert out["flows"] == [] and out["reads"] == {e.uid(read)} and len(out["taints"]) == 1


def test_sanitized_only_when_every_path_passes_a_sanitizer(tmp_path):
    e = Env()
    read = e.call("<operator>.fieldAccess", "req.query.id", line=1)
    clean = e.call("parseInt", "parseInt(id)", line=2)
    safe = e.call("query", "db.query(a)", line=3)
    both = e.call("query", "db.query(b)", line=4)
    tables = _tables({read: [(clean, 1), (both, 1)], clean: [(safe, 1), (both, 1)]},
                     origins=[{"node": read, "kind": "read"}])
    flows = {f["sink_uid"]: f for f in _layer(e, tables, tmp_path)["flows"]}
    assert flows[e.uid(safe)]["sanitized"] is True
    assert json.loads(flows[e.uid(safe)]["path_uids"]) == [e.uid(read), e.uid(clean), e.uid(safe)]
    assert flows[e.uid(both)]["sanitized"] is False            # one way round the sanitizer is enough
    assert flows[e.uid(both)]["rank"] < flows[e.uid(safe)]["rank"]


def test_a_parameter_is_input_only_in_a_handler_entry_function_or_uncalled_constructor(tmp_path):
    e = Env()
    for full in ("a.js::handler", "a.js::helper", "a.js::Client.<init>"):
        e.method(full, full.rsplit(":", 1)[-1], "a.js", line=1)
    owners = {"id": "a.js::handler", "req": "a.js::handler", "x": "a.js::helper", "url": "a.js::Client.<init>"}
    ids = {}
    for name, full in owners.items():
        props = e.param(full, name, line=2)
        ids[name] = next(n["id"] for n in e.nodes if n["props"] is props)
    sink = e.call("eval", "eval(code)", path="a.js", line=5)
    tables = _tables({i: [(sink, 1)] for i in ids.values()},
                     origins=[{"node": i, "kind": "param"} for i in ids.values()], roots=["a.js::Client.<init>"])
    out = _layer(e, tables, tmp_path, sources={"a.js::handler"}, guards={"a.js::handler": "false"})
    # `x` belongs to a helper, and `req` is the request object: what is read out of it is the origin.
    assert sorted(f["source_name"] for f in out["flows"]) == ["id", "url"]
    by_name = {f["source_name"]: f for f in out["flows"]}
    flow = by_name["id"]
    assert (flow["source_kind"], flow["source_function"], flow["guarded"]) == ("param", "a.js::handler", "false")
    assert by_name["url"]["guarded"] == "unknown"
    assert json.loads(flow["path_uids"]) == [e.uid(sink)]                      # the parameter is not a step
    assert {"uid": flow["source_uid"], "reads_input": True, "line": 2} in out["params"] and len(out["params"]) == 2
    assert ("STARTS_AT", flow["uid"], "CpgParameter", flow["source_uid"], {}) in out["edges"]
    assert ("CpgParameter", flow["source_uid"], e.uid(sink), {"arg_index": 1, "provenance": "proven"}) in out["taints"]


def test_the_best_flow_into_each_sink_is_listed_before_a_second_one(tmp_path):
    e = Env()
    a = e.call("<operator>.fieldAccess", "req.query.a", line=1)
    b = e.call("<operator>.fieldAccess", "req.query.b", line=2)
    low = e.call("redirect", "res.redirect(u)", line=3)
    high = e.call("eval", "eval(code)", line=4)
    tables = _tables({a: [(high, 1), (low, 1)], b: [(high, 1)]},
                     origins=[{"node": a, "kind": "read"}, {"node": b, "kind": "read"}])
    ranked = [(f["sink_category"], f["source_line"]) for f in _layer(e, tables, tmp_path)["flows"]]
    assert ranked == [("code_exec", 1), ("redirect", 1), ("code_exec", 2)]


def test_a_sink_known_by_its_type_counts_when_the_object_is_tainted(tmp_path):
    """`root.child(value).exists()`: the path object is built from input. A sink known by its name still needs
    the value as an argument."""
    e = Env()
    read = e.call("<operator>.fieldAccess", "req.query.icon", path="A.java", line=1)
    exists = e.call("exists", "file.exists()", path="A.java", line=2, full="hudson.FilePath.exists:boolean()")
    query = e.call("query", "q.query(sql)", path="A.java", line=3)
    tables = _tables({read: [(exists, 0), (query, 0)]}, origins=[{"node": read, "kind": "read"}])
    envelope = e.build()
    envelope["taint_tables"] = tables
    plan = overlay.build_plan(joern_adapter.normalize(envelope, SID), envelope, profiles.GENERIC, str(tmp_path))
    flows = [p for label, p in plan.nodes if label == "TaintFlow"]
    assert [(f["sink_uid"], f["sink_category"]) for f in flows] == [(e.uid(exists), "path")]


def test_a_tainted_object_is_one_flow_per_function_not_one_per_method_called_on_it(tmp_path):
    e = Env()
    e.method("A.show", "show", "A.java", line=1)
    read = e.call("<operator>.fieldAccess", "req.query.icon", path="A.java", line=1)
    full = "hudson.FilePath.{}:boolean()"
    first = e.call("exists", "file.exists()", path="A.java", line=2, full=full.format("exists"))
    e.call("getName", "file.getName()", path="A.java", line=3, full=full.format("getName"))
    taken = e.call("child", "root.child(name)", path="A.java", line=4, full=full.format("child"))
    tables = _tables({read: [(first, 0), (first + 1, 0), (taken, 1)]}, origins=[{"node": read, "kind": "read"}])
    envelope = e.build()
    batch = joern_adapter.normalize(envelope, SID)
    calls = {p["uid"]: p for label, p in batch.nodes if label == "CpgCall"}
    rows = overlay._call_props(calls, batch, profiles.role_vocab(profiles.GENERIC, tmp_path))
    uid_of = {n["id"]: joern_adapter.call_uid(SID, n["props"]) for n in envelope["nodes"] if n["label"] == "CALL"}
    out = taintflow.plan(SID, tables, envelope=envelope, uid_of=uid_of, param_uid=joern_adapter.param_uid,
                         calls=calls, call_rows=rows, methods={}, method_of_call={u: "A.show" for u in calls},
                         source_methods=set(), guard_of={}, typed_sinks=frozenset(calls))
    # The object: only its first use. The call that takes the value as an argument: always.
    assert sorted(f["sink_uid"] for f in out["flows"]) == sorted([e.uid(first), e.uid(taken)])


def test_a_stored_source_starts_flows_ranked_after_the_others(tmp_path):
    """A database row or another service's answer is input too, but less surely the caller's."""
    e = Env()
    read = e.call("<operator>.fieldAccess", "req.query.id", line=1)
    row = e.call("fetchone", "cur.fetchone()", line=2)
    low = e.call("redirect", "res.redirect(u)", line=3)
    high = e.call("eval", "eval(code)", line=4)
    tables = _tables({read: [(low, 1)], row: [(high, 1)]}, origins=[{"node": read, "kind": "read"}])
    envelope = e.build()
    batch = joern_adapter.normalize(envelope, SID)
    calls = {p["uid"]: p for label, p in batch.nodes if label == "CpgCall"}
    rows = overlay._call_props(calls, batch, profiles.role_vocab(profiles.EXPRESS, tmp_path))
    uid_of = {n["id"]: joern_adapter.call_uid(SID, n["props"]) for n in envelope["nodes"] if n["label"] == "CALL"}

    def run(stored):
        return taintflow.plan(SID, tables, envelope=envelope, uid_of=uid_of, param_uid=joern_adapter.param_uid,
                              calls=calls, call_rows=rows, methods={}, method_of_call={}, source_methods=set(),
                              guard_of={}, stored=frozenset(stored))

    assert [f["source_kind"] for f in run(())["flows"]] == ["request"]
    out = run({e.uid(row)})
    # eval is the more severe sink, yet the request flow is listed first.
    assert [(f["source_kind"], f["sink_category"], f["rank"]) for f in out["flows"]] == [
        ("request", "redirect", 0), ("stored", "code_exec", 1)]
    assert out["reads"] == {e.uid(read)}                       # `reads_input` stays for what the caller sent


def test_the_overlay_names_the_stored_sources_from_the_role_vocabulary(tmp_path):
    e = Env()
    row = e.call("fetchone", "cur.fetchone()", line=2)
    get = e.call("get", "cache.get(k)", line=3)                # too plain a name to be one
    sink = e.call("eval", "eval(code)", line=4)
    envelope = e.build()
    envelope["taint_tables"] = _tables({row: [(sink, 1)], get: [(sink, 1)]})
    plan = overlay.build_plan(joern_adapter.normalize(envelope, SID), envelope, profiles.EXPRESS, str(tmp_path))
    flows = [p for label, p in plan.nodes if label == "TaintFlow"]
    assert [(f["source_kind"], f["source_uid"]) for f in flows] == [("stored", e.uid(row))]
    assert all(r["reads_input"] is False for r in plan.call_props)


def test_a_plain_name_is_a_stored_source_only_when_the_call_names_the_store():
    full = "pymongo.py:<module>.MongoClient.<member>(auth2).<member>(users).find"
    assert overlay.names_stored("mongo~find", "find", "db.users.find({})", full)
    assert not overlay.names_stored("mongo~find", "find", "items.find(x => x.ok)", "<unknownFullName>")
    assert not overlay.names_stored("mongo~find", "aggregate", "db.users.aggregate([])", full)
    assert overlay.names_stored("fetchone", "fetchone", "cur.fetchone()", "")


def test_a_key_write_is_a_prototype_pollution_sink_in_javascript_only(tmp_path):
    def run(path, checked=()):
        e = Env()
        read = e.call("<operator>.fieldAccess", "req.body.key", path=path, line=1)
        write = e.call("<operator>.assignment", "obj[key] = value", path=path, line=2)
        tables = _tables({read: [(write, 2)]}, origins=[{"node": read, "kind": "read"}], key_writes=[write],
                         key_checked=[write] if checked else [])
        return e, read, write, _layer(e, tables, tmp_path)

    e, read, write, out = run("lib/set.js")
    (flow,) = out["flows"]
    assert (flow["sink_uid"], flow["sink_category"], flow["sink_match"]) == (e.uid(write), "prototype_pollution", "key_write")
    assert flow["sanitized"] is False and json.loads(flow["path_uids"]) == [e.uid(read), e.uid(write)]
    assert ("CpgCall", e.uid(read), e.uid(write), {"arg_index": 2, "provenance": "proven"}) in out["taints"]

    assert run("lib/set.js", checked=True)[3]["flows"][0]["sanitized"] is True     # the function names __proto__
    e, read, write, out = run("lib/set.py")                                        # a dict key is not a prototype
    assert out["flows"] == [] and out["taints"] == []


def test_enclosing_finds_the_handler_a_callback_is_nested_in():
    known = {"app.js::program:<lambda>0": "true", "app.py:<module>.view": "false"}
    assert taintflow._enclosing("app.js::program:<lambda>0:<lambda>1", known) == "app.js::program:<lambda>0"
    assert taintflow._enclosing("app.py:<module>.view.inner", known) == "app.py:<module>.view"
    assert taintflow._enclosing("other.js::program:f", known) is None and taintflow._enclosing(None, known) is None


# ─────────────────────────────── inside the overlay plan ───────────────────────────────
def test_the_overlay_plan_carries_the_layer_only_when_the_build_gave_tables(tmp_path):
    def env():
        e = Env()
        read = e.call("<operator>.fieldAccess", "req.query.id", line=3)
        sink = e.call("eval", "eval(id)", line=4)
        return e, read, sink

    e, read, sink = env()
    envelope = e.build()
    without = overlay.build_plan(joern_adapter.normalize(envelope, SID), envelope, profiles.EXPRESS, str(tmp_path))
    assert not [n for n in without.nodes if n[0] == "TaintFlow"] and without.param_props == []
    assert "taint_layer" not in next(p for label, p in without.nodes if label == "Repo")
    assert all(r["reads_input"] is False for r in without.call_props)

    envelope["taint_tables"] = _tables({read: [(sink, 1)]}, origins=[{"node": read, "kind": "read"}])
    plan = overlay.build_plan(joern_adapter.normalize(envelope, SID), envelope, profiles.EXPRESS, str(tmp_path))
    assert next(p for label, p in plan.nodes if label == "Repo")["taint_layer"] is True
    (flow,) = [p for label, p in plan.nodes if label == "TaintFlow"]
    assert flow["sink_category"] == "code_exec" and flow["scan_id"] == SID
    assert {r["uid"] for r in plan.call_props if r["reads_input"]} == {e.uid(read)}
    taints = [edge for edge in plan.edges if edge[0] == "TAINTS"]
    assert [(edge[1], edge[3]) for edge in taints] == [("CpgCall", "CpgCall")]
    assert {label for label, _ in plan.nodes} <= set(overlay_store.OVERLAY_LABELS)
    assert {edge[0] for edge in plan.edges} <= set(overlay_store.OVERLAY_RELS)
    assert set(flow) - {"scan_id"} >= {"uid", "rank", "source_uid", "sink_uid", "path_uids", "sanitized", "guarded"}
