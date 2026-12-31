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
def _tables(direct, *, closure=None, callee=None, slot=None, origins=(), roots=()):
    return {"direct": direct, "closure": closure or {}, "callee": callee or {}, "param_slot": slot or {},
            "origins": list(origins), "roots": list(roots)}


def test_the_walk_enters_a_callee_through_the_parameter_the_argument_binds_to():
    tables = _tables({"o": [("helper", 2)], "p2": [("sink", 1)], "p1": [("other", 1)]},
                     callee={"helper": "m"}, slot={("m", 1): "p1", ("m", 2): "p2"})
    edges, truncated = taintflow._walk(tables, ["o"])
    assert not truncated
    assert edges == {("o", "helper"): (frozenset({2}), False), ("helper", "sink"): (frozenset({1}), True)}


def test_the_walk_follows_a_call_result_and_a_captured_value():
    tables = _tables({"o": [("a", 1)], "a": [("b", 1)], "t": [("c", 1)]}, closure={"o": ["t"]})
    edges, _ = taintflow._walk(tables, ["o"])
    assert set(edges) == {("o", "a"), ("a", "b"), ("o", "c")}
    assert all(not crossed for _, crossed in edges.values())


def test_the_walk_stops_at_the_edge_limit(monkeypatch):
    monkeypatch.setattr(taintflow, "MAX_EDGES", 2)
    edges, truncated = taintflow._walk(_tables({"o": [("a", 1), ("b", 1), ("c", 1)]}), ["o"])
    assert truncated and len(edges) == 2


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
