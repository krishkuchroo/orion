"""The overlay's flow level: what each CandidateFlow starts at, ends at and passes through.

`flow_level` works on plain dicts, so the same code serves a build (the batch) and a refresh (rows read
back from the graph). No JVM, no Neo4j.
"""
from __future__ import annotations

import copy
import json

from orion.graph import joern_adapter, overlay, pathfind, profiles
from tests.test_overlay_roles import SID, Env

CALLS = {
    "src": {"is_source": True, "sink_match": None, "is_sanitizer": False},
    "root": {"is_source": False, "sink_match": None, "is_sanitizer": False},
    "clean": {"is_source": False, "sink_match": None, "is_sanitizer": True},
    "mid": {"is_source": False, "sink_match": None, "is_sanitizer": False},
    "sink": {"is_source": False, "sink_match": "name", "is_sanitizer": False},
    "safe_sink": {"is_source": False, "sink_match": "text", "is_sanitizer": True},
}


def _flow(uid, *path):
    return {"uid": uid, "source_uid": path[0], "sink_uid": path[-1], "path_uids": list(path)}


def _props(*path, entry_of=None):
    return overlay.flow_level([_flow("f", *path)], CALLS, entry_of or {})[0]


def test_a_tainted_flow():
    entry_of = {"src": {"uid": "e", "guarded": "false"}, "sink": {"uid": "x", "guarded": "true"}}
    props, edges = overlay.flow_level([_flow("f", "src", "mid", "sink")], CALLS, entry_of)
    assert props == [{"uid": "f", "sanitized": False, "guarded": "false", "sink_match": "name",
                      "source_kind": "tainted"}]
    flow = ("CandidateFlow", {"uid": "f"}, "CpgCall")
    assert edges == [
        ("ENDS_AT", *flow, {"uid": "sink"}, {}),
        ("STARTS_AT", *flow, {"uid": "src"}, {}),
        ("STEP", *flow, {"uid": "src"}, {"i": 0}),
        ("STEP", *flow, {"uid": "mid"}, {"i": 1}),
        ("STEP", *flow, {"uid": "sink"}, {"i": 2}),
    ]


def test_a_source_that_is_not_tainted_is_an_entry_source():
    assert _props("root", "sink")[0]["source_kind"] == "entry"


def test_sanitizer_on_the_way_counts_and_at_the_sink_does_not():
    assert _props("src", "clean", "sink")[0]["sanitized"] is True
    assert _props("clean", "sink")[0]["sanitized"] is True
    assert _props("src", "safe_sink")[0]["sanitized"] is False
    assert _props("safe_sink")[0]["sanitized"] is False


def test_guarded_is_unknown_without_an_entry_point():
    assert _props("src", "sink")[0]["guarded"] == "unknown"
    assert _props("src", "sink", entry_of={"src": {"uid": "e"}})[0]["guarded"] == "unknown"
    assert _props("src", "sink", entry_of={"src": {"uid": "e", "guarded": "true"}})[0]["guarded"] == "true"


def test_a_missing_call_gets_no_edge_and_does_not_raise():
    props, edges = overlay.flow_level([_flow("f", "src", "gone", "sink")], CALLS, {})
    assert [(e[4]["uid"], e[5]["i"]) for e in edges if e[0] == "STEP"] == [("src", 0), ("sink", 2)]
    assert props[0]["sanitized"] is False
    props, edges = overlay.flow_level([_flow("f", "gone", "lost")], CALLS, {})
    assert edges == [] and props == [{"uid": "f", "sanitized": False, "guarded": "unknown",
                                      "sink_match": None, "source_kind": "entry"}]


def test_a_call_visited_twice_keeps_both_steps():
    _, edges = overlay.flow_level([_flow("f", "src", "mid", "src", "sink")], CALLS, {})
    assert [e[5]["i"] for e in edges if e[0] == "STEP" and e[4]["uid"] == "src"] == [0, 2]


def test_order_does_not_depend_on_the_input_and_inputs_are_untouched():
    flows = [_flow("g", "root", "sink"), _flow("f", *["src", *["mid"] * 11, "sink"])]
    before = copy.deepcopy(flows), copy.deepcopy(CALLS)
    a, b = overlay.flow_level(flows, CALLS, {}), overlay.flow_level(flows[::-1], CALLS, {})
    assert a == b
    assert [e[5]["i"] for e in a[1] if e[0] == "STEP" and e[2]["uid"] == "f"] == list(range(13))
    assert (flows, CALLS) == before


def test_build_plan_reads_the_batch_candidate_flows(tmp_path):
    """The real pathfind emits the flows; the plan annotates them and leaves them as they were."""
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"express": "4"}}))
    e = Env()
    e.method("a.js::show", "show", "a.js", 1, 9)
    src = e.call("frob", "frob(req.body.x)", "a.js", 2)
    mid = e.call("parseInt", "parseInt(y)", "a.js", 3)
    sink = e.call("eval", "eval(z)", "a.js", 4)
    e.flow(src, src, 1, "inferred")
    e.flow(src, mid, 1, "proven")
    e.flow(mid, sink, 1, "proven")
    for c in (src, mid, sink):
        e.edges.append({"label": "CONTAINS", "out": 1, "in": c})
    e.call("get", 'app.get("/x", isLoggedIn, ctl.show)', "r.js", 1)
    envelope = e.build()
    batch = joern_adapter.normalize(envelope, SID)
    # Without the pathfind stage (or after it failed) there are no flows, and that is fine.
    bare = overlay.build_plan(batch, envelope, profiles.EXPRESS, str(tmp_path))
    assert bare.flow_props == [] and not [x for x in bare.edges if x[1] == "CandidateFlow"]

    pathfind.pathfind(batch, profiles.EXPRESS)
    before = copy.deepcopy((batch.nodes, batch.edges))
    plan = overlay.build_plan(batch, envelope, profiles.EXPRESS, str(tmp_path))
    assert (batch.nodes, batch.edges) == before
    flows = {p["sink_uid"]: p for label, p in batch.nodes if label == "CandidateFlow"}
    flow = flows[e.uid(sink)]
    rows = {r["uid"]: r for r in plan.flow_props}
    assert set(rows) == {p["uid"] for p in flows.values()}
    assert rows[flow["uid"]]["sink_match"] == "name" and rows[flow["uid"]]["guarded"] == "true"
    assert ("STEP", "CandidateFlow", {"uid": flow["uid"], "scan_id": SID}, "CpgCall",
            {"uid": e.uid(sink), "scan_id": SID},
            {"i": len(json.loads(flow["path_uids"])) - 1, "scan_id": SID}) in plan.edges
