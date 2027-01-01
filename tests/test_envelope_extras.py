"""The envelope's overlay extras: METHOD end lines, callback sites, method annotations.

They live in the ENVELOPE only: the normalized batch must not change. Both build paths (whole-graph
`project_graphson` and the streaming `build_envelope`) must produce them identically, and a resumed
stream build must not lose them. No JVM: GraphSON and segments are hand-built.
"""
from __future__ import annotations

import json
from collections import defaultdict

import pytest

from orion.graph import joern_adapter, profiles
from orion.graph import stream_build as S

SID = "s" * 40


def _v(vid, label, **props):
    return {"id": vid, "label": label, "properties": props}


def _e(label, out, out_label, in_, in_label):
    return {"label": label, "outV": out, "inV": in_, "outVLabel": out_label, "inVLabel": in_label}


# a.js:  function handler(req) {...}          lines 3-9
#        const h = <handler>                  an operator call holding a METHOD_REF: not a callback site
#        app.get("/x", isAuth)                a real call holding a METHOD_REF argument
GRAPHSON = {
    "vertices": [
        _v(1, "FILE", NAME="a.js"),
        _v(10, "METHOD", FULL_NAME="a.js::program", NAME=":program", FILENAME="a.js",
           LINE_NUMBER=1, LINE_NUMBER_END=20, IS_EXTERNAL=False),
        _v(20, "METHOD", FULL_NAME="a.js::handler", NAME="handler", FILENAME="a.js",
           LINE_NUMBER=3, LINE_NUMBER_END=9, IS_EXTERNAL=False),
        _v(21, "METHOD_PARAMETER_IN", NAME="req", INDEX=1, LINE_NUMBER=3, CODE="req"),
        _v(30, "CALL", METHOD_FULL_NAME="express:get", NAME="get", CODE='app.get("/x", isAuth)',
           LINE_NUMBER=12, COLUMN_NUMBER=2),
        _v(31, "LITERAL", CODE='"/x"', ARGUMENT_INDEX=1),
        _v(32, "METHOD_REF", METHOD_FULL_NAME="a.js::handler", CODE="isAuth", ARGUMENT_INDEX=2),
        _v(40, "CALL", METHOD_FULL_NAME="<operator>.assignment", NAME="<operator>.assignment",
           CODE="h = handler", LINE_NUMBER=11, COLUMN_NUMBER=2),
        _v(41, "METHOD_REF", METHOD_FULL_NAME="a.js::handler", CODE="handler", ARGUMENT_INDEX=2),
    ],
    "edges": [
        _e("AST", 20, "METHOD", 21, "METHOD_PARAMETER_IN"),
        _e("AST", 10, "METHOD", 30, "CALL"),
        _e("AST", 30, "CALL", 31, "LITERAL"),
        _e("AST", 30, "CALL", 32, "METHOD_REF"),
        _e("AST", 10, "METHOD", 40, "CALL"),
        _e("AST", 40, "CALL", 41, "METHOD_REF"),
        _e("ARGUMENT", 30, "CALL", 31, "LITERAL"),
        _e("ARGUMENT", 30, "CALL", 32, "METHOD_REF"),
        _e("ARGUMENT", 40, "CALL", 41, "METHOD_REF"),
        _e("CONTAINS", 10, "METHOD", 30, "CALL"),
        _e("CONTAINS", 10, "METHOD", 40, "CALL"),
    ],
}


def _annotated() -> dict:
    """Two annotated methods (names out of order), one of them declared under the same FULL_NAME twice,
    and a call whose METHOD_REF arguments are stored out of argument order."""
    return {
        "vertices": [
            _v(1, "FILE", NAME="A.java"),
            _v(10, "METHOD", FULL_NAME="A.list", NAME="list", FILENAME="A.java", LINE_NUMBER=1),
            _v(11, "ANNOTATION", NAME="PreAuthorize", FULL_NAME="x.PreAuthorize"),
            _v(12, "ANNOTATION", NAME="GetMapping", FULL_NAME="x.GetMapping"),
            _v(20, "METHOD", FULL_NAME="A.save", NAME="save", FILENAME="A.java", LINE_NUMBER=5),
            _v(21, "ANNOTATION", NAME="PostMapping", FULL_NAME="x.PostMapping"),
            _v(30, "METHOD", FULL_NAME="A.save", NAME="save", FILENAME="A.java", LINE_NUMBER=9),
            _v(31, "ANNOTATION", NAME="Audited", FULL_NAME="x.Audited"),
            _v(40, "METHOD", FULL_NAME="A.plain", NAME="plain", FILENAME="A.java", LINE_NUMBER=12),
            _v(41, "METHOD_PARAMETER_IN", NAME="p", INDEX=1, LINE_NUMBER=12, CODE="p"),
            _v(42, "ANNOTATION", NAME="RequestParam", FULL_NAME="x.RequestParam"),   # on the parameter
            _v(50, "CALL", METHOD_FULL_NAME="<unknownFullName>", NAME="use", CODE="use(a, b, k=c)",
               LINE_NUMBER=13, COLUMN_NUMBER=1),
            _v(51, "METHOD_REF", METHOD_FULL_NAME="A.kw", CODE="c", ARGUMENT_INDEX=-1, ORDER=3),
            _v(52, "METHOD_REF", METHOD_FULL_NAME="A.second", CODE="b", ARGUMENT_INDEX=2, ORDER=2),
            _v(53, "METHOD_REF", METHOD_FULL_NAME="A.first", CODE="a", ARGUMENT_INDEX=1, ORDER=1),
        ],
        "edges": [
            _e("AST", 10, "METHOD", 11, "ANNOTATION"), _e("AST", 10, "METHOD", 12, "ANNOTATION"),
            _e("AST", 20, "METHOD", 21, "ANNOTATION"), _e("AST", 30, "METHOD", 31, "ANNOTATION"),
            _e("AST", 40, "METHOD", 41, "METHOD_PARAMETER_IN"),
            _e("AST", 41, "METHOD_PARAMETER_IN", 42, "ANNOTATION"),
            _e("AST", 40, "METHOD", 50, "CALL"),
            *(_e("AST", 50, "CALL", i, "METHOD_REF") for i in (51, 52, 53)),
            *(_e("ARGUMENT", 50, "CALL", i, "METHOD_REF") for i in (51, 52, 53)),
        ],
    }


def _write_segments(path, g: dict) -> None:
    """The producer's segments.jsonl for a hand-built graph with no CALL->METHOD or cross-method
    edges. Methods are written in reverse, so nothing may depend on segment order."""
    parent = {e["inV"]: e["outV"] for e in g["edges"] if e["label"] == "AST"}
    label = {v["id"]: v["label"] for v in g["vertices"]}

    def owner(vid):
        while vid is not None and label[vid] != "METHOD":
            vid = parent.get(vid)
        return vid

    lines = [{"seg": -1, "files": [v for v in g["vertices"] if v["label"] == "FILE"]}]
    for n, mid in enumerate(sorted((i for i, l in label.items() if l == "METHOD"), reverse=True)):
        lines.append({
            "seg": n, "method_id": mid,
            "vertices": [v for v in g["vertices"] if owner(v["id"]) == mid],
            "edges": [e for e in g["edges"] if owner(e["outV"]) == owner(e["inV"]) == mid],
            "source_file": {"file_id": None}, "callsites": [], "call_edges": [],
            "cross_rd": [], "closure_targets": []})
    path.write_text("".join(json.dumps(l) + "\n" for l in lines))


def _extras(env: dict) -> tuple:
    ends = {n["id"]: n["props"].get("LINE_NUMBER_END") for n in env["nodes"] if n["label"] == "METHOD"}
    return env["callback_sites"], env["method_annotations"], ends


def test_envelope_carries_extras_and_batch_does_not():
    env = joern_adapter.project_graphson(GRAPHSON)
    m = next(n for n in env["nodes"] if n["label"] == "METHOD" and n["props"]["FULL_NAME"] == "a.js::handler")
    assert m["props"]["LINE_NUMBER_END"] == 9
    assert env["callback_sites"] == [{"call": 30, "method_refs": ["a.js::handler"], "arg_names": ["isAuth"]}]
    assert env["method_annotations"] == {}
    batch = joern_adapter.normalize(env, "s" * 40)
    method = next(p for label, p in batch.nodes if label == "CpgMethod" and p["full_name"] == "a.js::handler")
    assert "line_end" not in method and "LINE_NUMBER_END" not in method


def test_batch_is_the_same_without_the_extras():
    env = joern_adapter.project_graphson(GRAPHSON)
    bare = {"nodes": [{**n, "props": {k: v for k, v in n["props"].items() if k != "LINE_NUMBER_END"}}
                      for n in env["nodes"]],
            "edges": env["edges"], "entry_methods": env["entry_methods"]}
    a, b = joern_adapter.normalize(env, SID), joern_adapter.normalize(bare, SID)
    assert a.nodes == b.nodes and a.edges == b.edges


def test_uid_helpers_match_normalize():
    env = joern_adapter.project_graphson(GRAPHSON)
    batch = joern_adapter.normalize(env, "s" * 40)
    call = next(n for n in env["nodes"] if n["label"] == "CALL")
    assert joern_adapter.call_uid("s" * 40, call["props"]) in {p["uid"] for l, p in batch.nodes if l == "CpgCall"}
    param = next(n for n in env["nodes"] if n["label"] == "METHOD_PARAMETER_IN")
    assert [joern_adapter.param_uid(SID, param["props"])] == [
        p["uid"] for l, p in batch.nodes if l == "CpgParameter"]


def test_uid_rules_are_pinned():
    """The literal pre-helper rules, so a change in a helper cannot pass by changing normalize too."""
    from orion.graph.schema import synthesize_uid
    call = {"CODE": "f(x)", "NAME": "f", "LINE_NUMBER": 4, "COLUMN_NUMBER": 7, "file_path": "a.js"}
    assert joern_adapter.call_uid(SID, call) == synthesize_uid(SID, "CALL", "a.js", 4, 7, "f(x)")
    assert joern_adapter.call_uid(SID, {"NAME": "f", "file_path": "<empty>"}) == synthesize_uid(
        SID, "CALL", "<unknown>", 0, 0, "f")
    param = {"NAME": "req", "LINE_NUMBER": 3, "method_full_name": "a.js::h"}
    assert joern_adapter.param_uid(SID, param) == synthesize_uid(
        SID, "METHOD_PARAMETER_IN", "a.js::h", 3, 0, "req")
    assert joern_adapter.param_uid(SID, {"NAME": "req"}) == synthesize_uid(
        SID, "METHOD_PARAMETER_IN", "<param>", 0, 0, "req")


def test_argument_order_and_annotations():
    env = joern_adapter.project_graphson(_annotated())
    # Positional arguments by index; a named argument (index -1) comes after them.
    assert env["callback_sites"] == [
        {"call": 50, "method_refs": ["A.first", "A.second", "A.kw"], "arg_names": ["a", "b", "c"]}]
    # Sorted, merged per FULL_NAME; a parameter's annotation is not the method's.
    assert env["method_annotations"] == {
        "A.list": ["GetMapping", "PreAuthorize"], "A.save": ["Audited", "PostMapping"]}
    # The text is kept for the annotations that have one; these hand-built nodes carry no CODE.
    assert env["method_annotation_text"] == {}


def test_annotation_text_is_kept_per_method_and_survives_a_resume(tmp_path):
    graph = _annotated()
    code = "@PreAuthorize(\"hasRole('ADMIN')\")"
    graph["vertices"] = [_v(11, "ANNOTATION", NAME="PreAuthorize", FULL_NAME="x.PreAuthorize", CODE=code)
                         if v == _v(11, "ANNOTATION", NAME="PreAuthorize", FULL_NAME="x.PreAuthorize") else v
                         for v in graph["vertices"]]
    legacy = joern_adapter.project_graphson(graph, profile=profiles.EXPRESS)
    _write_segments(tmp_path / "segments.jsonl", graph)
    with pytest.raises(S.SimulatedCrash):
        S.build_envelope("unused", tmp_path, profiles.EXPRESS, queue_size=1, resume=True, simulate_crash_after=1)
    resumed = S.build_envelope("unused", tmp_path, profiles.EXPRESS, queue_size=1, resume=True)
    assert resumed["method_annotation_text"] == legacy["method_annotation_text"] == {"A.list": {"PreAuthorize": code}}


@pytest.mark.parametrize("graph", [GRAPHSON, _annotated()], ids=["js", "annotated"])
def test_stream_extras_equal_whole_graph_even_when_resumed(tmp_path, graph):
    legacy = joern_adapter.project_graphson(graph, profile=profiles.EXPRESS)
    _write_segments(tmp_path / "segments.jsonl", graph)     # resume=True reuses it: no producer run
    methods = sum(v["label"] == "METHOD" for v in graph["vertices"])
    for crash_after in range(1, methods + 1):               # every checkpoint, so before and after each fact
        with pytest.raises(S.SimulatedCrash):
            S.build_envelope("unused", tmp_path, profiles.EXPRESS, queue_size=1, resume=True,
                             simulate_crash_after=crash_after)
        resumed = S.build_envelope("unused", tmp_path, profiles.EXPRESS, queue_size=1, resume=True)
        assert _extras(resumed) == _extras(legacy)
        (tmp_path / "tables.json").unlink()
    fresh = S.build_envelope("unused", tmp_path, profiles.EXPRESS, resume=True)
    assert _extras(fresh) == _extras(legacy)


def test_tables_round_trip_the_extras(tmp_path):
    sites = [{"call": 30, "method_refs": ["a.js::handler"], "arg_names": ["isAuth"]}]
    annotations = defaultdict(set, {"A.list": {"PreAuthorize", "GetMapping"}})
    S._write_tables(tmp_path, 2, [], [], {}, {}, {}, {}, set(), set(), set(), sites, annotations)
    *_, got_sites, got_annotations = S._read_tables(tmp_path)
    assert got_sites == sites
    assert got_annotations == annotations
    got_annotations["B.new"].add("X")       # a resumed pass 1 keeps accumulating
