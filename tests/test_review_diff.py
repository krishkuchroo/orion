"""Comparing two graphs (review/diff.py), over two fake scans."""
from __future__ import annotations

import pytest

from orion.graph import diffmap
from orion.review import diff, identity
from tests.test_diffmap import RENAME_A_TO_B

REPO = ""


def call(uid, file, line, name, code=None):
    return {"uid": uid, "file": file, "line": line, "column": 1, "name": name, "code": code or f"{name}()"}


def route(uid, method, path, guarded, guards=(), file="routes/index.js", line=10, function=None):
    return {"kind": "route", "uid": uid, "function": function, "file": file, "line": line, "route": path,
            "http_method": method, "guarded": guarded, "guards": list(guards)}


def entry(uid, function, file, line=1, guarded="unknown", guards=()):
    return {"kind": "entry", "uid": uid, "function": function, "file": file, "line": line, "route": None,
            "http_method": None, "guarded": guarded, "guards": list(guards)}


def flow(rank, source_uid, sink_uid, category="command", sanitized=False, file="a.js", line=9):
    return {"flow_id": f"F{rank}", "rank": rank, "category": category, "source_kind": "request",
            "sanitized": sanitized, "guarded": "unknown", "sink_match": "name", "source_uid": source_uid,
            "sink_uid": sink_uid, "source": {"file": file, "line": 3},
            "sink": {"file": file, "line": line, "code": "exec(cmd)"}}


def sink(uid, file, line, category="command", code="exec(cmd)"):
    return {"uid": uid, "category": category, "match": "name", "file": file, "line": line, "code": code,
            "reachable": True}


class Fake:
    """scan -> {"calls", "entry_points", "flows", "sinks"}; stands in for the database and the tools."""

    def __init__(self, **scans):
        self.scans = scans
        self.truncated: set[tuple[str, str]] = set()
        self.errors: dict[tuple[str, str], str] = {}


@pytest.fixture(autouse=True)
def fake_tools(monkeypatch):
    def tool(ctx, name, args):
        if (ctx.scan_id, name) in ctx.db.errors:
            return {"error": ctx.db.errors[(ctx.scan_id, name)]}
        if name == "flow":
            found = next(f for f in ctx.db.scans[ctx.scan_id]["flows"] if f["flow_id"] == args["flow_id"])
            return {**found, "steps": [{"i": 0}], "entry": [], "guards": []}
        rows = ctx.db.scans[ctx.scan_id].get(name, [])
        return {"rows": rows, "row_count": len(rows), "truncated": (ctx.scan_id, name) in ctx.db.truncated}

    monkeypatch.setattr(diff.tools, "call", tool)
    monkeypatch.setattr(identity, "call_rows", lambda db, scan: db.scans[scan].get("calls", []))


def scan(calls=(), entry_points=(), flows=(), sinks=()):
    return {"calls": list(calls), "entry_points": list(entry_points), "flows": list(flows), "sinks": list(sinks)}


def kinds(d):
    return [c.kind for c in d.changes]


BASE = scan(calls=[call("b1", "a.js", 3, "query"), call("b2", "a.js", 9, "exec")],
            entry_points=[route("r1", "GET", "/dashboard", "true", ["isLoggedIn"], function="a.js::program:dash"),
                          entry("e1", "a.js::program:main", "a.js")],
            flows=[flow(0, "b1", "b2", sanitized=True)], sinks=[sink("b2", "a.js", 9)])
SAME = scan(calls=[call("h1", "a.js", 3, "query"), call("h2", "a.js", 9, "exec")],
            entry_points=[route("q1", "GET", "/dashboard", "true", ["isLoggedIn"], function="a.js::program:dash"),
                          entry("f1", "a.js::program:main", "a.js")],
            flows=[flow(0, "h1", "h2", sanitized=True)], sinks=[sink("h2", "a.js", 9)])


def test_identical_scans_have_no_changes():
    assert diff.compare(Fake(b=BASE, h=SAME), "b", "h", [], REPO).changes == []


def test_the_same_scan_twice_has_no_changes():
    assert diff.compare(Fake(b=BASE), "b", "b", [], REPO).changes == []


def test_a_pure_rename_reports_nothing():
    head = scan(calls=[call("h1", "b.js", 3, "query"), call("h2", "b.js", 9, "exec")],
                entry_points=[route("q1", "GET", "/dashboard", "true", ["isLoggedIn"], file="b.js",
                                    function="b.js::program:dash"),
                              entry("f1", "b.js::program:main", "b.js")],
                flows=[flow(0, "h1", "h2", sanitized=True, file="b.js")], sinks=[sink("h2", "b.js", 9)])
    assert diff.compare(Fake(b=BASE, h=head), "b", "h", diffmap.parse_u0(RENAME_A_TO_B), REPO).changes == []


def test_a_route_that_loses_its_guard_reports_both_kinds_once():
    head = {**SAME, "entry_points": [route("q1", "GET", "/dashboard", "false", [], function="a.js::program:dash"),
                                      SAME["entry_points"][1]]}
    d = diff.compare(Fake(b=BASE, h=head), "b", "h", [], REPO)
    assert sorted(kinds(d)) == ["removed_guard", "unguarded_entry_point"]
    assert all(c.title == "GET /dashboard" and c.severity == "high" for c in d.changes)
    assert "isLoggedIn" in next(c for c in d.changes if c.kind == "removed_guard").detail
    assert d.counts == {"unguarded_entry_point": 1, "removed_guard": 1}


def test_a_route_whose_registration_only_moved_lines_reports_nothing():
    head = {**SAME, "entry_points": [route("q1", "GET", "/dashboard", "true", ["isLoggedIn"], line=44,
                                           function="a.js::program:dash"), SAME["entry_points"][1]]}
    assert diff.compare(Fake(b=BASE, h=head), "b", "h", [], REPO).changes == []


def test_true_to_unknown_reports_nothing():
    head = {**SAME, "entry_points": [route("q1", "GET", "/dashboard", "unknown", [], function="a.js::program:dash"),
                                      SAME["entry_points"][1]]}
    assert diff.compare(Fake(b=BASE, h=head), "b", "h", [], REPO).changes == []


def test_unknown_guard_state_is_never_unguarded():
    base = scan(entry_points=[route("r1", "GET", "/a", "true", ["auth"]), entry("e1", "m", "a.js", guarded="true",
                                                                                 guards=["auth"])])
    head = scan(entry_points=[route("q1", "GET", "/a", "unknown"), entry("f1", "m", "a.js"),
                              route("q2", "POST", "/new", "unknown"), entry("f2", "fresh", "a.js")])
    got = {c.kind for c in diff.compare(Fake(b=base, h=head), "b", "h", [], REPO).changes}
    assert "unguarded_entry_point" not in got and "removed_guard" not in got
    assert got == {"new_entry_point"}


def test_a_new_unguarded_route_is_one_unguarded_entry_point():
    head = {**SAME, "entry_points": SAME["entry_points"] + [route("q9", "POST", "/run", "false", line=30)]}
    d = diff.compare(Fake(b=BASE, h=head), "b", "h", [], REPO)
    assert kinds(d) == ["unguarded_entry_point"] and d.changes[0].title == "POST /run" and d.changes[0].line == 30


def test_a_new_guarded_route_and_a_new_entry_function_are_new_entry_points():
    head = {**SAME, "entry_points": SAME["entry_points"] + [route("q9", "POST", "/run", "true", ["auth"]),
                                                             entry("f9", "a.js::program:job", "a.js", 50)]}
    d = diff.compare(Fake(b=BASE, h=head), "b", "h", [], REPO)
    assert kinds(d) == ["new_entry_point", "new_entry_point"] and {c.severity for c in d.changes} == {"low"}
    assert {c.title for c in d.changes} == {"POST /run", "a.js::program:job"}


def test_a_removed_sanitizer():
    head = {**SAME, "flows": [flow(0, "h1", "h2", sanitized=False)]}
    d = diff.compare(Fake(b=BASE, h=head), "b", "h", [], REPO)
    assert kinds(d) == ["removed_sanitizer"] and d.changes[0].severity == "high"
    assert d.changes[0].head["steps"] and d.changes[0].base["flow_id"] == "F0"


@pytest.mark.parametrize("category", sorted(diff.pathfind._SINK_SEVERITY))
def test_new_flow_severity_follows_the_sink_category(category):
    level = diff.pathfind._SINK_SEVERITY[category]
    assert diff.flow_severity(category) == ("high" if level >= 4 else "medium" if level == 3 else "low")


def test_a_new_flow_is_not_also_a_new_sink():
    head = {**SAME, "calls": SAME["calls"] + [call("h3", "a.js", 20, "query"), call("h4", "a.js", 21, "exec")],
            "flows": SAME["flows"] + [flow(1, "h3", "h4", line=21)],
            "sinks": SAME["sinks"] + [sink("h4", "a.js", 21)]}
    d = diff.compare(Fake(b=BASE, h=head), "b", "h", [], REPO)
    assert kinds(d) == ["new_flow"]
    c = d.changes[0]
    assert (c.file, c.line, c.severity) == ("a.js", 21, diff.flow_severity("command")) and c.head["steps"]


def test_a_new_sink_with_no_flow():
    head = {**SAME, "calls": SAME["calls"] + [call("h4", "a.js", 21, "exec")],
            "sinks": SAME["sinks"] + [sink("h4", "a.js", 21)]}
    d = diff.compare(Fake(b=BASE, h=head), "b", "h", [], REPO)
    assert kinds(d) == ["new_sink"] and d.changes[0].severity == "low"


def test_changes_are_ordered_by_severity_then_file_then_line():
    head = {**SAME, "calls": SAME["calls"] + [call("h4", "a.js", 2, "exec")],
            "sinks": SAME["sinks"] + [sink("h4", "a.js", 2)],
            "entry_points": SAME["entry_points"] + [route("q9", "POST", "/run", "false", file="z.js", line=5),
                                                     route("q8", "POST", "/go", "false", file="b.js", line=7)]}
    d = diff.compare(Fake(b=BASE, h=head), "b", "h", [], REPO)
    assert [(c.severity, c.file) for c in d.changes] == [("high", "b.js"), ("high", "z.js"), ("low", "a.js")]


def test_a_cut_list_reports_no_new_items_and_says_so():
    fake = Fake(b=BASE, h={**SAME, "flows": SAME["flows"] + [flow(1, "x", "y")],
                           "entry_points": [route("q1", "GET", "/dashboard", "false", [],
                                                  function="a.js::program:dash")]})
    fake.truncated.add(("b", "flows"))
    d = diff.compare(fake, "b", "h", [], REPO)
    assert "new_flow" not in kinds(d) and "unguarded_entry_point" in kinds(d)
    assert any("flows" in w for w in d.warnings)


def test_a_tool_error_is_not_a_clean_review():
    fake = Fake(b=BASE, h=SAME)
    fake.errors[("h", "flows")] = "this scan has no overlay"
    with pytest.raises(diff.ReviewError, match="no overlay"):
        diff.compare(fake, "b", "h", [], REPO)
