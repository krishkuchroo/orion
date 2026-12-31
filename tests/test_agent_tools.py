"""The agent's ready-made graph tools, over a fake database: scope, arguments, errors and result shapes."""
from __future__ import annotations

import re

import pytest

from orion.agent import tools
from orion.graph import pathfind, profiles
from orion.graphdb import blank
from orion.lm import tools as lm_tools

NO_OVERLAY = {"error": "this scan has no overlay; rebuild it with: orion scan <repo>"}
HAS_OVERLAY = [{"overlay": "complete", "repos": 1}]

ARGS = {
    "overview": {"path": "app"}, "find_function": {"name": "save"}, "callers": {"function": "save"},
    "callees": {"function": "save"}, "entry_points": {}, "sinks": {"category": "sql"},
    "flows": {"category": "sql", "sanitized": False, "guarded": "false"}, "flow": {"flow_id": "F0"},
    "findings": {"decision": "CONFIRM"}, "search_code": {"text": "login"}, "read_function": {"function": "save"},
    "read_code": {"file": "a.js", "start": 1, "end": 2},
    "run_cypher": {"query": "MATCH (c:CpgCall {scan_id:$scan_id}) RETURN c.uid"},
}
SAVE = {"full_name": "a.js::save", "file": "a.js", "line": 2, "line_end": 4}
FLOW = {"rank": 0, "category": "sql", "source_kind": "tainted", "sanitized": False, "guarded": "unknown",
        "sink_match": "name", "source_uid": "u0", "sink_uid": "u2", "source_file": "a.js", "source_line": 1,
        "sink_file": "b.js", "sink_line": 9, "sink_code": "db.q(x)"}


class FakeDb:
    """Answers a query with the rows of the first script entry whose text is in it, and records the query."""

    def __init__(self, *script, overlay=HAS_OVERLAY):
        self.queries: list[str] = []
        self.script = [("OrionScan", overlay), *script]

    def run_cypher(self, scan_id, query, limit=50, **_):
        assert scan_id == "s1"
        self.queries.append(query)
        rows = next((rows for text, rows in self.script if text in query), [])
        if isinstance(rows, Exception):
            raise rows
        if isinstance(rows, dict):
            return rows
        return {"rows": [dict(r) for r in rows[:limit]], "row_count": min(len(rows), limit),
                "truncated": len(rows) > limit, "query_type": "r"}


def full_db(**kw):
    """Every tool gets far enough to run all of its queries."""
    return FakeDb(("AS full_name", [SAVE]), ("f.rank AS rank", [FLOW]),
                  ("s.i AS i", [{"i": 0, "uid": "u0", "file": "a.js", "function": "f", "line": 1, "code": "x",
                                 "is_sanitizer": False}]),
                  ("properties(p)", [{"path": "app", "props": {"summary": "s", "n_sinks": 1}}]), **kw)


def ctx(db, repo="", search=lambda text, scan_id, k=5: []):
    return tools.ToolContext(db=db, scan_id="s1", repo_path=str(repo), search=search)


@pytest.fixture
def repo(tmp_path):
    (tmp_path / "a.js").write_text("".join(f"line {i}\n" for i in range(1, 501)))
    return tmp_path


# ─────────────────────────────── scope and safety ───────────────────────────────
def test_registry_order_and_uniform_params():
    assert tools.ALL == ("overview", "find_function", "callers", "callees", "entry_points", "sinks", "flows", "flow",
                         "findings", "search_code", "read_function", "read_code", "run_cypher") == tuple(ARGS)
    assert tuple(tools.REGISTRY) == tools.ALL
    for name, spec in tools.REGISTRY.items():
        assert spec.name == name and spec.description
        for p in spec.params.values():
            assert p["type"] in ("string", "integer", "boolean") and p["description"]
            assert p["required"] is ("default" not in p)


def test_every_query_is_scoped(repo):
    for name in tools.ALL:
        fake = full_db()
        out = tools.call(ctx(fake, repo, lambda *a: [{"file": "a.js", "span": "a.js:1-2", "text": "t", "score": 1}]),
                         name, ARGS[name])
        assert "error" not in out, (name, out)
        assert all("{scan_id:$scan_id}" in q for q in fake.queries)
        for q in fake.queries:
            nodes = re.findall(r"\(\w*:[A-Z]\w*[^()]*\)", q)
            assert nodes and all("{scan_id:$scan_id}" in n for n in nodes), q
            q = q.removeprefix("EXPLAIN ")
            assert lm_tools.check_query(q) is None, (q, lm_tools.check_query(q))


@pytest.mark.parametrize("evil", ["x' OR 1=1 MATCH (n:CpgCall) RETURN n //\\", "x\\", "x\\' OR 1=1 MATCH (n) //",
                                  "\\u0027 OR 1=1 MATCH (n:CpgCall) RETURN n //", "\\\\u0027 OR 1=1 MATCH (n) //"])
@pytest.mark.parametrize("name, arg", [("find_function", "name"), ("callers", "function"), ("callees", "function"),
                                       ("read_function", "function"), ("overview", "path")])
def test_a_value_cannot_leave_its_literal(name, arg, evil):
    # The resolver answers with the same text as a full name, so it goes into the second query as well.
    fake = FakeDb(("AS full_name", [{**SAVE, "full_name": evil}]))
    tools.call(ctx(fake), name, {arg: evil})
    assert len(fake.queries) > 1
    for q in fake.queries:
        assert lm_tools.check_query(q) is None and "OR 1=1" not in blank(q)
        # Neo4j reads \\uXXXX inside a string, so every backslash of the value must arrive doubled.
        assert all(len(run) % 2 == 0 for run in re.findall(r"\\+(?=u)", q))


CONDITIONS = [
    ("flows", {"category": "sql"}, "f.sink_category = 'sql'"),
    ("flows", {"sanitized": False}, "f.sanitized = false"),
    ("flows", {"sanitized": True}, "f.sanitized = true"),
    ("flows", {"guarded": "false"}, "f.guarded = 'false'"),
    ("sinks", {}, "c.sink_match = 'name'"),
    ("sinks", {"match": "text"}, "c.sink_match = 'text'"),
    ("sinks", {"match": "any"}, "c.sink_match IS NOT NULL"),
    ("sinks", {"category": "sql"}, "c.sink_category = 'sql'"),
    ("findings", {"decision": "CONFIRM"}, "f.decision = 'CONFIRM'"),
    ("find_function", {"name": "save"}, "(m.full_name = 'save' OR toLower(m.name) CONTAINS toLower('save')"),
    ("callers", {"function": "save"}, "m.full_name = 'a.js::save'"),
    ("callees", {"function": "save"}, "f.full_name = 'a.js::save'"),
    ("flow", {"flow_id": "F3"}, "f.rank = 3"),
    ("overview", {"path": "app"}, "p.path = 'app'"),
    ("overview", {"path": "app"}, "f.file STARTS WITH 'app/'"),
]


@pytest.mark.parametrize("name, args, condition", CONDITIONS)
def test_an_argument_reaches_the_query(name, args, condition):
    db = full_db()
    assert "error" not in tools.call(ctx(db), name, args)
    found = [q for q in db.queries if condition in q]
    assert found and all(re.search(r"\bWHERE\b", q[:q.index(condition)]) for q in found)


def test_no_filter_means_no_condition():
    for name in ("flows", "findings"):
        db = full_db()
        tools.call(ctx(db), name, {})
        assert "WHERE" not in db.queries[-1]


def test_flow_asks_only_for_the_entry_of_its_source_function():
    db = full_db()
    tools.call(ctx(db), "flow", {"flow_id": "F0"})
    asked = {kind: [q for q in db.queries if f"'{kind}' AS kind" in q] for kind in ("route", "entry")}
    assert [len(q) for q in asked.values()] == [1, 1]
    assert all("m.full_name = 'f'" in q[0] for q in asked.values())


def test_missing_overlay_is_an_error_not_an_empty_list(repo):
    for name in tools.ALL:
        out = tools.call(ctx(full_db(overlay=[]), repo, lambda *a: [{"file": "a.js", "span": "a.js:1-2", "text": "t",
                                                                   "score": 1}]), name, ARGS[name])
        if name in ("read_code", "run_cypher", "search_code"):
            assert "error" not in out
        else:
            assert out == NO_OVERLAY, name
    # the scan is recorded, but was built before there was an overlay
    assert tools.call(ctx(FakeDb(overlay=[{"overlay": None, "repos": 0}])), "flows", {}) == NO_OVERLAY


def test_failed_overlay_names_the_rebuild():
    out = tools.call(ctx(FakeDb(overlay=[{"overlay": "error: boom", "repos": 0}])), "flows", {})
    assert "boom" in out["error"] and "orion scan <repo>" in out["error"]


def test_a_partial_overlay_is_a_warning(repo):
    state = "error: link_text failed: 2 mismatches"
    want = f"this scan's overlay is incomplete ({state}); rebuild it with: orion scan <repo>"

    def search(*_):
        return [{"file": "a.js", "span": "a.js:1-2", "text": "t", "score": 1}]
    for name in tools.ALL:
        out = tools.call(ctx(full_db(overlay=[{"overlay": state, "repos": 1}]), repo, search), name, ARGS[name])
        assert "error" not in out and out.get("warning") == (None if name in ("read_code", "run_cypher") else want)
        assert "warning" not in tools.call(ctx(full_db(), repo, search), name, ARGS[name])


@pytest.mark.parametrize("name, args", [
    ("flow", {"flow_id": 7}), ("flow", {"flow_id": "7"}), ("flow", {}), ("nope", {}), (None, {}), (["flows"], {}),
    ("flows", None), ("flows", []), ("flows", {"limit": "many"}), ("flows", {"limit": True}),
    ("flows", {"sanitized": "maybe"}), ("flows", {"guarded": "no"}), ("flows", {"colour": "red"}),
    ("flows", {"category": "sqli"}), ("find_function", {"name": ""}), ("sinks", {"match": "fuzzy"}),
    ("entry_points", {"kind": "door"}), ("read_code", {"file": "a.js"}), ("read_code", ARGS["read_code"]),
    ("run_cypher", {"query": "MATCH (n) DETACH DELETE n"}),
])
def test_bad_arguments_never_raise(name, args):
    out = tools.call(ctx(full_db()), name, args)
    assert isinstance(out["error"], str) and out["error"]
    assert set(out) <= {"error", "arguments", "example"}


@pytest.mark.parametrize("name, args", [
    ("flow", {"argument": {"flow_id": "F0"}}), ("flow", {}), ("flow", {"flow_id": "7"}), ("flow", None),
    ("flows", {"limit": "many"}), ("flows", {"guarded": "no"}), ("read_code", {"file": "a.js"})])
def test_a_bad_argument_error_shows_the_arguments_and_an_example(name, args):
    out = tools.call(ctx(full_db()), name, args)
    spec = tools.REGISTRY[name]
    assert out["arguments"] == spec.params and out["example"] == spec.example
    out["arguments"].clear(), out["example"].clear()
    assert spec.params and spec.example         # the caller got copies


def test_other_errors_carry_no_example():
    assert list(tools.call(ctx(FakeDb()), "callers", {"function": "x"})) == ["error"]
    assert list(tools.call(ctx(full_db()), "nope", {})) == ["error"]


def test_every_example_is_a_valid_call(repo):
    (repo / "src").mkdir()
    (repo / "src" / "db.js").write_text("x\n" * 60)
    for name, spec in tools.REGISTRY.items():
        assert spec.example is not None and set(spec.example) <= set(spec.params)
        out = tools.call(ctx(full_db(), repo, lambda *a: [{"file": "a.js", "span": "a.js:1-2", "text": "t", "score": 1}]),
                         name, spec.example)
        assert "error" not in out, (name, out)


def test_database_and_search_failures_are_short_errors():
    boom = RuntimeError("down\n" + "x" * 5000)
    for db in (FakeDb(("CandidateFlow", boom)), FakeDb(("CandidateFlow", {"error": "ClientError: " + "x" * 5000}))):
        out = tools.call(ctx(db), "flows", {})
        assert 0 < len(out["error"]) < 400 and "\n" not in out["error"]

    def search(*_):
        raise boom
    assert "down" in tools.call(ctx(FakeDb(), search=search), "search_code", {"text": "x"})["error"]
    timed_out = FakeDb(("CandidateFlow", {"error": "ClientError: Neo.ClientError.Transaction.TransactionTimedOut"}))
    assert "timed out" in tools.call(ctx(timed_out), "flows", {})["error"]


@pytest.mark.parametrize("asked, rows", [(0, 1), (-5, 1), (3, 3), ("3", 3), (10**9, 1000)])
def test_limit_is_clamped(asked, rows):
    db = FakeDb(("f.rank AS rank", [{**FLOW, "rank": i} for i in range(1200)]))
    out = tools.call(ctx(db), "flows", {"limit": asked})
    assert out["row_count"] == len(out["rows"]) == rows and out["truncated"] is True


# ─────────────────────────────── functions ───────────────────────────────
def test_ambiguous_function_lists_candidates():
    db = FakeDb(("AS full_name", [SAVE, {**SAVE, "full_name": "b.js::save"}]))
    out = tools.call(ctx(db), "callers", {"function": "save"})
    assert "error" in out and "a.js::save" in out["error"] and "b.js::save" in out["error"]
    assert "2 functions" in out["error"]
    db = FakeDb(("AS full_name", [{**SAVE, "full_name": f"{i:02}.js::save"} for i in range(13)]))
    out = tools.call(ctx(db), "callees", {"function": "save"})
    assert out["error"].index("13 functions") < out["error"].index("full name") < out["error"].index("00.js::save")
    assert "09.js::save" in out["error"] and "10.js::save" not in out["error"] and "3 more" in out["error"]


def test_a_full_name_wins_over_short_names():
    db = FakeDb(("AS full_name", [SAVE, {**SAVE, "full_name": "save"}]), ("AS in_function", []))
    assert tools.call(ctx(db), "callers", {"function": "save"}) == {"rows": [], "row_count": 0, "truncated": False}
    assert "m.full_name = 'save'" in db.queries[-1]


def test_a_property_name_finds_its_function():
    db = FakeDb(("AS full_name", [{**SAVE, "full_name": "a.js::<lambda>4"}]))
    tools.call(ctx(db), "callers", {"function": "validateLogin"})
    assert "m.alias = 'validateLogin'" in db.queries[1] and "m.full_name = 'a.js::<lambda>4'" in db.queries[2]
    two = FakeDb(("AS full_name", [{**SAVE, "full_name": f"{f}.js::<lambda>0"} for f in "ab"]))
    assert "matches 2 functions" in tools.call(ctx(two), "read_function", {"function": "update"})["error"]
    db = FakeDb()
    tools.call(ctx(db), "find_function", {"name": "validateLogin"})
    assert "toLower(m.alias) CONTAINS" in db.queries[1]


def test_unknown_function_is_an_error():
    assert "no function" in tools.call(ctx(FakeDb()), "callers", {"function": "x"})["error"]


def test_read_function(repo):
    out = tools.call(ctx(full_db(), repo), "read_function", {"function": "save"})
    assert out == {"file": "a.js", "start": 2, "end": 4, "lines": "line 2\nline 3\nline 4", "truncated": False}
    absolute = FakeDb(("AS full_name", [{**SAVE, "file": str(repo / "a.js"), "line_end": 300}]))
    out = tools.call(ctx(absolute, repo), "read_function", {"function": "save"})
    assert (out["file"], out["start"], out["end"], out["truncated"]) == ("a.js", 2, 201, True)


@pytest.mark.parametrize("row", [{"file": None, "line": None}, {"line": 9000, "line_end": 9001},
                                 {"file": "../a.js"}, {"file": "gone.js"}])
def test_read_function_without_source_is_an_error(repo, row):
    db = FakeDb(("AS full_name", [{**SAVE, **row}]))
    assert list(tools.call(ctx(db, repo), "read_function", {"function": "save"})) == ["error"]


# ─────────────────────────────── entry points and flows ───────────────────────────────
ROUTE = {"kind": "route", "uid": "r", "function": None, "file": "r.js", "line": 3, "route": "/x", "http_method": "GET",
         "guarded": "false", "guards": []}
ENTRY = {**ROUTE, "kind": "entry", "uid": "e", "function": "f", "route": None, "http_method": None}


def entries_db(*more):
    return FakeDb(*more, ("'route' AS kind", [ROUTE]), ("'entry' AS kind", [ENTRY]))


def test_entry_points_are_routes_then_the_rest():
    assert tools.call(ctx(entries_db()), "entry_points", {})["rows"] == [ROUTE, ENTRY]
    assert tools.call(ctx(entries_db()), "entry_points", {"kind": "route"})["rows"] == [ROUTE]
    assert tools.call(ctx(entries_db()), "entry_points", {"kind": "entry"})["rows"] == [ENTRY]
    assert tools.call(ctx(entries_db()), "entry_points", {"limit": 1}) == {
        "rows": [ROUTE], "row_count": 1, "truncated": True}
    for value in ("false", False):
        db = entries_db()
        tools.call(ctx(db), "entry_points", {"guarded": value})
        assert "r.guarded = 'false'" in db.queries[1] and "e.guarded = 'false'" in db.queries[2]


def test_flows_shape():
    out = tools.call(ctx(full_db()), "flows", {})
    assert out["rows"] == [{
        "flow_id": "F0", "rank": 0, "category": "sql", "source_kind": "tainted", "sanitized": False,
        "guarded": "unknown", "sink_match": "name", "source_uid": "u0", "sink_uid": "u2",
        "source": {"file": "a.js", "line": 1}, "sink": {"file": "b.js", "line": 9, "code": "db.q(x)"}}]


def _step(i, sanitizer=False):
    return {"i": i, "uid": f"u{i}", "file": "a.js", "function": "f", "line": i, "code": "c", "is_sanitizer": sanitizer}


def test_flow_roles_entry_and_guards():
    db = entries_db(("f.rank AS rank", [FLOW]), ("s.i AS i", [_step(0), _step(1, True), _step(2), _step(3, True)]))
    db.script[-2] = ("'route' AS kind", [{**ROUTE, "guards": ["b", "a"]}, {**ROUTE, "guards": ["a"]}])
    out = tools.call(ctx(db), "flow", {"flow_id": "F0"})
    assert [s["role"] for s in out["steps"]] == ["source", "sanitizer", "step", "sink"]
    assert set(out["steps"][0]) == {"i", "uid", "role", "file", "function", "line", "code"}
    assert [e["kind"] for e in out["entry"]] == ["route", "route"] and out["guards"] == ["a", "b"]
    assert out["flow_id"] == "F0" and "'entry' AS kind" not in " ".join(db.queries)


def test_flow_falls_back_to_the_entry_point_and_a_lone_step_is_the_sink():
    db = FakeDb(("f.rank AS rank", [FLOW]), ("s.i AS i", [_step(0)]), ("'entry' AS kind", [ENTRY]))
    out = tools.call(ctx(db), "flow", {"flow_id": "F0"})
    assert [s["role"] for s in out["steps"]] == ["sink"] and out["entry"] == [ENTRY] and out["guards"] == []


def test_unknown_flow_names_the_valid_range():
    db = FakeDb(("min(f.rank)", [{"low": 1, "high": 9}]))
    assert "F1 to F9" in tools.call(ctx(db), "flow", {"flow_id": "F0"})["error"]
    db = FakeDb(("min(f.rank)", [{"low": None, "high": None}]))
    assert "no flows" in tools.call(ctx(db), "flow", {"flow_id": "F0"})["error"]


def test_a_flow_without_steps_is_an_error():
    assert "steps" in tools.call(ctx(FakeDb(("f.rank AS rank", [FLOW]))), "flow", {"flow_id": "F0"})["error"]


def test_every_sink_category_is_accepted():
    for p in (profiles.EXPRESS, profiles.GENERIC):
        assert set(p.sink_hints) | set(profiles.LM_SINK_HINTS) <= set(pathfind._SINK_SEVERITY)
    assert set(tools.REGISTRY["sinks"].params["category"]["enum"]) == set(pathfind._SINK_SEVERITY)


# ─────────────────────────────── overview and search ───────────────────────────────
def test_overview_of_the_repo():
    many = [{"kind": "folder", "path": f"d{i:02}", "summary": "s"} for i in range(40)]
    db = FakeDb(("properties(p)", [{"path": "", "props": {"summary": "all", "n_sinks": 2, "name": "x",
                                                         "sink_counts": '{"sql": 2}'}}]),
                ("AS findings", [{"findings": 4}]), ("'folder' AS kind", many),
                ("'file' AS kind", [{"kind": "file", "path": "a.js", "summary": "f"}]))
    for path in ("", ".", "/", "./"):
        out = tools.call(ctx(db), "overview", {"path": path})
        assert (out["path"], out["kind"], out["summary"], out["findings"]) == ("", "repo", "all", 4)
        assert out["counts"] == {"n_sinks": 2, "sink_counts": {"sql": 2}}
        assert len(out["children"]) == 30 and out["truncated"] is True and out["children"][0]["path"] == "a.js"
    assert "(p:Repo " in db.queries[1]


def test_overview_of_an_unknown_path():
    assert "nope/x" in tools.call(ctx(FakeDb()), "overview", {"path": "nope/x"})["error"]


@pytest.mark.parametrize("path", ["..", "../x", "app/../../x", "/../x"])
def test_overview_does_not_answer_for_another_path(path):
    db = full_db()
    out = tools.call(ctx(db), "overview", {"path": path})
    assert list(out) == ["error"] and "outside" in out["error"] and len(db.queries) == 1


def test_overview_takes_the_repos_own_absolute_path(repo):
    for path, asked in ((str(repo), "(p:Repo "), (f"{repo}/", "(p:Repo "), (f"{repo}/app", "p.path = 'app'")):
        db = full_db()
        assert "error" not in tools.call(ctx(db, repo), "overview", {"path": path})
        assert asked in db.queries[1]


@pytest.mark.parametrize("stored", ["a.js", "absolute"])
def test_a_files_findings_are_counted_under_either_form_of_its_path(repo, stored):
    absolute = str(repo / "a.js")
    db = FakeDb(("(p:CpgFile ", [{"path": absolute if stored == "absolute" else "a.js", "props": {}}]))
    out = tools.call(ctx(db, repo), "overview", {"path": "a.js"})
    assert out["kind"] == "file"
    count = next(q for q in db.queries if "AS findings" in q)
    assert "f.file IN [" in count and "'a.js'" in count and f"'{absolute}'" in count


def test_an_overlay_check_that_fails_is_a_short_error():
    db = FakeDb(overlay={"error": "ClientError: " + "x" * 5000})
    out = tools.call(ctx(db), "flows", {})
    assert "could not run" in out["error"] and len(out["error"]) <= 303


def test_search_code_rows():
    hits = [{"file": "a:1.js", "span": "a:1.js:5-44", "text": "y" * 900, "score": 0.9},
            {"file": "a:1.js", "span": "a:1.js:5-44", "text": "y" * 900, "score": 0.9},
            {"file": "b.js", "span": "b.js:1-60", "text": "z", "score": 0.5}]
    db = FakeDb(("HAS_TEXT", [{"span": "a:1.js:5-44", "function": "f"}, {"span": "a:1.js:5-44", "function": "g"}]))
    out = tools.call(ctx(db, search=lambda text, scan_id, k: hits[:k]), "search_code", {"text": "q"})
    assert [r["function"] for r in out["rows"]] == ["f", "g", None] and out["truncated"] is False
    assert out["rows"][0] == {"file": "a:1.js", "start": 5, "end": 44, "function": "f", "score": 0.9, "text": "y" * 600}
    out = tools.call(ctx(db, search=lambda text, scan_id, k: hits[:k]), "search_code", {"text": "q", "k": 2})
    assert out["row_count"] == 2 and out["truncated"] is True


def test_search_code_without_an_index_is_an_error():
    assert "text index" in tools.call(ctx(FakeDb()), "search_code", {"text": "q"})["error"]
    indexed = FakeDb(("AS chunks", [{"chunks": 3}]))
    assert tools.call(ctx(indexed), "search_code", {"text": "q"})["rows"] == []


# ─────────────────────────────── the two tools that delegate ───────────────────────────────
def test_run_cypher_and_read_code_delegate(repo, monkeypatch):
    rows = [{"n": i} for i in range(20)]
    db = FakeDb(("RETURN c.uid", rows))
    out = tools.call(ctx(db), "run_cypher", ARGS["run_cypher"])
    assert out == {"rows": rows[:15], "row_count": 15, "truncated": True}
    assert tools.call(ctx(db, repo), "read_code", ARGS["read_code"]) == lm_tools.read_code(str(repo), "a.js", 1, 2)
    assert "unscoped" in tools.call(ctx(db), "run_cypher", {"query": "MATCH (c:CpgCall) RETURN c.uid"})["error"]


# ─────────────────────────────── the taint layer ───────────────────────────────
TAINT = ("taint_layer", [{"taint": True}])


def test_flow_tools_read_the_taint_layer_when_the_scan_has_one():
    db = full_db()
    tools.call(ctx(db), "flows", {})
    assert any("(f:CandidateFlow " in q for q in db.queries) and not any("TaintFlow" in q for q in db.queries)

    flow = {**FLOW, "source_kind": "request", "source_code": "req.query.id"}
    db = FakeDb(TAINT, ("f.rank AS rank", [flow]),
                ("s.i AS i", [{"i": 0, "uid": "u0", "file": "a.js", "function": "f", "line": 1, "code": "req.query.id",
                               "is_sanitizer": False},
                              {"i": 1, "uid": "u2", "file": "b.js", "function": "g", "line": 9, "code": "db.q(x)",
                               "is_sanitizer": False}]))
    out = tools.call(ctx(db), "flows", {"category": "sql"})
    assert out["rows"][0]["source"] == {"file": "a.js", "line": 1, "code": "req.query.id"}
    out = tools.call(ctx(db), "flow", {"flow_id": "F0"})
    assert [s["role"] for s in out["steps"]] == ["source", "sink"]
    flows = [q for q in db.queries if "f.rank AS rank" in q or "s.i AS i" in q]
    assert flows and all("(f:TaintFlow " in q and "CandidateFlow" not in q for q in flows)


def test_a_flow_shows_the_lines_the_value_was_on_before_each_step():
    """Assignments are not calls, so they are not steps: the flow keeps their lines beside the step."""
    flow = {**FLOW, "source_kind": "request", "source_code": "req.query.id"}
    steps = [{"i": 0, "uid": "u0", "file": "a.js", "function": "f", "line": 1, "code": "req.query.id",
              "is_sanitizer": False},
             {"i": 1, "uid": "u2", "file": "a.js", "function": "f", "line": 9, "code": "db.q(x)", "is_sanitizer": False}]
    db = FakeDb(TAINT, ("f.rank AS rank", [flow]), ("s.i AS i", steps),
                ("f.path_lines AS lines", [{"lines": "[[], [3, 5]]"}]))
    out = tools.call(ctx(db), "flow", {"flow_id": "F0"})
    assert "via_lines" not in out["steps"][0] and out["steps"][1]["via_lines"] == [3, 5]
    db = FakeDb(TAINT, ("f.rank AS rank", [flow]), ("s.i AS i", steps), ("f.path_lines AS lines", [{"lines": None}]))
    assert all("via_lines" not in s for s in tools.call(ctx(db), "flow", {"flow_id": "F0"})["steps"])


def test_a_flow_from_a_parameter_starts_in_the_parameters_function():
    flow = {**FLOW, "source_kind": "param", "source_code": "id", "source_uid": "p0"}
    db = FakeDb(TAINT, ("f.rank AS rank", [flow]), ("f.source_function AS function", [{"function": "a.js::handler"}]),
                ("s.i AS i", [{"i": 0, "uid": "u1", "file": "a.js", "function": "a.js::helper", "line": 4,
                               "code": "clean(id)", "is_sanitizer": True},
                              {"i": 1, "uid": "u2", "file": "b.js", "function": "g", "line": 9, "code": "db.q(x)",
                               "is_sanitizer": False}]))
    out = tools.call(ctx(db), "flow", {"flow_id": "F0"})
    assert [s["role"] for s in out["steps"]] == ["sanitizer", "sink"]       # the parameter is the source, not step 0
    assert out["source"]["code"] == "id"
    entry = [q for q in db.queries if "r.route AS route" in q or "e.route AS route" in q]
    assert entry and all("a.js::handler" in q and "a.js::helper" not in q for q in entry)
