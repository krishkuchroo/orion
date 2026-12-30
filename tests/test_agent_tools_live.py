"""Every agent tool against a real NodeGoat scan (read-only). Skips without Neo4j, or without a NodeGoat scan that
has a complete overlay: set ORION_TEST_SCAN_ID to name one, else the newest is used."""
from __future__ import annotations

import os
import re

import pytest

from orion.agent import tools
from orion.lm import tools as lm_tools

REPO = os.path.realpath(os.path.join(os.path.dirname(__file__), "..", "fixtures", "NodeGoat"))


@pytest.fixture
def ctx(live_neo4j, neo4j_driver):
    from orion import config
    from orion.graphdb import GraphDB
    with neo4j_driver.session(database=config.NEO4J_DATABASE) as s:
        found = [r["id"] for r in s.run(
            "MATCH (r:OrionScan {overlay: 'complete'}) MATCH (p:Repo {scan_id: r.scan_id, name: 'NodeGoat'}) "
            "RETURN r.scan_id AS id ORDER BY r.built_at DESC")]
    scan_id = os.environ.get("ORION_TEST_SCAN_ID") or next(iter(found), None)
    if scan_id is None or not os.path.isdir(REPO):
        pytest.skip("needs the NodeGoat fixture and a scan of it with a complete overlay")
    db = GraphDB()
    yield tools.ToolContext(db=db, scan_id=scan_id, repo_path=REPO)
    db.close()


def ok(ctx, tool, /, **args):
    out = tools.call(ctx, tool, args)
    assert "error" not in out, (tool, args, out)
    if "rows" in out:
        assert out["row_count"] == len(out["rows"]) and isinstance(out["truncated"], bool)
    return out


def test_overview_adds_up(ctx):
    top = ok(ctx, "overview")
    assert (top["kind"], top["path"]) == ("repo", "") and top["counts"]["n_routes"] == 21
    paths = [c["path"] for c in top["children"]]
    assert "server.js" in paths and "app" in paths and "" not in paths and paths == sorted(paths)
    assert sum(ok(ctx, "overview", path=p)["counts"]["n_flows"] for p in paths) == top["counts"]["n_flows"]
    assert ok(ctx, "overview", path="app/routes/")["kind"] == "folder"
    one = ok(ctx, "overview", path="app/routes/index.js")
    assert one["kind"] == "file" and one["children"] == []


def test_functions(ctx):
    found = ok(ctx, "find_function", name="AllocationsDAO")["rows"][0]
    assert found["name"] == "AllocationsDAO" and found["is_entry"] is True
    assert ok(ctx, "callees", function=found["function"])["rows"]
    source = ok(ctx, "read_function", function="AllocationsDAO")
    assert source["start"] == found["line"] and "AllocationsDAO" in source["lines"]
    called = ok(ctx, "callees", function="app/routes/index.js::program:index", limit=1000)["rows"]
    own = next(r["function"] for r in called if r["external"] is False)
    assert any(r["in_function"] == "app/routes/index.js::program:index"
               for r in ok(ctx, "callers", function=own, limit=1000)["rows"])


def test_a_handler_assigned_to_a_property_goes_by_that_name(ctx):
    rows = ok(ctx, "find_function", name="validateLogin")["rows"]
    assert [(r["name"], r["function"]) for r in rows] == [
        ("validateLogin", "app/data/user-dao.js::program:UserDAO:<lambda>4")]
    ok(ctx, "callers", function="validateLogin")
    source = ok(ctx, "read_function", function="validateLogin")
    assert source["lines"].lstrip().startswith("this.validateLogin = (")
    # Every alias is what the source says: the first line of the function assigns it to that property.
    query = ("MATCH (m:CpgMethod {scan_id:$scan_id}) WHERE m.alias IS NOT NULL "
             "RETURN m.full_name AS function, m.alias AS alias")
    aliased = ctx.db.run_cypher(ctx.scan_id, query, limit=1000)["rows"]
    assert aliased
    for r in aliased:
        first = ok(ctx, "read_function", function=r["function"])["lines"].split("\n")[0]
        assert re.search(rf"\.{re.escape(r['alias'])}\s*=", first), (r, first)
    # Two files each have an `updateBenefits`, so the short name settles nothing.
    assert "matches 2 functions" in tools.call(ctx, "callers", {"function": "updateBenefits"})["error"]


def test_entry_points(ctx):
    rows = ok(ctx, "entry_points", limit=1000)["rows"]
    routes = [r for r in rows if r["kind"] == "route"]
    entries = [r for r in rows if r["kind"] == "entry"]
    assert len(routes) == 21 and entries
    assert not {r["function"] for r in routes} & {r["function"] for r in entries}
    split = [ok(ctx, "entry_points", guarded=g, limit=1000)["row_count"] for g in ("true", "false", "unknown")]
    assert sum(split) == len(rows)
    unguarded = ok(ctx, "entry_points", guarded="false", kind="route")["rows"]
    assert len(unguarded) == 8 and all(r["guards"] == [] for r in unguarded)


def test_sinks(ctx):
    counts = ok(ctx, "overview")["counts"]
    named = ok(ctx, "sinks", limit=1000)["rows"]
    assert len(named) == counts["n_sinks"] and all(r["match"] == "name" for r in named)
    assert named[0]["category"] == "code_exec" and named[-1]["category"] == "log"
    assert len(ok(ctx, "sinks", category="nosql")["rows"]) == counts["sink_counts"]["nosql"]


def test_every_flow_opens(ctx):
    rows = ok(ctx, "flows", limit=1000)["rows"]
    assert [r["rank"] for r in rows] == list(range(len(rows))) and rows[0]["flow_id"] == "F0"
    for row in rows:
        flow = ok(ctx, "flow", flow_id=row["flow_id"])
        assert {k: flow[k] for k in row} == row
        assert flow["steps"][-1]["role"] == "sink" and flow["steps"][-1]["uid"] == row["sink_uid"]
        assert [s["i"] for s in flow["steps"]] == list(range(len(flow["steps"])))
    assert "F0 to F" in tools.call(ctx, "flow", {"flow_id": f"F{len(rows)}"})["error"]


def test_flow_filters_keep_exactly_the_matching_flows(ctx):
    rows = ok(ctx, "flows", limit=1000)["rows"]
    values = [("category", c) for c in tools.REGISTRY["flows"].params["category"]["enum"]]
    values += [("sanitized", v) for v in (True, False)] + [("guarded", v) for v in ("true", "false", "unknown")]
    kept = 0
    for key, value in values:
        want = [r for r in rows if r[key] == value]
        assert ok(ctx, "flows", limit=1000, **{key: value})["rows"] == want, (key, value)
        kept += 0 < len(want) < len(rows)
    assert kept > 2         # some filters really cut the list
    both = [r for r in rows if r["category"] == "render" and r["guarded"] == "true"]
    assert ok(ctx, "flows", limit=1000, category="render", guarded="true")["rows"] == both


def test_a_flows_entry_is_only_about_its_source_function(ctx):
    kinds = set()
    for row in ok(ctx, "flows", limit=1000)["rows"]:
        flow = ok(ctx, "flow", flow_id=row["flow_id"])
        assert all(e["function"] == flow["steps"][0]["function"] for e in flow["entry"])
        assert len({e["kind"] for e in flow["entry"]}) <= 1
        kinds |= {e["kind"] for e in flow["entry"]}
    assert kinds == {"route", "entry"}


def test_overview_takes_an_absolute_path(ctx):
    assert ok(ctx, "overview", path=REPO + "/app") == ok(ctx, "overview", path="app")


def test_findings_and_the_raw_tools(ctx):
    ok(ctx, "findings")
    query = "MATCH (c:CpgCall {scan_id:$scan_id}) RETURN c.uid AS uid"
    assert ok(ctx, "run_cypher", query=query)["row_count"] == 15
    assert ok(ctx, "read_code", file="server.js", start=1, end=3) == lm_tools.read_code(REPO, "server.js", 1, 3)


def test_another_scan_is_out_of_reach(ctx):
    other = tools.ToolContext(db=ctx.db, scan_id="no-such-scan", repo_path=REPO)
    for name in tools.ALL:
        if name not in ("read_code", "run_cypher", "search_code"):
            args = {k: "F0" if k == "flow_id" else "x" for k, p in tools.REGISTRY[name].params.items() if p["required"]}
            assert "no overlay" in tools.call(other, name, args)["error"]


def test_search_code_names_the_function(ctx, monkeypatch):
    pytest.importorskip("sentence_transformers")
    from orion import embed
    try:
        embed._get_model()
    except RuntimeError as exc:
        pytest.skip(f"embedding model not available: {exc}")
    rows = ok(ctx, "search_code", text="where are user passwords checked at login")["rows"]
    assert len(rows) == 5 and all(r["function"] and r["start"] <= r["end"] and len(r["text"]) <= 600 for r in rows)


def test_findings_are_listed_and_counted_per_scan(live_neo4j_writes, neo4j_driver, scan_ids):
    from orion import config
    from orion.graphdb import GraphDB
    mine, other = scan_ids("a"), scan_ids("b")
    with neo4j_driver.session(database=config.NEO4J_DATABASE) as s:
        for sid, verdicts in ((mine, ("CONFIRM", "REJECT")), (other, ("CONFIRM",) * 5)):
            s.run("CREATE (:OrionScan {scan_id:$sid, overlay:'complete'}) CREATE (p:Repo {scan_id:$sid, uid:'r'}) "
                  "CREATE (p)-[:CONTAINS {scan_id:$sid}]->(d:Folder {scan_id:$sid, uid:'d', path:'app'}) "
                  "CREATE (d)-[:CONTAINS {scan_id:$sid}]->(:CpgFile {scan_id:$sid, uid:'f', file_path:'app/a.js'}) "
                  "CREATE (:Folder {scan_id:$sid, uid:'e', path:'app2'})", sid=sid).consume()
            for n, decision in enumerate(verdicts):
                s.run("CREATE (:Finding {scan_id:$sid, uid:$uid, n:$n, decision:$d, title:'t', file:$file, line:1, "
                      "cwe:'CWE-1', engine:'lm', run_id:'run', created:'2026'})", sid=sid, uid=str(n), n=n, d=decision,
                      file=("app/a.js", "app2/b.js")[n % 2]).consume()
    db = GraphDB()
    try:
        ctx = tools.ToolContext(db=db, scan_id=mine, repo_path="")
        assert [r["n"] for r in ok(ctx, "findings")["rows"]] == [0, 1]
        assert ok(ctx, "findings", decision="CONFIRM")["rows"] == [{
            "n": 0, "decision": "CONFIRM", "title": "t", "file": "app/a.js", "line": 1, "cwe": "CWE-1", "engine": "lm",
            "run_id": "run"}]
        assert [ok(ctx, "overview", path=p)["findings"] for p in ("", "app", "app/a.js", "app2")] == [2, 1, 1, 1]
    finally:
        db.close()
