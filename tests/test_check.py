"""`orion check`: does the graph of one scan hold together? Each check is shown failing on a graph broken in
just that way: with scripted rows first, then on a real scan in Neo4j (opt-in)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from orion import check, cli, graph_build, graphdb
from orion.graph import overlay_store, scans
from tests.test_overlay_store import _q, small  # noqa: F401 -- fixture

NAMES = ["overlay_present", "flow_steps_resolve", "flow_steps_connected", "no_cross_scan_edges",
         "has_text_targets_exist", "param_edges_resolve", "counts_roll_up", "routes_valid", "calls_without_function"]


class FakeDB:
    """Answers a query with the rows of the first script key found in it, else with a zero count."""

    def __init__(self, script=None, status="complete", repos=1):
        self.script = dict(script or {})        # what a test scripts is looked up before the healthy answers
        healthy = {"r.overlay": [{"overlay": status, "repos": repos}], "f.path_uids": [], "properties(p)": [], "AS file": [],
                   "AS calls": [{"calls": 8, "n": 2}]}
        self.script.update({k: v for k, v in healthy.items() if k not in self.script})
        self.queries = []

    def run_cypher(self, scan_id, query, limit=50, **kwargs):
        assert scan_id == "sid" and "{scan_id:$scan_id}" in query and not graphdb._has_write_keyword(query)
        self.queries.append(query)
        rows = next((rows for key, rows in self.script.items() if key in query), [{"n": 0}])
        return rows if isinstance(rows, dict) else {"row_count": len(rows), "rows": rows[:limit]}

    def close(self):
        pass


def _flow(uid="f", path="abc", steps=None, **changes):
    steps = [{"i": i, "uid": u} for i, u in enumerate(path)] if steps is None else steps
    return {"uid": uid, "path_uids": json.dumps(list(path)), "steps": steps, "source_uid": path[0],
            "sink_uid": path[-1], "starts": [path[0]], "ends": [path[-1]], **changes}


def _run(script=None, **kwargs):
    return {c.name: c for c in check.run_checks(FakeDB(script, **kwargs), "sid")}


def test_a_healthy_scan():
    out = check.run_checks(FakeDB(), "sid")
    assert [c.name for c in out] == NAMES and all(c.ok for c in out)
    assert (out[-1].count, out[-1].detail) == (2, "2 of 8 calls (25.0%)")


def test_a_missing_step():
    flow = _flow(steps=[{"i": 0, "uid": "a"}, {"i": 2, "uid": "c"}])
    out = _run({"f.path_uids": [flow]})
    assert (out["flow_steps_resolve"].ok, out["flow_steps_resolve"].count) == (False, 1)
    assert all(c.ok for name, c in out.items() if name != "flow_steps_resolve")


@pytest.mark.parametrize("change", [{"starts": []}, {"ends": []}, {"ends": ["c", "c"]}, {"starts": [None]}, {"starts": ["b"]}])
def test_a_flow_starts_and_ends_at_one_call(change):
    assert _run({"f.path_uids": [_flow()]})["flow_steps_resolve"].ok
    assert _run({"f.path_uids": [_flow(**change)]})["flow_steps_resolve"].count == 1


def test_file_counts_are_recounted_by_sink_category_and_paths_are_escaped():
    says = {"file_path": "a\x1b[2J.js", "n_sinks": 1, "sink_counts": '{"sql": 1}'}
    out = _run({"RETURN properties(p) AS p": [{"p": says, "inside": []}],
                "AS category": [{"file": says["file_path"], "category": "code_exec", "n": 1}]})["counts_roll_up"]
    assert not out.ok and "code_exec" in out.detail and "sql" in out.detail
    assert "\x1b" not in out.detail and "rebuild with: orion scan <repo>" in out.detail


def test_more_flows_than_the_default_row_limit():
    flows = [_flow(str(i), "a", steps=[]) for i in range(120)]
    assert _run({"f.path_uids": flows})["flow_steps_resolve"].count == 120


def test_a_query_that_fails_is_a_failed_check():
    out = _run({"f.path_uids": {"error": "Boom: x"}})
    assert not out["flow_steps_resolve"].ok and "Boom: x" in out["flow_steps_resolve"].detail
    assert out["routes_valid"].ok


def test_without_an_overlay_nothing_else_is_claimed():
    [only] = check.run_checks(FakeDB(status=None), "sid")
    assert (only.name, only.ok) == ("overlay_present", False)
    [only] = check.run_checks(FakeDB({"r.overlay": []}), "sid")
    assert not only.ok


def _cli(monkeypatch, capsys, db, *flags):
    monkeypatch.setattr(graphdb, "GraphDB", lambda: db)
    code = cli.main(["check", "--scan-id", "sid", *flags])
    return code, capsys.readouterr().out


def test_cli(monkeypatch, capsys):
    code, out = _cli(monkeypatch, capsys, FakeDB())
    lines = out.splitlines()
    assert code == 0 and [line.split()[:2] for line in lines[:-1]] == [["ok", n] for n in NAMES[:-1]]
    assert lines[-1].startswith("calls_without_function") and "2 of 8 calls" in lines[-1]
    bad = FakeDB({"f.path_uids": [_flow(path="a", steps=[])]})
    code, out = _cli(monkeypatch, capsys, bad)
    assert code == 1 and [line.split()[:3] for line in out.splitlines() if line.startswith("FAIL")] == [
        ["FAIL", "flow_steps_resolve", "1"]]
    code, out = _cli(monkeypatch, capsys, bad, "--json")
    data = json.loads(out)
    assert code == 1 and data["scan_id"] == "sid" and data["ok"] is False
    assert [c["name"] for c in data["checks"]] == NAMES and set(data["checks"][0]) == {"name", "ok", "count", "detail"}


def test_cli_without_an_overlay(monkeypatch, capsys):
    code, out = _cli(monkeypatch, capsys, FakeDB(status=None))
    assert (code, out) == (1, "this scan has no overlay; rebuild it with: orion scan <repo>\n")


def test_cli_on_a_failed_overlay(monkeypatch, capsys):
    """The build cleared what it had written: one line with the reason and the cure, not a wall of failures."""
    db = FakeDB(status="error: RuntimeError: no room", repos=0)
    [only] = check.run_checks(db, "sid")
    assert (only.name, only.ok) == ("overlay_present", False)
    code, out = _cli(monkeypatch, capsys, db)
    assert code == 1 and len(out.splitlines()) == 1
    assert "no room" in out and "rebuild it with: orion scan <repo>" in out


@pytest.mark.parametrize("status", ["error: 3 mismatches", "error: link_text failed: X: y"])
def test_a_partial_overlay_gets_every_check(status):
    out = check.run_checks(FakeDB(status=status), "sid")
    assert [c.name for c in out] == NAMES and [c.name for c in out if not c.ok] == ["overlay_present"]


def test_cli_json_or_fingerprint(monkeypatch, capsys):
    with pytest.raises(SystemExit) as exc:
        _cli(monkeypatch, capsys, FakeDB(), "--json", "--fingerprint")
    assert exc.value.code == 2


def test_cli_fingerprint_of_an_unknown_scan(monkeypatch, capsys):
    monkeypatch.setattr(check, "fingerprint", lambda db, sid: {"nodes": {"CpgFile": 0}, "sha1": "x"})
    monkeypatch.setattr(graphdb, "GraphDB", FakeDB)
    assert cli.main(["check", "--scan-id", "sid", "--fingerprint"]) == 1
    out = capsys.readouterr()
    assert out.out == "" and "no scan sid" in out.err


def test_cli_when_neo4j_does_not_answer(monkeypatch, capsys):
    code, out = _cli(monkeypatch, capsys, FakeDB({"r.overlay": {"error": "ServiceUnavailable: down"}}))
    assert code == 1 and "ServiceUnavailable: down" in out and "no overlay" not in out


# ─────────────────────────────── live ───────────────────────────────
@pytest.fixture
def db(live_neo4j_writes):
    db = graphdb.GraphDB()
    yield db
    db.close()


@pytest.fixture
def scan(small, neo4j_driver):  # noqa: F811
    sid, _, plan = small
    scans.mark_building(sid, commit="c", profile="express")
    overlay_store.write(plan)
    _q(neo4j_driver, "CREATE (:Chunk {scan_id:$sid, file:'a.js', span:'a.js:1-9', text:'t'})", sid=sid)
    assert overlay_store.link_text(sid) == 1
    scans.mark_complete(sid, {}, overlay="complete")
    return sid


BREAKS = [
    ("overlay_present", "MATCH (r:Repo {scan_id:$sid}) DETACH DELETE r"),
    ("flow_steps_resolve", "MATCH (:CandidateFlow {scan_id:$sid})-[s:STEP]->() WITH s LIMIT 1 DELETE s"),
    ("flow_steps_resolve", "MATCH (:CandidateFlow {scan_id:$sid})-[s:ENDS_AT]->() WITH s LIMIT 1 DELETE s"),
    ("counts_roll_up", "MATCH (r {scan_id:$sid}) WHERE r:Repo OR r:Folder OR r:CpgFile AND r.file_path = 'a.js' "
                       "SET r.sink_counts = '{\"sql\": 1}'"),
    ("flow_steps_connected", "MATCH (f:CandidateFlow {scan_id:$sid}), (c:CpgCall {scan_id:$sid, name:'frob'}) "
                             "WITH f, c LIMIT 1 CREATE (f)-[:STEP {i: size(split(f.path_uids, ','))}]->(c)"),
    ("no_cross_scan_edges", "MATCH (c:CpgCall {scan_id:$sid, name:'eval'}) CREATE (:CpgCall {scan_id:$other, uid:'x'})-[:FLOWS_TO]->(c)"),
    ("has_text_targets_exist", "MATCH (c:Chunk {scan_id:$sid}) SET c.span = 'a.js:7-9'"),
    ("param_edges_resolve", "MATCH (:CpgMethod {scan_id:$sid})-[r:HAS_PARAM]->() DELETE r"),
    ("counts_roll_up", "MATCH (r:Repo {scan_id:$sid}) SET r.n_routes = r.n_routes + 1"),
    ("counts_roll_up", "MATCH (r {scan_id:$sid}) WHERE r:Repo OR r:Folder OR r:CpgFile AND r.file_path = 'a.js' "
                       "SET r.n_sinks = r.n_sinks + 1"),
    ("routes_valid", "MATCH (r:Route {scan_id:$sid}) SET r.guarded = 'maybe'"),
    ("routes_valid", "MATCH (r:Route {scan_id:$sid}), (c:CpgCall {scan_id:$sid, name:'eval'}) CREATE (r)-[:HANDLED_BY]->(c)"),
]


@pytest.mark.parametrize("name,cypher", BREAKS)
def test_each_check_catches_its_own_break(scan, db, neo4j_driver, scan_ids, name, cypher):
    healthy = check.run_checks(db, scan)
    assert [(c.name, c.detail) for c in healthy if not c.ok] == []
    _q(neo4j_driver, cypher, sid=scan, other=scan_ids("other"))
    failed = {c.name: c.count for c in check.run_checks(db, scan) if not c.ok}
    assert failed.get(name, 0) >= 1, failed


def test_nodegoat_two_builds_match(db, neo4j_driver, scan_ids, capsys):
    if not Path("fixtures/NodeGoat/cpg.bin").exists():
        pytest.skip("NodeGoat cpg.bin not present")
    sid, prints = scan_ids(), []
    for _ in range(2):
        graph_build.build("fixtures/NodeGoat", None, None, stream=True, scan_id=sid)
        prints.append(check.fingerprint(db, sid))
    assert prints[0] == prints[1] and prints[0]["relationships"]["FLOWS_TO"] == 217
    assert [(c.name, c.detail) for c in check.run_checks(db, sid) if not c.ok] == []
    capsys.readouterr()
    assert cli.main(["check", "--scan-id", sid, "--fingerprint"]) == 0
    assert json.loads(capsys.readouterr().out) == prints[0]
    _q(neo4j_driver, "MATCH (r:Route {scan_id:$sid}) WITH r LIMIT 1 SET r.line = r.line + 1", sid=sid)
    changed = check.fingerprint(db, sid)
    assert changed["nodes"] == prints[0]["nodes"] and changed["sha1"] != prints[0]["sha1"]
