"""Findings in the graph: one `Finding` per verdict of a run, tied to its flow and its sink call."""
from __future__ import annotations

import hashlib
from datetime import datetime
from pathlib import Path

import pytest

from orion import cli, graph_build
from orion.contracts import Lead, Verdict
from orion.graph import findings_store, overlay_store, persist
from orion.ui import runs
from tests.test_cli_engine import _fake_lead, _repo, _stub_env
from tests.test_overlay_store import _q, _small_plan, small  # noqa: F401 -- fixture
from tests.test_scan_record import repo  # noqa: F401 -- fixture: Express repo + tiny Joern envelope


def _verdict(index, text="t", decision="CONFIRM", **lead):
    return Verdict(Lead(index=index, shape="A", text=text, evidence="", confidence="HIGH", **lead), decision, "because")


def test_rows():
    text = "SQL injection in the search page: " + "x" * 200
    a, b = findings_store.rows("s", "r", "claude", [
        _verdict(3, text, source_uid="u1", sink_uid="u2", file="a.js", line=4, function="show", cwe="CWE-89"),
        _verdict(4, "short", "REJECT")], created="2026-01-01T00:00:00+00:00")
    assert a == {"scan_id": "s", "uid": hashlib.sha1(b"s|Finding|r|3").hexdigest(), "run_id": "r", "engine": "claude",
                 "n": 3, "decision": "CONFIRM", "title": text[:120], "reason": "because", "cwe": "CWE-89",
                 "file": "a.js", "function": "show", "line": 4, "created": "2026-01-01T00:00:00+00:00",
                 "source_uid": "u1", "sink_uid": "u2"}
    assert b["uid"] != a["uid"] and (b["title"], b["decision"], b["n"]) == ("short", "REJECT", 4)
    assert [b[k] for k in ("cwe", "file", "function", "line", "source_uid", "sink_uid")] == [None] * 6


def test_rows_default_to_now_in_utc():
    [row] = findings_store.rows("s", "r", "lm", [_verdict(0)])
    assert datetime.fromisoformat(row["created"]).utcoffset().total_seconds() == 0


def test_a_location_in_prose_counts_only_when_the_scan_knows_the_file():
    verdicts = [_verdict(0, "eval of user input at app/a.js:12"), _verdict(1, "eval at made/up.js:9")]
    known, unknown = findings_store.rows("s", "r", "claude", verdicts, known_files={"app/a.js"})
    assert (known["file"], known["line"]) == ("app/a.js", 12)
    assert (unknown["file"], unknown["line"]) == (None, None)


# ─────────────────────────────── the scan command ───────────────────────────────
def _scan(monkeypatch, tmp_path, write, run_dir=None, log=None):
    import orion.discover as discover
    import orion.verify as verify
    monkeypatch.chdir(tmp_path)
    events = _stub_env(monkeypatch)
    monkeypatch.setattr(discover, "discover", lambda *a, **k: [_fake_lead()])
    monkeypatch.setattr(verify, "verify_all", lambda scan_id, leads, *a: [Verdict(x, "CONFIRM", "r") for x in leads])
    monkeypatch.setattr(findings_store, "write", write)
    run_dir = run_dir or tmp_path / "runs" / "run-7"
    rc = cli.main(["scan", str(_repo(tmp_path)), "--scan-id", "prebuilt", "--quiet", "--run-dir", str(run_dir)])
    assert (run_dir / "verdicts.json").exists()
    if log is not None:
        log += events
    return rc, [e for e in events if e["phase"] == "report" and e["event"] in ("warn", "error")]


def test_scan_writes_its_findings(monkeypatch, tmp_path):
    seen = []
    assert _scan(monkeypatch, tmp_path, lambda *a: seen.append(a) or 1) == (0, [])
    [(scan_id, run_id, engine, verdicts)] = seen
    assert (scan_id, run_id, engine, [v.decision for v in verdicts]) == ("prebuilt", "run-7", "claude", ["CONFIRM"])


def test_the_run_id_is_a_name_even_for_the_current_directory(monkeypatch, tmp_path):
    seen = []
    _scan(monkeypatch, tmp_path, lambda *a: seen.append(a[1]) or 1, run_dir=Path("."))
    assert seen == [tmp_path.resolve().name]


def test_scan_survives_findings_that_cannot_be_written(monkeypatch, tmp_path):
    def boom(*a):
        raise RuntimeError("no graph")
    events = []
    rc, problems = _scan(monkeypatch, tmp_path, boom, log=events)
    assert rc == 0 and [e["event"] for e in problems] == ["warn"] and "no graph" in problems[0]["detail"]
    # The warning comes after report/done, and the finished run's report phase stays done.
    assert [r["status"] for r in runs.phase_timings(events) if r["phase"] == "report"] == ["done"]


# ─────────────────────────────── live ───────────────────────────────
def _links(driver, sid):
    return _q(driver, "MATCH (f:Finding {scan_id:$sid}) OPTIONAL MATCH (f)-[:ABOUT]->(c:CandidateFlow) "
                      "OPTIONAL MATCH (f)-[:AT]->(k:CpgCall) RETURN f.n AS n, c.uid AS about, k.uid AS at ORDER BY n", sid=sid)


def test_write_links_and_repeats(small, neo4j_driver, scan_ids, tmp_path):  # noqa: F811
    sid, _, plan = small
    other = scan_ids("other")
    persist.persist(_small_plan(tmp_path, other)[0])
    flow = _q(neo4j_driver, "MATCH (f:CandidateFlow {scan_id:$sid}) RETURN f.uid AS uid, f.source_uid AS s, "
                            "f.sink_uid AS t LIMIT 1", sid=sid)[0]
    foreign = _q(neo4j_driver, "MATCH (c:CpgCall {scan_id:$sid, name:'eval'}) RETURN c.uid AS u", sid=other)[0]["u"]
    verdicts = [_verdict(0, "bad", source_uid=flow["s"], sink_uid=flow["t"]), _verdict(1, "seen at a.js:4"),
                _verdict(2, source_uid=foreign, sink_uid=foreign), _verdict(3, sink_uid=flow["t"])]
    want = [{"n": 0, "about": flow["uid"], "at": flow["t"]}, {"n": 1, "about": None, "at": None},
            {"n": 2, "about": None, "at": None}, {"n": 3, "about": None, "at": flow["t"]}]
    assert findings_store.write(sid, "r1", "claude", verdicts) == 4
    first = _q(neo4j_driver, "MATCH (f:Finding {scan_id:$sid}) RETURN properties(f) AS p ORDER BY f.n", sid=sid)
    assert (first[1]["p"]["file"], first[1]["p"]["line"]) == ("a.js", 4)
    assert _links(neo4j_driver, sid) == want
    assert findings_store.write(sid, "r1", "claude", verdicts) == 4
    assert _q(neo4j_driver, "MATCH (f:Finding {scan_id:$sid}) RETURN properties(f) AS p ORDER BY f.n", sid=sid) == first
    assert _links(neo4j_driver, sid) == want
    assert findings_store.write(sid, "r2", "claude", verdicts[:1]) == 1
    assert len(_links(neo4j_driver, sid)) == 5

    # A run stored again with other verdicts leaves nothing of the old ones, and other runs alone.
    assert findings_store.write(sid, "r1", "claude", [_verdict(0, "now without a flow")]) == 1
    assert _links(neo4j_driver, sid) == [{"n": 0, "about": None, "at": None}, want[0]] or \
        _links(neo4j_driver, sid) == [want[0], {"n": 0, "about": None, "at": None}]
    assert findings_store.write(sid, "r1", "claude", []) == 0
    assert _links(neo4j_driver, sid) == want[:1]
    assert _q(neo4j_driver, "MATCH (f:Finding {scan_id:$sid}) RETURN count(f) AS n", sid=other) == [{"n": 0}]


@pytest.mark.parametrize("how", ["build", "build without overlay", "reanalyze"])
def test_findings_are_linked_again_after(live_neo4j_writes, neo4j_driver, scan_ids, repo, how):  # noqa: F811
    sid = scan_ids()

    def build(**kwargs):
        graph_build.build(repo, "jssrc", stream=False, scan_id=sid, **kwargs)

    build()
    flow = _q(neo4j_driver, "MATCH (f:CandidateFlow {scan_id:$sid}) RETURN f.source_uid AS s, f.sink_uid AS t LIMIT 1", sid=sid)[0]
    findings_store.write(sid, "r", "claude", [_verdict(0, source_uid=flow["s"], sink_uid=flow["t"])])
    before = _links(neo4j_driver, sid)
    assert before[0]["about"] and before[0]["at"]
    if how == "reanalyze":
        assert cli.main(["reanalyze", "--scan-id", sid]) == 0
    else:
        build(overlay=how == "build")
    assert _links(neo4j_driver, sid) == before
    assert findings_store.relink(sid) == 0          # nothing left to add
    if how != "build without overlay":
        assert overlay_store.status(sid) == "complete"


def test_reanalyze_survives_a_failed_relink(live_neo4j_writes, neo4j_driver, scan_ids, repo, monkeypatch, capsys):  # noqa: F811
    from orion.graph import scans
    sid = scan_ids()
    graph_build.build(repo, "jssrc", stream=False, scan_id=sid)

    def boom(scan_id):
        raise RuntimeError("no links")

    monkeypatch.setattr(findings_store, "relink", boom)
    assert cli.main(["reanalyze", "--scan-id", sid]) == 0
    assert scans.get_record(sid)["status"] == "complete" and overlay_store.status(sid) == "complete"
    assert "no links" in capsys.readouterr().err
