"""The four read-only endpoints the new web app adds: overview, flow, and the stored PR reviews.

The agent tools have their own tests (`tests/test_agent_tools.py`); here `tools.call` is replaced, so these
check only what the server adds: which scan and arguments reach the tool, and how its answer becomes HTTP."""
import json
import os
import warnings

import pytest

warnings.filterwarnings("ignore", category=DeprecationWarning)
from fastapi.testclient import TestClient  # noqa: E402

from orion.ui import chat, server  # noqa: E402
from orion.ui.runs import RunStore  # noqa: E402

from test_ui_server import FakeDB, FakeScans  # noqa: E402

SCAN = "d" * 40
RUN = "dddddddddddd-20260101T000000Z"
NO_OVERLAY = "this scan has no security overlay; build it with: orion scan <repo>"

OVERVIEW = {"path": "routes", "kind": "folder", "summary": "2 functions", "findings": 1, "truncated": False,
            "counts": {"n_entry_points": 2, "n_routes": 3, "sink_counts": {}},
            "children": [{"path": "routes/admin", "kind": "folder", "summary": "s"},
                         {"path": "routes/user.js", "kind": "file", "summary": "s"}]}
FLOW = {"flow_id": "F3", "rank": 3, "category": "code_exec", "steps": [{"i": 0, "role": "source"}],
        "entry": [], "guards": []}


class CountsDB(FakeDB):
    """Answers the one query the server itself adds: the counts of an overview's children."""

    def run_cypher(self, scan_id, query, limit=50, **kw):
        if self.down:
            return {"error": "connection refused"}
        self.queries.append(query)
        if "c:Folder" in query and "AS counts" in query:
            return {"rows": [{"path": "routes/admin", "counts": [["n_sinks", 4], ["n_flows", 1]]}], "row_count": 1}
        return {"rows": [], "row_count": 0}


def review(rid, created, **extra):
    return {"id": rid, "repo": "shop", "created": created, "model": None,
            "base": {"ref": "main", "commit": "a" * 40, "scan_id": "s1"},
            "head": {"ref": "feature", "commit": "b" * 40, "scan_id": "s2"},
            "build": {"mode": "full", "files_parsed": 3, "files_cached": 0, "seconds": 1.5, "fallback_reason": None},
            "counts": {"new_flow": 1}, "changes": [{"n": 1, "kind": "new_flow", "severity": "high", "file": "a.js",
                                                   "line": 4, "title": "t", "detail": "d", "explanation": None,
                                                   "flow": None}], **extra}


@pytest.fixture
def reviews_dir(tmp_path):
    root = tmp_path / "reviews"
    for rid, created in (("20260101T000000Z-aaaaaaa", "2026-01-01T00:00:00+00:00"),
                         ("20260103T000000Z-ccccccc", "2026-01-03T00:00:00+00:00"),
                         ("20260102T000000Z-bbbbbbb", "2026-01-02T00:00:00+00:00")):
        (root / rid).mkdir(parents=True)
        (root / rid / "review.json").write_text(json.dumps(review(rid, created)))
    (root / "broken").mkdir()
    (root / "broken" / "review.json").write_text("{not json")
    (root / "empty").mkdir()
    (tmp_path / "outside.json").write_text(json.dumps(review("outside", "2026-01-09T00:00:00+00:00")))
    return root


def _client(tmp_path, monkeypatch, reviews, answer, db=None):
    monkeypatch.chdir(tmp_path)
    run = tmp_path / "runs" / SCAN / "20260101T000000Z"
    run.mkdir(parents=True)
    (run / "progress.jsonl").write_text("")
    (run / "run.json").write_text(json.dumps({"scan_id": SCAN, "repo": str(tmp_path / "gone"), "engine": "lm",
                                              "status": "complete"}))
    static = tmp_path / "static"
    static.mkdir()
    (static / "index.html").write_text("<html>orion-ui</html>")
    models = tmp_path / "models"
    (models / "orion-lm-base").mkdir(parents=True)
    calls = []

    def fake_call(ctx, name, args):
        calls.append((ctx.scan_id, name, args))
        return answer(name, args)

    monkeypatch.setattr(server.agent_tools, "call", fake_call)
    graph = db or CountsDB()
    slot = chat.ModelSlot(str(models / "orion-lm-base"), loader=lambda path: None)
    app = server.create_app(store=RunStore([str(tmp_path / "runs")], str(tmp_path / "examples")), scans=FakeScans(),
                            db_factory=lambda: graph, slot=slot, static_dir=str(static), models_dir=str(models),
                            repos_dir=str(tmp_path / "repos"), reviews_dir=str(reviews))
    c = TestClient(app)
    c.calls, c.db = calls, graph
    return c


@pytest.fixture
def client(tmp_path, monkeypatch, reviews_dir):
    return _client(tmp_path, monkeypatch, reviews_dir,
                   lambda name, args: json.loads(json.dumps(OVERVIEW if name == "overview" else FLOW)))


@pytest.fixture
def client_no_overlay(tmp_path, monkeypatch, reviews_dir):
    return _client(tmp_path, monkeypatch, reviews_dir, lambda name, args: {"error": NO_OVERLAY})


def test_overview_returns_the_tool_result(client):
    r = client.get(f"/api/runs/{RUN}/overview", params={"path": "routes"})
    assert r.status_code == 200 and r.json()["kind"] == "folder"
    assert client.calls == [(SCAN, "overview", {"path": "routes"})]
    assert r.json()["counts"] == OVERVIEW["counts"] and r.json()["findings"] == 1


def test_overview_without_a_path_asks_for_the_repo(client):
    assert client.get(f"/api/runs/{RUN}/overview").status_code == 200
    assert client.calls == [(SCAN, "overview", {"path": ""})]


def test_overview_children_carry_their_counts_when_the_graph_has_them(client):
    kids = client.get(f"/api/runs/{RUN}/overview", params={"path": "routes"}).json()["children"]
    assert kids[0]["counts"] == {"n_sinks": 4, "n_flows": 1}
    assert kids[1]["counts"] is None        # not reported: the screen says so, it does not show zeros


def test_no_overlay_is_409_with_the_rebuild_text(client_no_overlay):
    r = client_no_overlay.get(f"/api/runs/{RUN}/overview")
    assert r.status_code == 409 and "orion scan" in r.json()["detail"]


def test_flow_returns_the_tool_result(client):
    r = client.get(f"/api/runs/{RUN}/flows/F3")
    assert r.status_code == 200 and r.json()["steps"][0]["role"] == "source"
    assert client.calls == [(SCAN, "flow", {"flow_id": "F3"})]


def test_a_tool_error_on_a_flow_is_409(client_no_overlay):
    assert client_no_overlay.get(f"/api/runs/{RUN}/flows/F9").status_code == 409


def test_graph_down_is_503_and_the_tool_is_not_called(tmp_path, monkeypatch, reviews_dir):
    c = _client(tmp_path, monkeypatch, reviews_dir, lambda name, args: OVERVIEW, db=FakeDB(down=True))
    for url in (f"/api/runs/{RUN}/overview", f"/api/runs/{RUN}/flows/F0"):
        r = c.get(url)
        assert r.status_code == 503 and "connection refused" in r.json()["detail"]
    assert c.calls == []


def test_unknown_run_is_404(client):
    assert client.get("/api/runs/nope/overview").status_code == 404
    assert client.get("/api/runs/nope/flows/F0").status_code == 404


def test_reviews_are_listed_newest_first_and_bad_files_are_skipped(client, reviews_dir):
    rows = client.get("/api/reviews").json()["reviews"]
    assert [r["id"] for r in rows] == ["20260103T000000Z-ccccccc", "20260102T000000Z-bbbbbbb",
                                       "20260101T000000Z-aaaaaaa"]
    assert set(rows[0]) == {"id", "repo", "base", "head", "created", "counts"}
    assert rows[0]["base"]["ref"] == "main" and rows[0]["counts"] == {"new_flow": 1}


def test_no_reviews_directory_is_an_empty_list(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch, tmp_path / "missing", lambda name, args: OVERVIEW)
    assert c.get("/api/reviews").json() == {"reviews": []}


def test_one_review_is_the_stored_file(client, reviews_dir):
    r = client.get("/api/reviews/20260102T000000Z-bbbbbbb")
    assert r.status_code == 200
    assert r.json() == json.loads((reviews_dir / "20260102T000000Z-bbbbbbb" / "review.json").read_text())


def test_missing_and_unreadable_reviews_are_404(client):
    for rid in ("nope", "broken", "empty"):
        assert client.get(f"/api/reviews/{rid}").status_code == 404


def test_review_id_cannot_escape_the_directory(client):
    assert client.get("/api/reviews/..%2F..%2Fetc").status_code in (400, 404)
    assert client.get("/api/reviews/a$b").status_code == 400
    assert client.get("/api/reviews/" + "a" * 65).status_code == 400


def test_a_review_folder_that_links_outside_is_not_served(client, reviews_dir, tmp_path):
    os.symlink(tmp_path, reviews_dir / "link")
    os.rename(tmp_path / "outside.json", tmp_path / "review.json")
    assert client.get("/api/reviews/link").status_code == 404
    assert "link" not in [r["id"] for r in client.get("/api/reviews").json()["reviews"]]


def test_a_bad_argument_is_400_and_a_database_failure_inside_the_tool_is_503(tmp_path, monkeypatch, reviews_dir):
    answers = {"flow": {"error": "flow_id must look like F0, not 'abc'", "arguments": {}, "example": {}},
               "overview": {"error": "overview failed: ServiceUnavailable: connection lost"}}
    c = _client(tmp_path, monkeypatch, reviews_dir, lambda name, args: answers[name])
    assert c.get(f"/api/runs/{RUN}/flows/abc").status_code == 400
    r = c.get(f"/api/runs/{RUN}/overview")
    assert r.status_code == 503 and "ServiceUnavailable" in r.json()["detail"]


def test_a_failed_counts_query_leaves_the_overview_usable(tmp_path, monkeypatch, reviews_dir):
    class Broken(CountsDB):
        def run_cypher(self, scan_id, query, limit=50, **kw):
            return {"error": "boom"}
    c = _client(tmp_path, monkeypatch, reviews_dir, lambda name, args: json.loads(json.dumps(OVERVIEW)), db=Broken())
    r = c.get(f"/api/runs/{RUN}/overview")
    assert r.status_code == 200 and [k["counts"] for k in r.json()["children"]] == [None, None]


def test_dot_ids_and_a_deeply_nested_review_are_refused_not_a_500(client, reviews_dir):
    (reviews_dir / "review.json").write_text(json.dumps(review("root", "2026-01-09T00:00:00+00:00")))
    assert server.REVIEW_ID.match(".") is None and server.REVIEW_ID.match("..") is None    # the client folds "/." away
    assert server.REVIEW_ID.match("20261230T101500Z-1a2b3c4") and server.REVIEW_ID.match("v1.2")
    (reviews_dir / "deep").mkdir()
    (reviews_dir / "deep" / "review.json").write_text("[" * 100000 + "]" * 100000)
    assert client.get("/api/reviews/deep").status_code == 404
    assert "deep" not in [r["id"] for r in client.get("/api/reviews").json()["reviews"]]


def test_reviews_written_inside_a_scanned_repo_are_listed_and_served(client, tmp_path):
    # `orion review` writes to <repo>/.orion/reviews/<id>/ by default; the run above was made on tmp_path/gone.
    rid = "20260105T000000Z-eeeeeee"
    folder = tmp_path / "gone" / ".orion" / "reviews" / rid
    folder.mkdir(parents=True)
    (folder / "review.json").write_text(json.dumps(review(rid, "2026-01-05T00:00:00+00:00", warnings=["w"])))
    ids = [r["id"] for r in client.get("/api/reviews").json()["reviews"]]
    assert ids[0] == rid and len(ids) == 4
    assert client.get(f"/api/reviews/{rid}").json()["warnings"] == ["w"]


def test_a_run_that_recorded_no_scan_id_is_409_and_the_graph_is_not_touched(client, tmp_path):
    # A run started from the UI lives under _ui/<ts>/ and takes its scan id from run.json alone.
    run = tmp_path / "runs" / "_ui" / "20260102T000000Z"
    run.mkdir(parents=True)
    (run / "progress.jsonl").write_text("")
    (run / "run.json").write_text(json.dumps({"repo": str(tmp_path / "gone"), "engine": "lm", "status": "running"}))
    rows = [r for r in client.get("/api/runs").json()["runs"] if not r["scan_id"]]
    assert len(rows) == 1
    for url in (f"/api/runs/{rows[0]['id']}/overview", f"/api/runs/{rows[0]['id']}/flows/F1"):
        r = client.get(url)
        assert r.status_code == 409 and "no scan id" in r.json()["detail"]
    assert client.calls == [] and client.db.queries == []
