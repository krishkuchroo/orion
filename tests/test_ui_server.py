"""The UI's HTTP surface, with the real run store over the committed examples and fakes for the
graph, the scan manager and the model."""
import asyncio
import json
import os
import threading
import warnings

import pytest

warnings.filterwarnings("ignore", category=DeprecationWarning)
from fastapi.testclient import TestClient  # noqa: E402

from orion.lm.model import GenResult  # noqa: E402
from orion.ui import chat, server  # noqa: E402
from orion.ui.runs import RunStore  # noqa: E402
from orion.ui.scanproc import ScanBusy  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCAN = "b04d0891350f5826b6f57432c2c92a4229a1ff22"
A, C = "a" * 40, "c" * 40


class FakeDB:
    def __init__(self, down=False):
        self.down, self.queries = down, []

    def ping(self):
        if self.down:
            raise RuntimeError("connection refused")
        return True

    def run_cypher(self, scan_id, query, limit=50, **kw):
        if self.down:
            return {"error": "connection refused"}
        self.queries.append(query)
        if query.startswith("EXPLAIN "):
            return {"rows": [], "row_count": 0, "query_type": "r"}
        if "RETURN DISTINCT c.file_path" in query:
            rows = [{"p": "pkg/a.go"}, {"p": "pkg/server/egressselector/egress_selector.go"}]
        elif "count(" in query:
            rows = [{"n": 7}]
        elif "f:CandidateFlow" in query and "path_uids" in query and "WHERE" in query:
            rows = [{"path_uids": json.dumps([A, C]), "sink_category": "code_exec", "rank": 0}]
        elif "f:CandidateFlow" in query:
            rows = [{"rank": 0, "sink_category": "code_exec", "source_uid": A, "sink_uid": C,
                     "path_uids": json.dumps([A, C])}]
        elif "c:CpgCall" in query:
            rows = [{"uid": A, "name": "src", "code": "line 3", "file": "pkg/a.go", "line": 3, "function": "pkg.f",
                     "reachable": True, "method": "pkg.f", "method_name": "f", "method_file": "pkg/a.go",
                     "method_line": 1, "entry_uid": None, "entry_kind": None, "entry_exposure": None},
                    {"uid": C, "name": "sink", "code": "exec(x)", "file": "pkg/a.go", "line": 9, "function": "pkg.f",
                     "reachable": True, "method": "pkg.f", "method_name": "f", "method_file": "pkg/a.go",
                     "method_line": 1, "entry_uid": None, "entry_kind": None, "entry_exposure": None}]
        else:
            rows = []
        return {"rows": rows[:limit] if limit else rows, "row_count": len(rows)}

    def close(self):
        pass


class FakeScans:
    def __init__(self):
        self.running, self.started, self.stopped = None, [], []

    def start(self, repo, engine, language):
        if self.running:
            raise ScanBusy("a scan is already running")
        self.started.append((repo, engine, language))
        self.running = "ui-20260101T000000Z"
        return {"run_id": self.running, "run_dir": "/tmp/x"}

    def stop(self, run_id):
        self.stopped.append(run_id)
        ok = self.running == run_id
        self.running = None
        return ok

    def active(self):
        return {"run_id": self.running, "repo": "r", "engine": "lm", "stopping": False} if self.running else None

    def is_running(self, run_id):
        return self.running == run_id

    async def follow(self, run_id, from_index=0, run_dir=None):
        for e in ():
            yield e

    def shutdown(self):
        pass


class FakeModel:
    context_cap, backend = 8000, "fake"

    def __init__(self, replies):
        self.replies = list(replies)

    def prompt_tokens(self, messages):
        return [0] * 10

    def generate(self, messages, *, constrain=None, on_token=None, should_stop=None):
        text = self.replies.pop(0)
        if on_token:
            on_token(text)
        return GenResult(text=text, prompt_tokens=5, completion_tokens=3, cached_tokens=0, spliced=False)

    def unload(self):
        pass


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    repo = tmp_path / "repo"
    (repo / "pkg").mkdir(parents=True)
    (repo / "pkg" / "a.go").write_text("".join(f"line {i}\n" for i in range(1, 50)))
    (repo / "go.mod").write_text("module x\n")
    (tmp_path / "secret.txt").write_text("secret\n")
    run = tmp_path / "runs" / ("d" * 40) / "20260101T000000Z"
    run.mkdir(parents=True)
    (run / "progress.jsonl").write_text(
        json.dumps({"ts": "2026-01-01T00:00:00+00:00", "phase": "build", "event": "start", "detail": f"building graph for {repo}"}) + "\n"
        + json.dumps({"ts": "2026-01-01T00:00:02+00:00", "phase": "report", "event": "done", "detail": ""}) + "\n")
    (run / "run.json").write_text(json.dumps({"scan_id": "d" * 40, "repo": str(repo), "engine": "lm", "status": "complete"}))
    lead = {"index": 0, "shape": "LM", "text": "CWE-78 at pkg/a.go:9", "evidence": "e", "confidence": "HIGH",
            "source_uid": A, "sink_uid": C, "file": "pkg/a.go", "function": "pkg.f", "line": 9, "cwe": "CWE-78", "path": None}
    (run / "verdicts.json").write_text(json.dumps([{"lead": lead, "decision": "INCONCLUSIVE",
                                                   "reason": "unverified (engine=lm)", "evidence": "", "sink_centrality": 0.0}]))
    static = tmp_path / "static"
    static.mkdir()
    (static / "index.html").write_text("<html>orion-ui</html>")
    models = tmp_path / "models"
    (models / "orion-lm-base").mkdir(parents=True)
    (models / "orion-lm").mkdir()

    class Env:
        pass
    e = Env()
    e.db, e.scans = FakeDB(), FakeScans()
    e.model = FakeModel(['{"action":"read_code","file":"pkg/a.go","start":9,"end":9}',
                         json.dumps({"action": "final", "answer": "It runs exec at pkg/a.go:9."})])
    e.slot = chat.ModelSlot(str(models / "orion-lm-base"), loader=lambda path: e.model)
    e.store = RunStore([str(tmp_path / "runs")], os.path.join(ROOT, "examples"))
    e.app = server.create_app(store=e.store, scans=e.scans, db_factory=lambda: e.db, slot=e.slot,
                              static_dir=str(static), models_dir=str(models), repos_dir=str(tmp_path / "repos"))
    e.client = TestClient(e.app)
    e.run_id = "dddddddddddd-20260101T000000Z"
    e.repo, e.tmp = str(repo), tmp_path
    return e


def _sse(text):
    out = []
    for block in text.replace("\r\n", "\n").split("\n\n"):
        kind, data = None, []
        for line in block.split("\n"):
            if line.startswith("event:"):
                kind = line[6:].strip()
            elif line.startswith("data:"):
                data.append(line[5:].lstrip())
        if kind:
            out.append((kind, json.loads("\n".join(data)) if data else None))
    return out


def test_health_reports_neo4j_down(env):
    env.db.down = True
    h = env.client.get("/api/health").json()
    assert h["neo4j"]["ok"] is False and "connection refused" in h["neo4j"]["detail"]
    assert h["models"]["chat"]["ok"] is True and h["models"]["scan"]["ok"] is True
    assert set(h) >= {"neo4j", "joern", "models", "claude_cli"}


def test_runs_list_and_get(env):
    data = env.client.get("/api/runs").json()
    ids = [r["id"] for r in data["runs"]]
    assert ids[0] == env.run_id and "example-apiserver" in ids and data["active"] is None
    run = env.client.get(f"/api/runs/{env.run_id}").json()
    assert run["status"] == "complete" and run["engine"] == "lm"
    assert [p["phase"] for p in run["phases"]] == ["build", "report"] and run["phases"][0]["seconds"] is None
    assert run["capabilities"]["source"]["ok"] is True and run["capabilities"]["chat"]["ok"] is True
    assert run["summary"]["calls"] == 7


def test_unknown_run_404(env):
    for path in ("", "/findings", "/events", "/graph?finding=1", "/code?file=a.go", "/flows", "/chat"):
        assert env.client.get(f"/api/runs/nope{path}").status_code == 404, path


def test_findings_ranked(env):
    data = env.client.get("/api/runs/example-apiserver/findings").json()
    assert [f["decision"] for f in data["findings"]] == ["CONFIRM"] * 5 + ["REJECT"] * 3
    assert data["counts"] == {"CONFIRM": 5, "REJECT": 3} and data["has_verdicts"] is True
    one = env.client.get("/api/runs/example-apiserver/findings/1").json()
    assert one["n"] == 1 and one["file"] == "pkg/server/egressselector/egress_selector.go"
    assert env.client.get("/api/runs/example-apiserver/findings/99").status_code == 404


def test_findings_empty_state_for_run_without_verdicts(env, tmp_path):
    os.remove(tmp_path / "runs" / ("d" * 40) / "20260101T000000Z" / "verdicts.json")
    data = env.client.get(f"/api/runs/{env.run_id}/findings").json()
    assert data == {"findings": [], "counts": {}, "has_verdicts": False}


def test_events_all_at_once_for_finished_run(env):
    events = _sse(env.client.get(f"/api/runs/{env.run_id}/events").text)
    assert [k for k, _ in events] == ["progress", "progress", "end"]
    assert events[0][1]["event"]["phase"] == "build" and events[0][1]["i"] == 0
    assert events[-1][1] == {"status": "complete", "count": 2, "replay": False}


def test_events_replay_stream_ends(env):
    events = _sse(env.client.get("/api/runs/example-apiserver/events?replay=1&speed=max").text)
    assert len([1 for k, _ in events if k == "progress"]) == 138 and events[-1][0] == "end"
    assert events[-1][1]["replay"] is True
    assert env.client.get("/api/runs/example-apiserver/events?replay=1&speed=7").status_code == 400


def test_code_window_and_traversal_is_400(env):
    ok = env.client.get(f"/api/runs/{env.run_id}/code", params={"file": "pkg/a.go", "line": 9, "context": 2}).json()
    assert ok["lines"] == [f"line {i}" for i in range(7, 12)] and ok["focus"] == 9 and ok["language"] == "go"
    for bad in ("../secret.txt", "/etc/passwd", "pkg/../../secret.txt"):
        r = env.client.get(f"/api/runs/{env.run_id}/code", params={"file": bad})
        assert r.status_code == 400 and "secret" not in r.text
    assert env.client.get(f"/api/runs/{env.run_id}/code", params={"file": "pkg/nope.go"}).status_code == 404


def test_code_drift_flag_from_graph_node(env):
    same = env.client.get(f"/api/runs/{env.run_id}/code", params={"file": "pkg/a.go", "line": 3, "uid": A}).json()
    assert same["drift"] is False
    diff = env.client.get(f"/api/runs/{env.run_id}/code", params={"file": "pkg/a.go", "line": 9, "uid": C}).json()
    assert diff["drift"] is True


def test_code_unavailable_for_run_without_checkout(env):
    r = env.client.get("/api/runs/example-apex/code", params={"file": "src/a.ts"})
    assert r.status_code == 404 and "not available on this machine" in r.json()["detail"]


def test_graph_for_anchored_finding_and_flows(env):
    g = env.client.get(f"/api/runs/{env.run_id}/graph", params={"finding": 1}).json()
    assert g["kind"] == "attack_path" and [n["data"]["role"] for n in g["nodes"] if n["data"]["kind"] == "call"] == ["source", "sink"]
    g2 = env.client.get(f"/api/runs/{env.run_id}/graph", params={"source": A, "sink": C}).json()
    assert g2["kind"] == "attack_path"
    assert env.client.get(f"/api/runs/{env.run_id}/graph", params={"source": "x'", "sink": C}).status_code == 400
    flows = env.client.get(f"/api/runs/{env.run_id}/flows").json()
    assert flows["total"] == 7 and flows["flows"][0]["sink"]["line"] == 9


def test_graph_unavailable_when_neo4j_down(env):
    env.db.down = True
    r = env.client.get(f"/api/runs/{env.run_id}/graph", params={"finding": 1})
    assert r.status_code == 503 and "connection refused" in r.json()["detail"]


def test_chat_stream_emits_done(env):
    r = env.client.post(f"/api/runs/{env.run_id}/chat", json={"session": "s1", "message": "what runs?", "finding": 1})
    events = _sse(r.text)
    kinds = [k for k, _ in events]
    assert kinds[0] == "model" and kinds[-1] == "done" and "answer" in kinds
    answer = dict(events)["answer"]
    assert answer["text"] == "It runs exec at pkg/a.go:9." and answer["citations"][0]["file"] == "pkg/a.go"
    saved = env.client.get(f"/api/runs/{env.run_id}/chat/s1").json()
    assert [t["role"] for t in saved["turns"]] == ["user", "assistant"] and saved["turns"][0]["finding"] == 1
    assert env.client.get(f"/api/runs/{env.run_id}/chat").json()["sessions"][0]["id"] == "s1"


def test_chat_409_while_scanning(env):
    env.scans.running = "ui-x"
    r = env.client.post(f"/api/runs/{env.run_id}/chat", json={"session": "s1", "message": "hi"})
    assert r.status_code == 409 and "scan is running" in r.json()["detail"]


def test_chat_409_without_graph_or_source(env):
    r = env.client.post("/api/runs/example-apex/chat", json={"session": "s1", "message": "hi"})
    assert r.status_code == 409
    caps = env.client.get("/api/runs/example-apex").json()["capabilities"]
    assert caps["chat"]["ok"] is False and caps["source"]["ok"] is False


def test_chat_rejects_bad_session_and_empty_message(env):
    assert env.client.post(f"/api/runs/{env.run_id}/chat", json={"session": "../x", "message": "hi"}).status_code == 400
    assert env.client.post(f"/api/runs/{env.run_id}/chat", json={"session": "s1", "message": "  "}).status_code == 400
    assert env.client.get(f"/api/runs/{env.run_id}/chat/..%2Fx").status_code in (400, 404)


def test_chat_client_disconnect_releases_lock():
    """Closing the stream mid-answer stops the turn and frees the model for the next question."""
    slot = chat.ModelSlot("/m", loader=lambda path: object())
    saw_stop = threading.Event()

    def turn(model, emit, should_stop):
        emit("token", {"text": "a"})
        while not should_stop():
            threading.Event().wait(0.01)
        saw_stop.set()

    async def go():
        gen = server.chat_stream(slot, turn)
        got = [await gen.__anext__() for _ in range(3)]
        await gen.aclose()                      # what a client disconnect does
        return got

    got = asyncio.run(go())
    assert [g["event"] for g in got] == ["model", "model", "token"]     # loading, ready, first token
    assert json.loads(got[0]["data"])["state"] == "loading" and json.loads(got[1]["data"])["state"] == "ready"
    assert saw_stop.wait(5)
    for _ in range(200):
        if not slot.busy():
            break
        threading.Event().wait(0.01)
    assert slot.busy() is False


def test_suggestions_route(env):
    s = env.client.get(f"/api/runs/{env.run_id}/chat/suggestions", params={"finding": 1}).json()["suggestions"]
    assert "How does input reach pkg/a.go:9?" in s and "What calls pkg.f?" in s


def test_suggestions_route_adds_the_overlay_questions(env, monkeypatch):
    from orion.agent import tools as agent_tools
    asked = []

    def call(ctx, name, args):
        asked.append((ctx.scan_id, name, args))
        return {"path": "", "kind": "repo", "counts": {"n_unguarded": 0, "n_routes_unguarded": 8}}
    monkeypatch.setattr(agent_tools, "call", call)
    s = env.client.get(f"/api/runs/{env.run_id}/chat/suggestions").json()["suggestions"]
    assert "Which routes have no guard?" in s and asked == [("d" * 40, "overview", {})]
    monkeypatch.setattr(agent_tools, "call", lambda ctx, name, args: {"error": "this scan has no overlay"})
    plain = env.client.get(f"/api/runs/{env.run_id}/chat/suggestions").json()["suggestions"]
    assert plain and not any("guard" in q for q in plain)


def test_repo_inspect_and_scan_start_and_stop_routes(env):
    info = env.client.post("/api/repo/inspect", json={"input": env.repo}).json()
    assert info["kind"] == "path" and info["frontend"] == "golang" and info["engines"]["lm"]["available"] is False
    git = env.client.post("/api/repo/inspect", json={"input": "https://github.com/pensarai/apex.git"}).json()
    assert git == {"kind": "git", "url": "https://github.com/pensarai/apex.git", "exists": None}
    # lm is not available for a Go repo: refused with the reason, nothing started
    r = env.client.post("/api/scans", json={"repo": env.repo, "engine": "lm"})
    assert r.status_code == 400 and "code index" in r.json()["detail"] and env.scans.started == []
    assert env.client.post("/api/scans", json={"repo": str(env.tmp / "nope"), "engine": "claude"}).status_code == 400
    assert env.client.post("/api/scans", json={"repo": env.repo, "engine": "gpt"}).status_code == 400


def test_scan_start_unloads_nothing_itself_and_reports_busy(env, monkeypatch):
    monkeypatch.setattr(server.repo_mod.shutil, "which", lambda name: "/usr/bin/claude")
    r = env.client.post("/api/scans", json={"repo": env.repo, "engine": "claude", "language": "golang"})
    assert r.status_code == 200 and r.json()["run_id"] == "ui-20260101T000000Z"
    assert env.scans.started == [(env.repo, "claude", "golang")]
    assert env.client.post("/api/scans", json={"repo": env.repo, "engine": "claude"}).status_code == 409
    assert env.client.get("/api/runs").json()["active"]["run_id"] == "ui-20260101T000000Z"
    assert env.client.post("/api/scans/ui-20260101T000000Z/stop").json() == {"stopped": True}
    assert env.client.post("/api/scans/ui-20260101T000000Z/stop").json() == {"stopped": False}


def test_model_route(env):
    m = env.client.get("/api/model").json()
    assert m["loaded"] is False and m["path"].endswith("orion-lm-base")
    assert set(m) == {"loaded", "busy", "name", "provider", "remote", "path", "host"}
    assert (m["name"], m["provider"], m["remote"], m["host"]) == ("orion-lm-base", "local", False, None)


def test_chat_config_uses_the_configured_model_and_falls_back_to_the_models_folder(tmp_path):
    models = tmp_path / "models"
    (models / "orion-lm-base").mkdir(parents=True)
    env = {"XDG_CACHE_HOME": str(tmp_path / "cache"), "ORION_CONFIG": str(tmp_path / "orion.toml")}
    (tmp_path / "orion.toml").write_text("")
    assert server._chat_config(str(models), env).path == str(models / "orion-lm-base")      # nothing chosen
    chosen = server._chat_config(str(models), {**env, "ORION_LLM_PATH": "/elsewhere/model"})
    assert chosen.path == "/elsewhere/model"
    remote = server._chat_config(str(models), {**env, "ORION_LLM_PROVIDER": "openai", "ORION_LLM_MODEL": "big",
                                               "ORION_LLM_BASE_URL": "https://api.example.com/v1"})
    assert (remote.provider, remote.model) == ("openai", "big")


def test_files_route_filters(env):
    files = env.client.get(f"/api/runs/{env.run_id}/files", params={"q": "A.GO"}).json()["files"]
    assert files == ["pkg/a.go"]          # from the checkout on disk, case-insensitive


def test_spa_fallback_serves_index(env):
    assert "orion-ui" in env.client.get("/").text
    assert "orion-ui" in env.client.get("/run/x/findings").text
    assert env.client.get("/api/nope").status_code == 404
