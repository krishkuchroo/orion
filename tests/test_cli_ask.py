"""`orion ask` (orion/cli.py): the model loader and GraphDB are patched. No MLX, no Neo4j, no network."""
from __future__ import annotations

import json

import pytest

from orion import cli, graphdb
from orion.agent import chat, models
from orion.lm.model import GenResult

SCAN = "a" * 40
CALLERS = [{"file": "a.js", "line": 10, "code": "save(u)", "in_function": "a.js::main"}]


def final(text):
    return json.dumps({"action": "final", "answer": text})


class Model:
    context_cap, name, remote, base_url = 8000, "fake-model", False, None

    def __init__(self, replies):
        self.replies, self.unloaded = list(replies), False

    def generate(self, messages, *, constrain=None, on_token=None, should_stop=None):
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return GenResult(text=reply, prompt_tokens=50, completion_tokens=10, cached_tokens=0)

    def unload(self):
        self.unloaded = True


class Db:
    def run_cypher(self, scan_id, query, limit=50, **_):
        assert scan_id == SCAN
        if "OrionScan" in query:
            rows = [{"overlay": "complete", "repos": 1}]
        elif "AS full_name" in query:
            rows = [{"full_name": "a.js::save", "file": "a.js", "line": 2, "line_end": 4}]
        elif "RESOLVES_TO" in query:
            rows = CALLERS
        else:
            rows = []
        return {"rows": rows[:limit], "row_count": len(rows[:limit]), "truncated": False, "query_type": "r"}

    def close(self):
        pass


class Loader:
    def __init__(self, model):
        self.model, self.calls = model, 0

    def __call__(self, cfg, repo_path=None, on_event=None):
        self.calls += 1
        return self.model


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "orion.toml").write_text("")
    monkeypatch.setenv("ORION_CONFIG", str(tmp_path / "orion.toml"))
    for name in ("ORION_LLM_PROVIDER", "ORION_LLM_BASE_URL", "ORION_LLM_MODEL", "ORION_LLM_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.js").write_text("".join(f"line {i}\n" for i in range(1, 30)))
    run_dir = tmp_path / "runs" / SCAN / "20261230T000000Z"
    run_dir.mkdir(parents=True)
    (run_dir / "run.json").write_text(json.dumps({"scan_id": SCAN, "repo": str(repo), "engine": "lm"}))
    lead = {"index": 0, "text": "CWE-89 at a.js:10", "evidence": "e", "file": "a.js", "line": 10, "function": "save"}
    (run_dir / "verdicts.json").write_text(json.dumps([{"lead": lead, "decision": "CONFIRM", "reason": "r"}]))
    loader = Loader(Model(['{"action":"callers","function":"save"}', final("main calls it, at a.js:10.")]))
    monkeypatch.setattr(models, "open_model", loader)
    monkeypatch.setattr(graphdb, "GraphDB", Db)
    return run_dir, repo, loader


def test_ask_prints_the_answer_and_saves_the_session(env, capsys):
    run_dir, _, loader = env
    rc = cli.main(["ask", "who calls save?", "--run", str(run_dir)])
    out = capsys.readouterr()
    assert rc == 0 and out.out.strip() == "main calls it, at a.js:10." and "a.js:10" in out.out
    assert "[1] callers(function=save) 1 row " in out.err and "model: fake-model (on this machine)" in out.err
    files = list((run_dir / "chat").glob("*.jsonl"))
    assert len(files) == 1 and loader.model.unloaded
    rows = [json.loads(line) for line in files[0].read_text().splitlines()]
    assert [r.get("role") for r in rows] == [None, "user", "assistant"]
    assert rows[2]["citations"] == [{"file": "a.js", "line": 10, "grounded": True}]


def test_ask_needs_a_run_or_a_scan_id_with_a_repo(env, capsys):
    _, repo, loader = env
    assert cli.main(["ask", "q"]) == 2 and cli.main(["ask", "q", "--scan-id", SCAN]) == 2
    assert cli.main(["ask", "q", "--scan-id", SCAN, "--repo", str(repo / "nope")]) == 2
    assert cli.main(["ask", "q", "--run", str(repo)]) == 2          # not a run folder
    assert cli.main(["ask", "  ", "--scan-id", SCAN, "--repo", str(repo)]) == 2
    assert cli.main(["ask", "q", "--scan-id", SCAN, "--repo", str(repo), "--session", "../x"]) == 2
    assert cli.main(["ask", "q", "--scan-id", SCAN, "--repo", str(repo), "--max-steps", "0"]) == 2
    assert loader.calls == 0 and "orion ask:" in capsys.readouterr().err


def test_ask_with_a_scan_id_saves_under_dot_orion(env, tmp_path, capsys):
    _, repo, _ = env
    rc = cli.main(["ask", "who calls save?", "--scan-id", SCAN, "--repo", str(repo), "--session", "mine"])
    assert rc == 0 and (tmp_path / ".orion" / "ask" / SCAN / "chat" / "mine.jsonl").is_file()


def test_unknown_finding_is_a_usage_error_before_any_model_call(env, capsys):
    run_dir, repo, loader = env
    assert cli.main(["ask", "q", "--run", str(run_dir), "--finding", "99"]) == 2 and loader.calls == 0
    assert "there is no finding 99; this run has findings 1 to 1" in capsys.readouterr().err
    assert cli.main(["ask", "q", "--scan-id", SCAN, "--repo", str(repo), "--finding", "1"]) == 2 and loader.calls == 0
    assert not (run_dir / "chat").exists()


def test_a_known_finding_is_put_in_front_of_the_question(env, capsys):
    run_dir, _, loader = env
    seen = []
    generate = loader.model.generate
    loader.model.generate = lambda messages, **kw: seen.append(messages[-1]["content"]) or generate(messages, **kw)
    assert cli.main(["ask", "why?", "--run", str(run_dir), "--finding", "1"]) == 0
    assert seen[0].startswith("FINDING IN FOCUS (lead 0, verdict CONFIRM") and seen[0].endswith("why?")


def test_remote_model_prints_the_notice_to_stderr(env, capsys):
    run_dir, _, loader = env
    loader.model.remote, loader.model.base_url = True, "https://api.example.com/v1"
    assert cli.main(["ask", "who calls save?", "--run", str(run_dir)]) == 0
    err = capsys.readouterr().err
    assert chat.REMOTE_NOTICE.format(name="fake-model", host="api.example.com") in err and "(remote)" in err


def test_json_prints_the_saved_turn(env, capsys):
    run_dir, _, _ = env
    assert cli.main(["ask", "who calls save?", "--run", str(run_dir), "--json"]) == 0
    turn = json.loads(capsys.readouterr().out)
    assert turn["role"] == "assistant" and turn["text"] == "main calls it, at a.js:10."
    assert turn["steps"][0]["kind"] == "callers" and turn["model"] == {"name": "fake-model", "remote": False}


def test_a_model_failure_exits_1_and_an_ungrounded_place_is_marked(env, capsys):
    run_dir, _, loader = env
    loader.model.replies = [RuntimeError("metal died")]
    assert cli.main(["ask", "q", "--run", str(run_dir)]) == 1
    out = capsys.readouterr()
    assert "metal died" in out.err and out.out == ""
    loader.model.replies = ['{"action":"callers","function":"save"}', final("See a.js:10 and b.js:7.")]
    assert cli.main(["ask", "q", "--run", str(run_dir), "--max-steps", "3"]) == 0
    assert "Not shown by any tool result (ungrounded): b.js:7" in capsys.readouterr().out


def test_a_model_that_cannot_be_opened_exits_1(env, monkeypatch, capsys):
    run_dir, _, _ = env

    def boom(cfg, repo_path=None, on_event=None):
        raise FileNotFoundError("no weights")
    monkeypatch.setattr(models, "open_model", boom)
    assert cli.main(["ask", "q", "--run", str(run_dir)]) == 1 and "no weights" in capsys.readouterr().err
