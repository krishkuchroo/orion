"""`orion scan --engine agent`, wired into the CLI. Token-free and Neo4j-free: the build, the engine's stages and
the model loaders are replaced (see tests/test_cli_engine.py for the environment stubs)."""
from __future__ import annotations

import json

import pytest

from orion import cli
from orion.agent.scan import engine as agent_scan
from orion.contracts import Lead, Verdict
from tests.test_cli_engine import _repo, _stub_build, _stub_env

LEAD = Lead(index=0, shape="AG", text="input reaches the query", evidence="a.js:1", confidence="HIGH", file="a.js",
            line=1, cwe="CWE-89", source_uid="s1", sink_uid="k1")
STEP = {"n": 1, "tool": "read_code", "args": {"file": "a.js", "start": 1, "end": 1}, "result": {"lines": "x"},
        "error": None, "prompt_tokens": 10, "completion_tokens": -1, "cached_tokens": 0, "pass": "investigate",
        "item": "F0"}


@pytest.fixture
def env(monkeypatch, tmp_path):
    """A stubbed scan: `env.events`, `env.order` (what was loaded and run, in order), `env.run` (run's kwargs)."""
    class Env:
        pass
    e = Env()
    monkeypatch.chdir(tmp_path)
    e.repo = _repo(tmp_path)
    e.events = _stub_env(monkeypatch)
    e.build = _stub_build(monkeypatch)
    e.order, e.run, e.verdicts = [], {}, [Verdict(LEAD, "CONFIRM", "read it", "a.js:1 shows it")]
    e.model = type("M", (), {"name": "fake", "remote": False})()
    monkeypatch.setattr(agent_scan, "check_ready", lambda scan_id: e.order.append("check_ready"))
    monkeypatch.setattr(cli, "_open_agent_model", lambda repo, on_event: e.order.append("open agent model") or e.model)

    def run(scan_id, repo_path, on_event, **kw):
        e.order.append("run")
        e.run.update(scan_id=scan_id, repo_path=repo_path, **kw)
        kw["on_step"](dict(STEP))
        return e.verdicts
    monkeypatch.setattr(agent_scan, "run", run)
    return e


def test_engine_choice_accepts_agent():
    args = cli._build_parser().parse_args(["scan", "r", "--engine", "agent"])
    assert args.engine == "agent" and (args.max_flows, args.max_entries, args.judge_model) == (50, 20, None)
    args = cli._build_parser().parse_args(["scan", "r", "--engine", "agent", "--max-flows", "3", "--max-entries", "0",
                                           "--judge-model", "/m/orion-lm"])
    assert (args.max_flows, args.max_entries, args.judge_model) == (3, 0, "/m/orion-lm")


def test_agent_without_repo_exits_2(monkeypatch, tmp_path, capsys):
    monkeypatch.chdir(tmp_path)
    import orion.graph_build as graph_build
    monkeypatch.setattr(graph_build, "scan_id_for", lambda *a, **k: pytest.fail("reached the pipeline"))
    assert cli.main(["scan", "--scan-id", "x", "--engine", "agent", "--quiet"]) == 2
    assert "--engine agent needs the repo path for read_code even with --scan-id" in capsys.readouterr().err


def test_agent_builds_with_the_lm_profile(env):
    assert cli.main(["scan", str(env.repo), "--engine", "agent", "--quiet"]) == 0
    assert env.build["called"] and env.build["profile"].name.endswith("+lm")
    assert env.order == ["check_ready", "open agent model", "run"]


def test_agent_with_a_scan_id_asks_for_a_scan_built_for_it(env, monkeypatch):
    from orion.graph import scans
    asked = {}
    monkeypatch.setattr(scans, "check_usable", lambda scan_id, **kw: asked.update(kw) or None)
    assert cli.main(["scan", str(env.repo), "--scan-id", "prebuilt", "--engine", "agent", "--quiet"]) == 0
    assert asked["engine"] == "agent" and "called" not in env.build and env.run["scan_id"] == "prebuilt"


def test_agent_writes_verdicts_and_steps(env, tmp_path, capsys):
    run = tmp_path / "run"
    rc = cli.main(["scan", str(env.repo), "--engine", "agent", "--run-dir", str(run), "--quiet", "--max-flows", "4",
                   "--max-entries", "2", "--json", str(tmp_path / "o.json")])
    assert rc == 0 and (run / "verdicts.json").exists() and (run / "steps.jsonl").exists()
    verdicts = json.loads((run / "verdicts.json").read_text())
    assert verdicts == json.loads((tmp_path / "o.json").read_text())
    assert verdicts[0]["decision"] == "CONFIRM" and verdicts[0]["lead"]["shape"] == "AG"
    step = json.loads((run / "steps.jsonl").read_text().splitlines()[0])
    assert step["pass"] == "investigate" and step["item"] == "F0" and step["tool"] == "read_code" and step["ts"]
    assert step["prompt_tokens"] == 10 and step["completion_tokens"] is None      # not reported -> null, never a guess
    assert (env.run["max_flows"], env.run["max_entries"], env.run["lm_signals"]) == (4, 2, None)
    assert env.run["repo_path"] == str(env.repo) and env.run["model"] is env.model
    assert json.loads((run / "run.json").read_text())["engine"] == "agent"
    out = capsys.readouterr().out
    assert "[CONFIRM] lead 0 - shape AG" in out and "1 candidate leads" in out


def test_no_leads_is_exit_0_and_the_report_says_zero(env, capsys):
    env.verdicts = []
    assert cli.main(["scan", str(env.repo), "--engine", "agent", "--quiet"]) == 0
    assert "Orion: 0 candidate leads" in capsys.readouterr().out


def test_agent_never_runs_the_other_engines(env, monkeypatch):
    import orion.discover as discover
    import orion.verify as verify
    from orion.lm import engine as lm_engine
    for module, name in ((discover, "discover"), (verify, "verify_all"), (lm_engine, "discover_lm")):
        monkeypatch.setattr(module, name, lambda *a, **k: pytest.fail("another engine ran"))
    monkeypatch.setattr(cli, "_load_lm_model", lambda path: pytest.fail("the lm model was loaded"))
    assert cli.main(["scan", str(env.repo), "--engine", "agent", "--quiet"]) == 0


def test_judge_model_is_unloaded_before_the_agent_model_opens(env, monkeypatch):
    import orion.graphdb as graphdb
    from orion.agent import tools
    from orion.lm import engine as lm_engine

    class Judge:
        def unload(self):
            env.order.append("unload judge")

    class FakeDB:
        def close(self):
            env.order.append("close db")
    judged = {}

    def discover_lm(scan_id, repo_path, on_event, **kw):
        env.order.append("judge")
        judged.update(kw)
        on_event({"ts": "t", "phase": "discover", "shape": "LM", "lead": 0, "turn": 1, "event": "lead", "detail": "x"})
        on_event({"ts": "t", "phase": "discover", "shape": "LM", "lead": None, "turn": None, "event": "done", "detail": "1 lead"})
        return [LEAD]
    rows = [{"flow_id": "F0", "source_uid": "s1", "sink_uid": "k1"}, {"flow_id": "F1", "source_uid": "s2", "sink_uid": "k2"}]
    monkeypatch.setattr(cli, "_load_lm_model", lambda path: env.order.append(f"load judge {path}") or Judge())
    monkeypatch.setattr(lm_engine, "discover_lm", discover_lm)
    monkeypatch.setattr(graphdb, "GraphDB", FakeDB)
    monkeypatch.setattr(tools, "call", lambda ctx, name, args: {"rows": rows, "row_count": 2, "truncated": False})
    rc = cli.main(["scan", str(env.repo), "--scan-id", "prebuilt", "--engine", "agent", "--judge-model", "/m/orion-lm",
                   "--max-flows", "2", "--quiet"])
    assert rc == 0
    # The first "close db" is the scan's own node count, before any engine starts.
    assert env.order == ["close db", "check_ready", "load judge /m/orion-lm", "judge", "unload judge", "close db",
                         "open agent model", "run"]
    assert env.run["lm_signals"] == {"F0": "flagged", "F1": "not_flagged"} and judged["max_flows"] == 2
    # The judge's leads are not reported: no lead or done event of its own reaches the log, and no LM verdict.
    judge_events = [e for e in env.events if e["detail"].startswith("judge model:")]
    assert judge_events and all(e["event"] == "tool" and e["lead"] is None for e in judge_events)
    assert all(v.lead.shape == "AG" for v in env.verdicts)


def _judge(monkeypatch, discover_lm):
    import orion.graphdb as graphdb
    from orion.agent import tools
    from orion.lm import engine as lm_engine
    rows = [{"flow_id": "F0", "source_uid": "s1", "sink_uid": "k1"}, {"flow_id": "F1", "source_uid": "s2", "sink_uid": "k2"}]
    monkeypatch.setattr(cli, "_load_lm_model", lambda path: object())
    monkeypatch.setattr(lm_engine, "discover_lm", discover_lm)
    monkeypatch.setattr(graphdb, "GraphDB", lambda: type("D", (), {"close": lambda self: None})())
    monkeypatch.setattr(tools, "call", lambda ctx, name, args: {"rows": rows, "row_count": 2, "truncated": False})


def _lm_event(event, detail, turn=2):
    return {"ts": "t", "phase": "discover", "shape": "LM", "lead": None, "turn": turn, "event": event, "detail": detail}


@pytest.mark.parametrize("trouble", [
    lambda on_event, on_step: on_event(_lm_event("error", "batch 2 failed")),
    lambda on_event, on_step: on_event(_lm_event("warn", "context_overflow: the case does not fit")),
    lambda on_event, on_step: on_event(_lm_event("tool", "forced_final [error: not valid JSON]")),
    lambda on_event, on_step: on_step({"kind": "forced_final", "error": "not valid JSON"}),
])
def test_a_judge_pass_with_any_trouble_gives_no_not_flagged_signal(env, monkeypatch, trouble):
    """A flow the judge may not have judged gets no signal: a failed call is never passed on as an opinion."""
    def discover_lm(scan_id, repo_path, on_event, **kw):
        trouble(on_event, kw["on_step"])
        return [LEAD]
    _judge(monkeypatch, discover_lm)
    assert cli.main(["scan", str(env.repo), "--scan-id", "p", "--engine", "agent", "--judge-model", "/m", "--quiet"]) == 0
    assert env.run["lm_signals"] == {"F0": "flagged"}


def test_a_judge_model_that_cannot_be_loaded_exits_1_without_a_traceback(env, monkeypatch, capsys):
    _judge(monkeypatch, lambda *a, **k: [])

    def no_model(path):
        raise FileNotFoundError("no such model folder")
    monkeypatch.setattr(cli, "_load_lm_model", no_model)
    assert cli.main(["scan", str(env.repo), "--scan-id", "p", "--engine", "agent", "--judge-model", "/m", "--quiet"]) == 1
    assert "judge model could not be loaded" in capsys.readouterr().err and "open agent model" not in env.order


def test_the_scan_has_one_discover_start(env):
    """The engine writes the start event; the CLI's own notes are tool events."""
    assert cli.main(["scan", str(env.repo), "--engine", "agent", "--quiet"]) == 0
    assert not [e for e in env.events if (e["phase"], e["event"]) == ("discover", "start")]     # the engine is stubbed


def test_refused_engine_exits_1_with_the_reason(env, monkeypatch, tmp_path, capsys):
    def refuse(scan_id):
        raise agent_scan.EngineRefused("the overlay of scan sid is not complete (error: roles failed)")
    monkeypatch.setattr(agent_scan, "check_ready", refuse)
    run = tmp_path / "run"
    assert cli.main(["scan", str(env.repo), "--engine", "agent", "--run-dir", str(run), "--quiet"]) == 1
    assert "orion scan: the overlay of scan sid is not complete (error: roles failed)" in capsys.readouterr().err
    assert env.order == []                                  # refused before a model was opened
    record = json.loads((run / "run.json").read_text())
    assert record["status"] == "failed" and "overlay" in record["error"] and not (run / "verdicts.json").exists()


def test_a_refusal_from_the_run_itself_also_exits_1(env, monkeypatch, capsys):
    def run(*a, **k):
        raise agent_scan.EngineRefused("the work list of scan sid could not be built: flows: down")
    monkeypatch.setattr(agent_scan, "run", run)
    assert cli.main(["scan", str(env.repo), "--engine", "agent", "--quiet"]) == 1
    assert "work list" in capsys.readouterr().err


def test_a_model_that_cannot_be_opened_exits_1_without_a_traceback(env, monkeypatch, capsys):
    def no_model(repo, on_event):
        raise ValueError("provider openai needs ORION_LLM_BASE_URL and ORION_LLM_MODEL")
    monkeypatch.setattr(cli, "_open_agent_model", no_model)
    assert cli.main(["scan", str(env.repo), "--engine", "agent", "--quiet"]) == 1
    err = capsys.readouterr().err
    assert "model could not be opened" in err and "ORION_LLM_BASE_URL" in err and "run" not in env.order


def test_another_engines_error_is_not_taken_for_a_refusal():
    class EngineRefused(RuntimeError):
        pass
    assert not cli._is_agent_refusal(EngineRefused("x")) and cli._is_agent_refusal(agent_scan.EngineRefused("x"))
