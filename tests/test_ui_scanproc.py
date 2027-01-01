"""ScanManager: a scan is a child process the UI starts, follows through its log, and can stop."""
import asyncio
import json
import os
import sys
import time

import pytest

from orion.ui.scanproc import ScanBusy, ScanManager

# A stand-in for `python -m orion.cli`: parses the same argv, writes run.json + events, then behaves
# as the test's FAKE_MODE says. It records its argv so tests can assert how the repo path arrived.
FAKE = r'''
import json, os, sys, time
argv = sys.argv[1:]
run_dir = argv[argv.index("--run-dir") + 1]
mode = os.environ.get("FAKE_MODE", "ok")
os.makedirs(run_dir, exist_ok=True)
json.dump(argv, open(os.path.join(run_dir, "argv.json"), "w"))
if mode == "die_early":
    sys.stderr.write("orion scan: repo path not found or not a directory: nope\n")
    sys.exit(2)
def emit(phase, event, detail=""):
    with open(os.path.join(run_dir, "progress.jsonl"), "a") as f:
        f.write(json.dumps({"ts": "2026-01-01T00:00:00+00:00", "phase": phase, "event": event, "detail": detail}) + "\n")
json.dump({"scan_id": "f" * 40, "repo": argv[1], "engine": "lm", "status": "running"}, open(os.path.join(run_dir, "run.json"), "w"))
emit("build", "start", "building graph for " + argv[1])
if mode == "hang":
    while True:
        time.sleep(0.05)
emit("build", "done")
emit("report", "done")
json.dump({"scan_id": "f" * 40, "repo": argv[1], "engine": "lm", "status": "complete"}, open(os.path.join(run_dir, "run.json"), "w"))
'''


@pytest.fixture
def mgr(tmp_path, monkeypatch):
    fake = tmp_path / "fake_cli.py"
    fake.write_text(FAKE)
    m = ScanManager(str(tmp_path / "runs"), str(tmp_path / "models"), argv_prefix=[sys.executable, str(fake)])
    yield m
    m.shutdown()


def _wait(pred, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        if pred():
            return True
        time.sleep(0.02)
    return False


async def _collect(mgr, run_id):
    return [e async for e in mgr.follow(run_id)]


def test_start_streams_events_until_exit(mgr, tmp_path):
    started = mgr.start(str(tmp_path), "lm", None)
    events = asyncio.run(asyncio.wait_for(_collect(mgr, started["run_id"]), 15))
    assert [(e["phase"], e["event"]) for e in events] == [("build", "start"), ("build", "done"), ("report", "done")]
    assert mgr.status(started["run_id"]) == "complete" and mgr.active() is None
    assert started["run_id"].startswith("ui-") and os.path.isdir(started["run_dir"])


def test_second_start_raises_busy(mgr, tmp_path, monkeypatch):
    monkeypatch.setenv("FAKE_MODE", "hang")
    first = mgr.start(str(tmp_path), "lm", None)
    assert mgr.active()["run_id"] == first["run_id"]
    with pytest.raises(ScanBusy):
        mgr.start(str(tmp_path), "lm", None)


def test_stop_kills_group_and_marks_stopped(mgr, tmp_path, monkeypatch):
    monkeypatch.setenv("FAKE_MODE", "hang")
    started = mgr.start(str(tmp_path), "lm", None)
    assert _wait(lambda: os.path.exists(os.path.join(started["run_dir"], "progress.jsonl")))
    pid = mgr.active()["pid"]
    assert mgr.stop(started["run_id"]) is True
    assert _wait(lambda: mgr.active() is None)
    assert mgr.status(started["run_id"]) == "stopped"
    info = json.load(open(os.path.join(started["run_dir"], "run.json")))
    assert info["status"] == "stopped"
    assert info["finished"]   # a stopped run still records when it ended
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)
    assert mgr.stop(started["run_id"]) is False   # nothing left to stop


def test_child_dies_before_first_event_is_failed_with_stderr_tail(mgr, tmp_path, monkeypatch):
    monkeypatch.setenv("FAKE_MODE", "die_early")
    started = mgr.start(str(tmp_path), "lm", None)
    events = asyncio.run(asyncio.wait_for(_collect(mgr, started["run_id"]), 15))
    assert events == []
    assert mgr.status(started["run_id"]) == "failed"
    info = json.load(open(os.path.join(started["run_dir"], "run.json")))
    assert info["status"] == "failed" and "repo path not found" in info["error"] and info["exit_code"] == 2


def test_repo_path_with_spaces_is_one_argv(mgr, tmp_path):
    repo = tmp_path / "my repo; rm -rf x"
    repo.mkdir()
    started = mgr.start(str(repo), "lm", "jssrc")
    asyncio.run(asyncio.wait_for(_collect(mgr, started["run_id"]), 15))
    argv = json.load(open(os.path.join(started["run_dir"], "argv.json")))
    assert argv[:2] == ["scan", str(repo)]
    assert argv[argv.index("--engine") + 1] == "lm" and argv[argv.index("--language") + 1] == "jssrc"
    assert argv[argv.index("--model") + 1] == os.path.join(str(tmp_path / "models"), "orion-lm")
    assert "--quiet" in argv


def test_claude_engine_passes_no_model(mgr, tmp_path):
    started = mgr.start(str(tmp_path), "claude", None)
    asyncio.run(asyncio.wait_for(_collect(mgr, started["run_id"]), 15))
    argv = json.load(open(os.path.join(started["run_dir"], "argv.json")))
    assert "--model" not in argv and "--language" not in argv


def test_agent_engine_is_offered_and_passes_no_model(mgr, tmp_path):
    from orion.ui import scanproc
    assert scanproc.ENGINES == ("lm", "claude", "agent")
    started = mgr.start(str(tmp_path), "agent", "pythonsrc")
    asyncio.run(asyncio.wait_for(_collect(mgr, started["run_id"]), 15))
    argv = json.load(open(os.path.join(started["run_dir"], "argv.json")))
    assert argv[argv.index("--engine") + 1] == "agent" and "--model" not in argv
    assert argv[argv.index("--language") + 1] == "pythonsrc"


def test_callbacks_fire_on_start_and_exit(tmp_path):
    fake = tmp_path / "fake_cli.py"
    fake.write_text(FAKE)
    seen = []
    m = ScanManager(str(tmp_path / "runs"), "models", argv_prefix=[sys.executable, str(fake)],
                    on_start=lambda: seen.append("start"), on_exit=lambda: seen.append("exit"))
    started = m.start(str(tmp_path), "lm", None)
    asyncio.run(asyncio.wait_for(_collect(m, started["run_id"]), 15))
    assert _wait(lambda: seen == ["start", "exit"])


def test_unknown_engine_rejected(mgr, tmp_path):
    with pytest.raises(ValueError):
        mgr.start(str(tmp_path), "gpt", None)


def test_run_is_recorded_the_moment_it_starts(mgr, tmp_path, monkeypatch):
    """The UI opens the run right after POST /api/scans, before the child has written anything:
    the run dir must already say what was started."""
    monkeypatch.setenv("FAKE_MODE", "hang")
    started = mgr.start(str(tmp_path), "lm", "pythonsrc")
    info = json.load(open(os.path.join(started["run_dir"], "run.json")))     # no waiting
    assert info["status"] == "running" and info["repo"] == str(tmp_path) and info["engine"] == "lm"
    assert info["language"] == "pythonsrc" and info["started"] and info["scan_id"] is None
    from orion.ui.runs import RunStore
    meta = RunStore([str(tmp_path / "runs")], str(tmp_path / "none")).get(started["run_id"])
    assert meta is not None and meta["status"] == "running" and meta["repo"] == str(tmp_path)
