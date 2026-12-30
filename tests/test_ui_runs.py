"""Run store for the UI: parses real run logs, derives timings from recorded timestamps only."""
import datetime
import json
import os

import pytest

from orion.ui import runs

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APISERVER = os.path.join(ROOT, "examples", "apiserver")
APEX_LOG = os.path.join(ROOT, "examples", "apex", "report.log")


def _ts(s):
    return datetime.datetime.fromisoformat(s)


def _write(run_dir, events, tail=""):
    os.makedirs(run_dir, exist_ok=True)
    with open(os.path.join(run_dir, "progress.jsonl"), "w") as f:
        for e in events:
            f.write(json.dumps(e) + "\n")
        f.write(tail)


def _ev(ts, phase, event, detail="", **kw):
    return {"ts": ts, "phase": phase, "event": event, "detail": detail, **kw}


def test_read_events_skips_truncated_line(tmp_path):
    _write(tmp_path, [_ev("2026-01-01T00:00:00+00:00", "build", "start")], tail='{"ts": "2026-01-01T00:0')
    events, skipped = runs.read_events(str(tmp_path))
    assert len(events) == 1 and skipped == 1


def test_read_events_missing_log_is_empty(tmp_path):
    assert runs.read_events(str(tmp_path)) == ([], 0)


def test_phase_timings_from_real_apiserver_log():
    events, skipped = runs.read_events(APISERVER)
    assert skipped == 0
    build = [e for e in events if e.get("phase") == "build" and e.get("ts")]
    expected = (_ts(build[-1]["ts"]) - _ts(build[0]["ts"])).total_seconds()
    timings = runs.phase_timings(events)
    assert [t["phase"] for t in timings] == ["build", "discover", "verify", "report"]
    b = timings[0]
    assert b["seconds"] == pytest.approx(expected) and b["status"] == "done"
    assert b["started"] == build[0]["ts"] and b["ended"] == build[-1]["ts"]


def test_phase_running_when_no_done_event():
    events = [_ev("2026-01-01T00:00:00+00:00", "build", "start"),
              _ev("2026-01-01T00:00:10+00:00", "build", "timing", "parse: 9.0s")]
    assert runs.phase_timings(events)[0]["status"] == "running"


def test_phase_error_status():
    events = [_ev("2026-01-01T00:00:00+00:00", "discover", "start"),
              _ev("2026-01-01T00:00:10+00:00", "discover", "error", "boom")]
    assert runs.phase_timings(events)[0]["status"] == "error"


def test_phase_seconds_none_without_two_timestamps():
    events = runs.import_report_log(APEX_LOG)
    t = runs.phase_timings(events)
    assert t and all(x["seconds"] is None for x in t)


def test_events_without_phase_do_not_crash():
    events = [{"event": "tool", "detail": "MATCH (n) RETURN n"}, {"detail": "x"}, "junk", None,
              _ev("2026-01-01T00:00:00+00:00", "verify", "start")]
    assert [t["phase"] for t in runs.phase_timings(events)] == ["verify"]


def test_build_stats_parses_total():
    stats = runs.build_stats(runs.import_report_log(APEX_LOG))
    assert stats["nodes"] == 160814 and stats["edges"] == 339405 and stats["total_seconds"] == 519.8
    assert {"label": "parse (cpg.bin)", "seconds": 42.2} in stats["steps"]


def test_build_stats_keeps_non_duration_facts():
    events, _ = runs.read_events(APISERVER)
    stats = runs.build_stats(events)
    assert stats["nodes"] == 275453 and stats["edges"] == 484402
    assert {"label": "reachability", "seconds": 0.5} in stats["steps"]
    assert "pathfind: 300 candidate flows from 83999 sources to 2425 sink hits" in stats["facts"]


def test_build_stats_empty_is_none():
    assert runs.build_stats([]) == {"nodes": None, "edges": None, "total_seconds": None, "steps": [], "facts": []}


def test_import_report_log_fields():
    events = runs.import_report_log(APEX_LOG)
    v = [e for e in events if e["event"] == "verdict"][0]
    assert v == {"ts": None, "phase": "verify", "event": "verdict", "shape": "C", "lead": 3, "turn": None,
                 "detail": "CONFIRM"}
    assert events[0]["phase"] == "build" and events[0]["detail"].startswith("building graph for")


def test_replay_gap_scaling_and_cap():
    events = [_ev("2026-01-01T00:00:00+00:00", "build", "start"),
              _ev("2026-01-01T00:00:08+00:00", "build", "timing"),
              _ev("2026-01-01T00:10:08+00:00", "build", "done")]
    assert [d for d, _ in runs.replay(events, 4)] == [0, 2.0, 5.0]
    assert [d for d, _ in runs.replay(events, None)] == [0, 0, 0]


def test_replay_no_ts_gets_zero_delay():
    events = [_ev("2026-01-01T00:00:00+00:00", "verify", "start"), {"event": "tool", "detail": "q"},
              _ev("2026-01-01T00:00:04+00:00", "verify", "verdict")]
    assert [d for d, _ in runs.replay(events, 1)] == [0, 0, 4.0]


def test_replay_fixed_step_when_log_has_no_timestamps():
    events = runs.import_report_log(APEX_LOG)[:3]
    assert [d for d, _ in runs.replay(events, 1)] == [0, 0.15, 0.15]


def test_store_lists_examples_and_runs(tmp_path):
    root = tmp_path / "runs"
    run = root / "abcdef0123456789" / "20260101T000000Z"
    _write(run, [_ev("2026-01-01T00:00:00+00:00", "build", "start", "building graph for /tmp/my repo"),
                 _ev("2026-01-01T00:00:05+00:00", "report", "done")])
    store = runs.RunStore([str(root)], os.path.join(ROOT, "examples"))
    by_id = {r["id"]: r for r in store.list()}
    live = by_id["abcdef012345-20260101T000000Z"]
    assert live["scan_id"] == "abcdef0123456789" and live["repo"] == "/tmp/my repo"
    assert live["status"] == "complete" and live["example"] is False and live["has_verdicts"] is False
    api = by_id["example-apiserver"]
    assert api["example"] is True and api["has_verdicts"] is True and api["has_timestamps"] is True
    assert api["counts"] == {"CONFIRM": 5, "REJECT": 3}
    assert api["scan_id"] == "b04d0891350f5826b6f57432c2c92a4229a1ff22"
    apex = by_id["example-apex"]
    assert apex["has_timestamps"] is False and apex["counts"] == {"CONFIRM": 2, "REJECT": 1, "ERROR": 3}
    assert store.get("nope") is None
    assert len(store.verdicts("example-apex")) == 6 and store.verdicts(live["id"]) is None
    assert len(store.events("example-apex")[0]) > 100


def test_store_incomplete_run_and_run_json_wins(tmp_path):
    root = tmp_path / "runs"
    a = root / "_ui" / "20260101T000000Z"
    _write(a, [_ev("2026-01-01T00:00:00+00:00", "build", "start", "building graph for /r")])
    (a / "run.json").write_text(json.dumps({"scan_id": "f" * 40, "repo": "/r", "engine": "lm", "status": "stopped"}))
    b = root / "1234" / "20260102T000000Z"
    _write(b, [_ev("2026-01-02T00:00:00+00:00", "build", "start", "building graph for /r")])
    store = runs.RunStore([str(root)], str(tmp_path / "none"))
    rows = store.list()
    assert [r["status"] for r in rows] == ["incomplete", "stopped"]  # newest first
    assert rows[1]["scan_id"] == "f" * 40 and rows[1]["engine"] == "lm"
    assert store.run_dir(rows[1]["id"]) == str(a)


def test_import_report_log_unknown_phase_is_none_not_a_phase_named_question_mark():
    # monitor._format_event prints "?" for an event that carried no phase; that is "not recorded".
    events = runs.import_report_log(APEX_LOG)
    assert not any(e["phase"] == "?" or e["event"] == "?" for e in events)
    assert "?" not in [t["phase"] for t in runs.phase_timings(events)]
    assert any(e["phase"] is None and e["event"] == "tool" for e in events)
