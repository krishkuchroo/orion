"""Where the overlay is written: after persist in a build, after a reanalyze, and after `--scan-id`
re-indexes the text. An overlay that fails never costs the scan its graph. No Neo4j, no Joern."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from orion import cli, graph_build
from orion.graph import findings_store, overlay, overlay_store, scans
from tests.test_cli_engine import _repo, _stub_env
from tests.test_sink_profile import _stub_build


@pytest.fixture
def build(monkeypatch, tmp_path):
    """Run `graph_build.build` with every stage stubbed; returns (steps in order, events, run)."""
    _stub_build(monkeypatch, tmp_path, [], [])
    batch = SimpleNamespace(scan_id="sid", nodes=[], edges=[])
    monkeypatch.setattr(graph_build.joern_adapter, "normalize", lambda *a, **k: batch)
    steps, events = [], []
    monkeypatch.setattr(findings_store, "relink", lambda sid: 0)
    monkeypatch.setattr(overlay_store, "clear", lambda sid: steps.append("clear"))
    monkeypatch.setattr(graph_build.persist, "persist", lambda b: steps.append("persist") or {})
    monkeypatch.setattr(graph_build.scans, "mark_complete",
                        lambda sid, counts, **k: steps.append(("complete", k.get("overlay"), counts["mismatches"])))
    monkeypatch.setattr(overlay, "build_plan", lambda *a: "plan")
    monkeypatch.setattr(overlay_store, "write",
                        lambda plan: steps.append(("write", plan)) or {"counts": {}, "mismatches": []})
    monkeypatch.setattr(overlay_store, "link_text", lambda sid, **k: steps.append("link") or 3)

    def run(**kwargs):
        return graph_build.build(str(tmp_path), None, events.append, scan_id="sid", **kwargs)
    return steps, events, run


def test_overlay_follows_persist_and_the_text_index(build):
    steps, events, run = build
    assert run(on_batch=lambda batch: steps.append("indexed")) == "sid"
    assert sorted(steps[:2]) == ["indexed", "persist"]
    assert steps[2:] == ["clear", ("write", "plan"), "link", ("complete", "complete", [])]
    assert not [e for e in events if e["event"] in ("error", "warn")]


@pytest.mark.parametrize("module,name", [(overlay, "build_plan"), (overlay_store, "write"),
                                         (overlay_store, "link_text")])
def test_overlay_failure_does_not_fail_the_build(build, monkeypatch, module, name):
    steps, events, run = build

    def boom(*a, **k):
        raise RuntimeError("no\nroom")

    monkeypatch.setattr(module, name, boom)
    assert run() == "sid"
    errors = [e for e in events if e["event"] == "error"]
    assert len(errors) == 1 and errors[0]["phase"] == "build" and "overlay" in errors[0]["detail"]
    assert steps[-1] == ("complete", "error: RuntimeError: no room", [])
    assert steps[1] == steps[-2] == "clear" and steps.count("clear") == 2    # the old overlay, then the partial one


def test_a_failing_clear_is_still_one_error_and_no_failed_build(build, monkeypatch):
    steps, events, run = build

    def boom(sid):
        raise RuntimeError("down")

    monkeypatch.setattr(overlay_store, "clear", boom)
    for kwargs in ({}, {"overlay": False}):
        events.clear()
        assert run(**kwargs) == "sid"
        assert len([e for e in events if e["event"] == "error"]) == 1
        assert steps[-1] == ("complete", "error: RuntimeError: down", [])


def test_overlay_mismatch_is_a_warning_and_is_recorded(build, monkeypatch):
    steps, events, run = build
    monkeypatch.setattr(overlay_store, "write",
                        lambda plan: {"counts": {}, "mismatches": ["edges STEP: expected 2, written 1"]})
    monkeypatch.setattr(overlay_store, "link_text",
                        lambda sid, mismatches: mismatches.append("edges HAS_TEXT: expected 9, written 8") or 8)
    run()
    warns = [e for e in events if e["event"] == "warn"]
    assert len(warns) == 1 and "edges STEP: expected 2, written 1" in warns[0]["detail"]
    assert steps[-1] == ("complete", "error: 2 mismatches", ["overlay edges STEP: expected 2, written 1",
                                                             "overlay edges HAS_TEXT: expected 9, written 8"])


def test_a_failed_relink_does_not_cost_the_overlay(build, monkeypatch):
    steps, events, run = build

    def boom(sid):
        raise RuntimeError("no links")

    monkeypatch.setattr(findings_store, "relink", boom)
    run()
    assert steps[-3:] == [("write", "plan"), "link", ("complete", "complete", [])]
    [told] = [e for e in events if e["event"] in ("warn", "error")]
    assert told["event"] == "warn" and "no links" in told["detail"]


def test_overlay_can_be_turned_off(build):
    steps, _, run = build
    run(overlay=False)
    assert steps == ["persist", "clear", ("complete", None, [])]     # an older build's overlay still goes


def _scan_existing(monkeypatch, tmp_path, overlay_status, link_text):
    """`orion scan <repo> --scan-id prebuilt` on a scan whose record says `overlay_status`."""
    import orion.discover as discover
    import orion.embed as embed
    import orion.verify as verify
    real_redo = overlay_store.redo
    monkeypatch.chdir(tmp_path)
    events, steps = _stub_env(monkeypatch), []
    monkeypatch.setattr(overlay_store, "redo", real_redo)
    monkeypatch.setattr(overlay_store, "status", lambda sid: overlay_status)
    monkeypatch.setattr(scans, "set_overlay", lambda sid, status: steps.append(status))
    monkeypatch.setattr(discover, "discover", lambda *a, **k: [])
    monkeypatch.setattr(verify, "verify_all", lambda *a, **k: [])
    monkeypatch.setattr(embed, "index", lambda *a, **k: steps.append("index"))
    monkeypatch.setattr(overlay_store, "refresh_flows", lambda sid: steps.append("refresh") or {"mismatches": []})
    monkeypatch.setattr(overlay_store, "link_text", lambda sid, **k: steps.append("link") or link_text())
    assert cli.main(["scan", str(_repo(tmp_path)), "--scan-id", "prebuilt", "--quiet"]) == 0
    return steps, [e for e in events if e["event"] == "error"]


def test_scan_id_links_the_text_it_reindexed(monkeypatch, tmp_path):
    assert _scan_existing(monkeypatch, tmp_path, "complete", lambda: 1) == (["index", "link", "complete"], [])


def test_scan_id_records_a_failed_link(monkeypatch, tmp_path):
    def boom():
        raise RuntimeError("down")
    steps, errors = _scan_existing(monkeypatch, tmp_path, "complete", boom)
    assert steps == ["index", "link", "error: link_text failed: RuntimeError: down"]
    assert len(errors) == 1 and "down" in errors[0]["detail"]


@pytest.mark.parametrize("state", ["missing", "error: 3 mismatches"])
def test_scan_id_leaves_a_scan_without_a_whole_overlay_alone(monkeypatch, tmp_path, state):
    assert _scan_existing(monkeypatch, tmp_path, state, lambda: 1)[0] == ["index"]


def test_a_failed_redo_is_repaired_whole(monkeypatch, tmp_path):
    """After a failed refresh or link either half may be out of date, so the next run redoes both."""
    steps, errors = _scan_existing(monkeypatch, tmp_path, "error: refresh_flows failed: X: y", lambda: 1)
    assert (steps, errors) == (["index", "refresh", "link", "complete"], [])
