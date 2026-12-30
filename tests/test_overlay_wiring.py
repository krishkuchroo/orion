"""Where the overlay is written: after persist in a build, after a reanalyze, and after `--scan-id`
re-indexes the text. An overlay that fails never costs the scan its graph. No Neo4j, no Joern."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from orion import cli, graph_build
from orion.graph import overlay, overlay_store
from tests.test_cli_engine import _repo, _stub_env
from tests.test_sink_profile import _stub_build


@pytest.fixture
def build(monkeypatch, tmp_path):
    """Run `graph_build.build` with every stage stubbed; returns (steps in order, events, run)."""
    _stub_build(monkeypatch, tmp_path, [], [])
    batch = SimpleNamespace(scan_id="sid", nodes=[], edges=[])
    monkeypatch.setattr(graph_build.joern_adapter, "normalize", lambda *a, **k: batch)
    steps, events = [], []
    monkeypatch.setattr(graph_build.persist, "persist", lambda b: steps.append("persist") or {})
    monkeypatch.setattr(graph_build.scans, "mark_complete",
                        lambda sid, counts, **k: steps.append(("complete", k.get("overlay"))))
    monkeypatch.setattr(overlay, "build_plan", lambda *a: "plan")
    monkeypatch.setattr(overlay_store, "write",
                        lambda plan: steps.append(("write", plan)) or {"counts": {}, "mismatches": []})
    monkeypatch.setattr(overlay_store, "link_text", lambda sid: steps.append("link") or 3)

    def run(**kwargs):
        return graph_build.build(str(tmp_path), None, events.append, scan_id="sid", **kwargs)
    return steps, events, run


def test_overlay_follows_persist_and_the_text_index(build):
    steps, events, run = build
    assert run(on_batch=lambda batch: steps.append("indexed")) == "sid"
    assert sorted(steps[:2]) == ["indexed", "persist"]
    assert steps[2:] == [("write", "plan"), "link", ("complete", "complete")]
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
    assert steps[-1] == ("complete", "error: RuntimeError: no room")


def test_overlay_mismatch_is_a_warning(build, monkeypatch):
    steps, events, run = build
    monkeypatch.setattr(overlay_store, "write",
                        lambda plan: {"counts": {}, "mismatches": ["edges STEP: expected 2, written 1"]})
    run()
    warns = [e for e in events if e["event"] == "warn"]
    assert len(warns) == 1 and "edges STEP: expected 2, written 1" in warns[0]["detail"]
    assert steps[-1] == ("complete", "complete")


def test_overlay_can_be_turned_off(build):
    steps, _, run = build
    run(overlay=False)
    assert steps == ["persist", ("complete", None)]


def _scan_existing(monkeypatch, tmp_path, link_text):
    import orion.discover as discover
    import orion.embed as embed
    import orion.verify as verify
    monkeypatch.chdir(tmp_path)
    events, steps = _stub_env(monkeypatch), []
    monkeypatch.setattr(discover, "discover", lambda *a, **k: [])
    monkeypatch.setattr(verify, "verify_all", lambda *a, **k: [])
    monkeypatch.setattr(embed, "index", lambda *a, **k: steps.append("index"))
    monkeypatch.setattr(overlay_store, "link_text", lambda sid: steps.append(sid) or link_text())
    assert cli.main(["scan", str(_repo(tmp_path)), "--scan-id", "prebuilt", "--quiet"]) == 0
    return steps, events


def test_scan_id_links_the_text_it_reindexed(monkeypatch, tmp_path):
    steps, events = _scan_existing(monkeypatch, tmp_path, lambda: 1)
    assert steps == ["index", "prebuilt"]
    assert not [e for e in events if e["event"] == "error" and "text" in e["detail"]]


def test_scan_id_survives_a_failed_link(monkeypatch, tmp_path):
    def boom():
        raise RuntimeError("down")
    _, events = _scan_existing(monkeypatch, tmp_path, boom)
    assert len([e for e in events if e["event"] == "error" and "down" in e["detail"]]) == 1
