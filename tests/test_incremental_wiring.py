"""`graph_build.build(..., incremental=True)` and `orion scan --incremental`: the wiring, with every stage stubbed."""
from __future__ import annotations

import json

import pytest

from orion import cli, graph_build
from orion.graph import cache, incremental, stream_build
from tests.test_cli_engine import _repo, _stub_env
from tests.test_cli_engine import _stub_build as _stub_cli_build
from tests.test_sink_profile import _stub_build

STATS = {"mode": "per_file", "files_parsed": 1, "files_cached": 3, "seconds": 0.2, "fallback_reason": None}
ENVELOPE = {"nodes": [], "edges": [], "entry_methods": [], "callback_sites": [], "method_annotations": {}}


@pytest.fixture
def build(monkeypatch, tmp_path):
    _stub_build(monkeypatch, tmp_path, [], [])
    seen = {"segments": [], "envelope": [], "producer": [], "cpg": [], "complete": []}

    def build_segments(repo, frontend, cache_, work):
        seen["segments"].append((repo, frontend, type(cache_).__name__))
        return f"{work}/segments.jsonl", dict(STATS)

    def build_envelope(cpg_bin, work, profile, **kwargs):
        seen["envelope"].append((cpg_bin, kwargs))
        return dict(ENVELOPE)

    monkeypatch.setattr(incremental, "build_segments", build_segments)
    monkeypatch.setattr(stream_build, "build_envelope", build_envelope)
    monkeypatch.setattr(stream_build, "run_producer", lambda *a: seen["producer"].append(a) or 0)
    monkeypatch.setattr(graph_build.joern_adapter, "ensure_cpg", lambda *a: seen["cpg"].append(a) or "cpg.bin")
    monkeypatch.setattr(graph_build.scans, "mark_complete", lambda sid, counts, **k: seen["complete"].append(k))
    events: list[dict] = []

    def run(**kwargs):
        return graph_build.build(str(tmp_path), None, events.append, scan_id="sid", overlay=False, **kwargs)
    return seen, events, run


def test_incremental_build_reads_assembled_segments_and_never_parses_the_whole_repo(build):
    seen, events, run = build
    assert run(stream=True, incremental=True) == "sid"
    assert len(seen["segments"]) == 1 and seen["segments"][0][1:] == ("jssrc", "SegmentCache")
    (cpg_bin, kwargs), = seen["envelope"]
    assert cpg_bin == "" and kwargs["resume"] is True
    assert seen["producer"] == [] and seen["cpg"] == []
    assert json.loads(seen["complete"][0]["incremental"]) == STATS        # a scalar, as the record needs
    assert any(e["event"] == "timing" and e["detail"].startswith("incremental: {") for e in events)


def test_a_build_without_the_flag_never_touches_the_cache(build, monkeypatch):
    seen, events, run = build

    def no_cache(*a, **k):
        raise AssertionError("the cache was opened")
    monkeypatch.setattr(cache, "SegmentCache", no_cache)
    assert run(stream=True) == "sid"
    assert seen["segments"] == [] and len(seen["cpg"]) == 1
    assert seen["envelope"][0][1].get("resume") is None
    assert seen["complete"] == [{"overlay": None}] or "incremental" not in seen["complete"][0]
    assert not any("incremental" in e["detail"] for e in events)


def test_incremental_without_the_stream_build_is_ignored_with_a_warning(build):
    seen, events, run = build
    assert run(stream=False, incremental=True) == "sid"
    assert seen["segments"] == [] and seen["envelope"] == []
    assert any(e["event"] == "warn" and "--incremental" in e["detail"] for e in events)


def test_scan_flag_defaults_off():
    parse = cli._build_parser().parse_args
    assert parse(["scan", "r"]).incremental is False and parse(["scan", "r", "--incremental"]).incremental is True


@pytest.mark.parametrize("flag, expected", [([], None), (["--incremental"], True)])
def test_orion_scan_passes_the_flag_only_when_given(monkeypatch, tmp_path, flag, expected):
    monkeypatch.chdir(tmp_path)
    repo = _repo(tmp_path)
    import orion.discover as discover
    import orion.verify as verify
    monkeypatch.setattr(discover, "discover", lambda *a, **k: [])
    monkeypatch.setattr(verify, "verify_all", lambda *a, **k: [])
    _stub_env(monkeypatch)
    captured = _stub_cli_build(monkeypatch)
    assert cli.main(["scan", str(repo), "--quiet", *flag]) == 0 and captured["called"]
    assert captured.get("incremental") is expected
