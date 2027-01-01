"""The guard benchmark: its format (no Joern), and in a slow test that Orion never answers wrongly."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from bench.guardbench import run
from orion import config

SOURCE = {"express": ".js", "flask": ".py", "django": ".py", "spring": ".java"}


@pytest.mark.parametrize("pack", run.PACKS)
def test_format(pack):
    folder = run.CASES / pack
    data = json.loads((folder / "expected.json").read_text())
    assert set(data) == {"status", "pack", "registrations"}
    assert data["status"] == "draft" and data["pack"] == pack
    assert len(data["registrations"]) >= 10
    assert {r["expect"] for r in data["registrations"]} == {"true", "false", "unknown"}
    for r in data["registrations"]:
        assert set(r) == {"file", "line", "http_method", "route", "expect", "note"}
        assert r["file"].endswith(SOURCE[pack]) and r["note"]
        assert r["http_method"] in (None, "GET", "POST", "PUT", "DELETE", "PATCH")
        lines = (folder / r["file"]).read_text().splitlines()
        assert 1 <= r["line"] <= len(lines) and lines[r["line"] - 1].strip(), r


def test_readme_says_draft():
    assert "draft until Krish reviews" in (run.CASES.parent / "README.md").read_text()


def test_compare_counts_each_kind():
    def reg(route, expect, line=1):
        return {"file": "a.js", "line": line, "http_method": "GET", "route": route, "expect": expect, "note": "n"}

    def got(route, guarded, line=1):
        return {"file_path": "a.js", "line": line, "http_method": "GET", "route": route, "guarded": guarded}
    out = run.compare(
        [reg("/a", "true"), reg("/b", "false"), reg("/c", "true"), reg("/d", "true"), reg("/e", "unknown"),
         reg("/f", "false")],
        [got("/a", "true"), got("/b", "true"), got("/c", "false"), got("/d", "unknown"), got("/x", "false"),
         got("/y", "unknown")])
    assert {k: len(v) for k, v in out.items()} == {
        "right": 2, "wrong_true": 1, "wrong_false": 1, "unknown": 2, "unlisted": 1}


@pytest.mark.slow
@pytest.mark.parametrize("pack", run.PACKS)
def test_no_wrong_answers(pack):
    if not Path(config.JOERN_HOME).exists():
        pytest.skip("Joern is not installed")
    out = run.compare(run.expected(pack), run.routes(pack))
    print(f"{pack}: {len(out['right'])} right, {len(out['unknown'])} unknown where an answer was expected")
    assert out["wrong_true"] == out["wrong_false"] == out["unlisted"] == []
    assert out["right"]
