"""Which files an incremental build parses, and when it parses the whole repo (graph/incremental.py).
Joern is never run: `_parse` is replaced by a fake that writes one function per .js file."""
from __future__ import annotations

import itertools
from pathlib import Path

import pytest

from orion.graph import cache, incremental
from tests import incremental_samples as S

FILES = ("a.js", "b.js", "lib/c.js", "lib/d.js")


@pytest.fixture
def env(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    (repo / "lib").mkdir(parents=True)
    for rel in FILES:
        (repo / rel).write_text(f"// {rel}\n")
    (repo / "package.json").write_text("{}")
    (repo / "node_modules").mkdir()
    (repo / "node_modules" / "dep.js").write_text("x")
    monkeypatch.setenv("ORION_REPO_ID", "test-repo")
    monkeypatch.delenv("ORION_INCREMENTAL_FULL_EVERY", raising=False)
    monkeypatch.setattr(incremental, "joern_version", lambda: "4.0")
    # No frontend passed the parity test, so none is enabled; these tests switch one on to test the machinery.
    monkeypatch.setattr(incremental, "PER_FILE_FRONTENDS", frozenset({"jssrc"}))
    parsed: list[list[str]] = []
    ids = itertools.count(1000, 1000)

    def fake_parse(folder, frontend, out_jsonl):
        base = next(ids)                       # every parse numbers its nodes differently, as Joern does
        root = Path(folder)
        names = sorted(p.relative_to(root).as_posix() for p in root.rglob("*.js")
                       if "node_modules" not in p.parts and not p.name.startswith("ignored"))
        parsed.append(names)
        files, segments = [], []
        for n, rel in enumerate(names):
            fid, mid = base + n * 10, base + n * 10 + 1
            files.append(S.vertex(fid, "FILE", NAME=rel))
            segments.append(S.segment(mid, f"{rel}::program", fid, calls=[(mid + 1, "<operator>.assignment(x)", base + 999)]))
        segments.append(S.segment(base + 999, "<operator>.assignment", None, external=True))
        S.write(out_jsonl, files + [S.vertex(base + 998, "FILE", NAME="N/A")], segments)

    monkeypatch.setattr(incremental, "_parse", fake_parse)
    return repo, cache.SegmentCache(str(tmp_path / "cache")), parsed, tmp_path


def build(env, n=0):
    repo, c, _, tmp = env
    return incremental.build_segments(str(repo), "jssrc", c, str(tmp / f"work{n}-{len(list(tmp.iterdir()))}"))


def names(path):
    return sorted(s["vertices"][0]["properties"]["FULL_NAME"] for s in S.read(path)[1])


def test_no_frontend_is_enabled_until_it_passes_the_parity_test():
    assert incremental.PER_FILE_FRONTENDS == frozenset()


def test_a_frontend_that_is_not_enabled_parses_everything(env):
    repo, c, parsed, tmp = env
    assert incremental.plan_files(str(repo), "javasrc", c).fallback_reason == "per-file parsing is not enabled for javasrc"
    _, stats = incremental.build_segments(str(repo), "javasrc", c, str(tmp / "w"))
    assert stats["mode"] == "full" and stats["files_parsed"] is None and len(parsed) == 1
    assert not (tmp / "cache").exists()


def test_the_first_build_has_no_cache_yet_and_fills_it(env):
    repo, c, parsed, _ = env
    assert incremental.plan_files(str(repo), "jssrc", c).fallback_reason == "no cache yet"
    path, stats = build(env)
    assert stats == {"mode": "full", "files_parsed": 4, "files_cached": 0, "seconds": stats["seconds"],
                     "fallback_reason": "no cache yet"}
    assert parsed == [list(FILES)]
    plan = incremental.plan_files(str(repo), "jssrc", c)
    assert (plan.cached, plan.to_parse, plan.fallback_reason) == (list(FILES), [], None)


def test_one_changed_file_is_the_only_one_parsed(env):
    repo, c, parsed, _ = env
    full_path, _ = build(env)
    whole = S.relation_multiset(full_path)
    (repo / "lib" / "c.js").write_text("// changed\n")
    plan = incremental.plan_files(str(repo), "jssrc", c)
    assert (plan.cached, plan.to_parse, plan.fallback_reason) == (["a.js", "b.js", "lib/d.js"], ["lib/c.js"], None)
    path, stats = build(env)
    assert (stats["mode"], stats["files_parsed"], stats["files_cached"], stats["fallback_reason"]) == ("per_file", 1, 3, None)
    assert parsed[1] == ["lib/c.js"]                       # the mirror held that file and nothing else
    assert S.relation_multiset(path) == whole              # same graph, by names
    assert [f["properties"]["NAME"] for f in S.read(path)[0]["files"]] == ["N/A", *FILES]
    assert incremental.plan_files(str(repo), "jssrc", c).to_parse == []


def test_nothing_changed_runs_no_parser(env):
    _, _, parsed, _ = env
    full_path, _ = build(env)
    path, stats = build(env)
    assert (stats["mode"], stats["files_parsed"], stats["files_cached"]) == ("per_file", 0, 4) and len(parsed) == 1
    assert S.relation_multiset(path) == S.relation_multiset(full_path)


def test_a_changed_resolution_file_parses_everything(env):
    repo, c, _, _ = env
    build(env)
    (repo / "package.json").write_text('{"dependencies": {}}')
    assert incremental.plan_files(str(repo), "jssrc", c).fallback_reason == "package.json changed"
    (repo / "package.json").write_text("{}")
    (repo / "lib" / "tsconfig.json").write_text("{}")
    assert incremental.plan_files(str(repo), "jssrc", c).fallback_reason == "lib/tsconfig.json changed"
    assert build(env)[1]["mode"] == "full"
    assert incremental.plan_files(str(repo), "jssrc", c).fallback_reason is None


def test_too_many_changed_files_parse_everything(env):
    repo, c, _, _ = env
    build(env)
    (repo / "a.js").write_text("// 1\n")
    assert incremental.plan_files(str(repo), "jssrc", c).fallback_reason is None          # 1 of 4 is under the share
    (repo / "b.js").write_text("// 2\n")
    plan = incremental.plan_files(str(repo), "jssrc", c)
    assert plan.fallback_reason == "too many files changed" and plan.to_parse == list(FILES) and plan.cached == []


def test_a_full_rebuild_is_scheduled(env, monkeypatch):
    repo, c, parsed, _ = env
    monkeypatch.setenv("ORION_INCREMENTAL_FULL_EVERY", "3")
    assert build(env)[1]["fallback_reason"] == "no cache yet"
    assert build(env)[1]["mode"] == "per_file"
    assert build(env)[1]["mode"] == "per_file"
    assert incremental.plan_files(str(repo), "jssrc", c).fallback_reason == "scheduled full rebuild"
    assert build(env)[1] | {"seconds": 0} == {"mode": "full", "files_parsed": 4, "files_cached": 0, "seconds": 0,
                                              "fallback_reason": "scheduled full rebuild"}
    assert build(env)[1]["mode"] == "per_file" and len(parsed) == 2


def test_a_deleted_file_is_simply_absent_from_the_plan(env):
    repo, c, parsed, _ = env
    build(env)
    (repo / "lib" / "d.js").unlink()
    plan = incremental.plan_files(str(repo), "jssrc", c)
    assert (plan.cached, plan.to_parse, plan.fallback_reason) == (["a.js", "b.js", "lib/c.js"], [], None)
    path, stats = build(env)
    assert stats["mode"] == "per_file" and len(parsed) == 1
    assert names(path) == ["<operator>.assignment", "a.js::program", "b.js::program", "lib/c.js::program"]


def test_a_corrupt_entry_is_parsed_again(env):
    repo, c, parsed, tmp = env
    full_path, _ = build(env)
    key = incremental._keys(str(repo), "jssrc", c)("b.js", incremental._sha256(repo / "b.js"))
    c._path(key).write_bytes(c._path(key).read_bytes()[:20])
    plan = incremental.plan_files(str(repo), "jssrc", c)
    assert plan.to_parse == ["b.js"] and plan.fallback_reason is None
    path, stats = build(env)
    assert stats["files_parsed"] == 1 and parsed[1] == ["b.js"]
    assert S.relation_multiset(path) == S.relation_multiset(full_path)
    assert c.get(key) is not None


def test_a_file_the_parser_ignores_is_remembered(env):
    repo, c, parsed, _ = env
    (repo / "ignored.js").write_text("x")
    build(env)
    plan = incremental.plan_files(str(repo), "jssrc", c)
    assert "ignored.js" in plan.cached and plan.to_parse == []
    path, _ = build(env)
    assert len(parsed) == 1 and "ignored.js" not in [f["properties"]["NAME"] for f in S.read(path)[0]["files"]]


def test_a_new_file_is_parsed_and_added(env):
    repo, c, parsed, _ = env
    for n in range(4):                                      # room under the share for one new file
        (repo / f"e{n}.js").write_text("x")
    build(env)
    (repo / "new.js").write_text("x")
    path, stats = build(env)
    assert stats["mode"] == "per_file" and parsed[1] == ["new.js"] and "new.js::program" in names(path)


def test_a_failed_parse_leaves_the_cache_as_it_was(env, monkeypatch):
    repo, c, _, _ = env
    build(env)
    (repo / "a.js").write_text("// changed\n")

    def boom(*a):
        raise RuntimeError("joern-parse failed")
    monkeypatch.setattr(incremental, "_parse", boom)
    with pytest.raises(RuntimeError, match="joern-parse failed"):
        build(env)
    assert incremental.plan_files(str(repo), "jssrc", c).to_parse == ["a.js"]


def test_joern_version_comes_from_the_jar_name(tmp_path, monkeypatch):
    monkeypatch.undo()
    (tmp_path / "lib").mkdir()
    monkeypatch.setattr(incremental.joern_adapter, "_joern_home", lambda: tmp_path)
    assert incremental.joern_version() == "unknown"
    (tmp_path / "lib" / "io.joern.joern-cli-4.0.569.jar").write_text("")
    assert incremental.joern_version() == "4.0.569"
