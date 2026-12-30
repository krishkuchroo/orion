"""Parity, per language: an incremental (per-file) build must give the graph a whole-repo build gives.

Slow: every case runs Joern several times. Needs `fixtures/NodeGoat` and `fixtures/pygoat` (pinned as in
test_stream_build.py); no Neo4j. Run it on purpose, holding the heavy-job lock:

    ./.venv/bin/python -m pytest tests/test_incremental_parity.py -q -m slow

Acting on the result (plan 4, Task 7): a language that fails because Joern's whole-repo call or type
resolution cannot be reproduced per file is removed from `incremental.PER_FILE_FRONTENDS` and its failing
cases are marked xfail (strict) with the reason. The comparison is never weakened to make it pass. The test
switches per-file parsing on for the fixture's language itself, so a language that is off is still measured.
"""
from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from orion.graph import cache, deps, incremental, joern_adapter, pathfind, profiles, reachability, stream_build
from tests import graph_snapshot

NODEGOAT, PYGOAT = "fixtures/NodeGoat", "fixtures/pygoat"
FLOWS_TO = {NODEGOAT: 217, PYGOAT: 1075}
_SKIP = shutil.ignore_patterns("cpg.bin", ".git", "node_modules", "export", "fixtures", ".orion", "__pycache__")
# Each set stays under incremental.MAX_CHANGED_SHARE of the fixture's source files.
TOUCH = {
    NODEGOAT: {"one_route_file": ["app/routes/index.js"],
               "one_data_file": ["app/data/user-dao.js"],
               "five_files": ["app/routes/session.js", "app/routes/profile.js", "app/data/profile-dao.js",
                              "app/data/allocations-dao.js", "server.js"]},
    PYGOAT: {"one_route_file": ["introduction/urls.py"],
             "one_data_file": ["introduction/models.py"],
             "five_files": ["introduction/views.py", "introduction/apis.py", "introduction/utility.py",
                            "challenge/views.py", "pygoat/urls.py"]},
}
FRONTEND = {NODEGOAT: "jssrc", PYGOAT: "pythonsrc"}
# Measured 2026-12-30 (docs/notes/incremental-parity-2026-12-30.md). The cases that pass do so only because
# the files they touch make no call that Joern resolves through a file left out of the mirror.
JS_GAP = ("jssrc resolves required modules and passed-in types only with the whole repo in view: index.js "
          "parsed alone links `new SessionHandler(db)` to a stub named `session` and loses 26 resolved "
          "`app.get`/`app.use` links, so 81 CandidateFlow ranks move. jssrc is not in PER_FILE_FRONTENDS.")
PYTHON_GAP = ("pythonsrc resolves an imported module's functions only with the imported file in view: "
              "apis.py parsed alone names main.ssrf_lab 'introduction/playground/ssrf.py:<module>.main.ssrf_lab', "
              "so 2 FLOWS_TO into playground/ssrf/main.py are lost. pythonsrc is not in PER_FILE_FRONTENDS.")
XFAIL = {(NODEGOAT, "one_route_file"): JS_GAP, (PYGOAT, "five_files"): PYTHON_GAP}
CASES = [pytest.param(fixture, name, marks=[pytest.mark.xfail(reason=XFAIL[fixture, name], strict=True)]
                      if (fixture, name) in XFAIL else [])
         for fixture in (NODEGOAT, PYGOAT) for name in TOUCH[fixture]]


@pytest.fixture
def repo(request, tmp_path, monkeypatch):
    fixture = request.param
    if not Path(fixture).is_dir():
        pytest.skip(f"{fixture} not present")
    if fixture == PYGOAT:
        from tests.test_stream_build import pygoat_cpg_or_skip
        pygoat_cpg_or_skip()                       # fails when the checkout is not the pinned commit
    copy = tmp_path / "repo"
    shutil.copytree(fixture, copy, ignore=_SKIP, symlinks=True)
    monkeypatch.setenv("ORION_REPO_ID", f"parity-{Path(fixture).name}")
    monkeypatch.delenv("ORION_INCREMENTAL_FULL_EVERY", raising=False)
    # The test measures per-file parsing for the fixture's language whether or not Orion has it switched on.
    monkeypatch.setattr(incremental, "PER_FILE_FRONTENDS", incremental.PER_FILE_FRONTENDS | {FRONTEND[fixture]})
    return fixture, copy, cache.SegmentCache(str(tmp_path / "cache")), tmp_path


def build_batch(copy: Path, work: Path, segment_cache=None):
    """The batch `graph_build.build` would persist (after pathfind), and the incremental stats if any."""
    frontend, language = joern_adapter.resolve_language(str(copy), None)
    profile = profiles.select_profile(str(copy), language)
    work.mkdir()
    stats = None
    if segment_cache is None:
        incremental._parse(str(copy), frontend, str(work / "segments.jsonl"))
    else:
        _, stats = incremental.build_segments(str(copy), frontend, segment_cache, str(work))
    envelope = stream_build.build_envelope("", work, profile, resume=True)
    batch = joern_adapter.normalize(envelope, "parity", language=language,
                                    dependencies=deps.parse_dependencies(str(copy)))
    reachability.tag_reachability(batch)
    reachability.tag_centrality(batch)
    pathfind.pathfind(batch, profile)
    shutil.rmtree(work)
    return batch, stats


def flows_to(batch) -> int:
    return sum(1 for edge in batch.edges if edge[0] == "FLOWS_TO")


@pytest.mark.slow
@pytest.mark.parametrize("repo", [NODEGOAT, PYGOAT], indirect=True)
def test_an_untouched_incremental_build_has_the_fixture_s_flows(repo):
    fixture, copy, segment_cache, tmp = repo
    first, stats = build_batch(copy, tmp / "w1", segment_cache)
    assert stats["mode"] == "full" and stats["fallback_reason"] == "no cache yet"
    assert flows_to(first) == FLOWS_TO[fixture]
    again, stats = build_batch(copy, tmp / "w2", segment_cache)
    assert (stats["mode"], stats["files_parsed"]) == ("per_file", 0)
    assert flows_to(again) == FLOWS_TO[fixture]
    d = graph_snapshot.diff(graph_snapshot.from_batch(first), graph_snapshot.from_batch(again))
    assert not d, graph_snapshot.format_diff(d)


@pytest.mark.slow
@pytest.mark.parametrize("repo, touch", CASES, indirect=["repo"])
def test_incremental_graph_equals_full_build(repo, touch):
    fixture, copy, segment_cache, tmp = repo
    build_batch(copy, tmp / "warm", segment_cache)          # one full incremental build fills the cache
    for rel in TOUCH[fixture][touch]:
        with open(copy / rel, "a") as fh:
            fh.write("\n")                                  # content changes, meaning does not
    # A blank line appended at the end of a file moves no existing line, so the full build of the touched
    # repo is compared as it is (the plan's shift_lines would be the identity here).
    full, _ = build_batch(copy, tmp / "full")
    inc, stats = build_batch(copy, tmp / "inc", segment_cache)
    assert stats["mode"] == "per_file", stats
    assert stats["files_parsed"] == len(TOUCH[fixture][touch])
    d = graph_snapshot.diff(graph_snapshot.from_batch(full), graph_snapshot.from_batch(inc))
    assert not d, graph_snapshot.format_diff(d)
    assert flows_to(inc) == flows_to(full)
