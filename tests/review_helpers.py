"""Shared fixtures for the `orion review` tests: a small git repo and stand-ins for the build and the database.
Test helper only."""
from __future__ import annotations

import dataclasses
import os
import subprocess

import pytest

from orion.review import run
from orion.review.diff import Change, ReviewDiff


def git(repo, *args) -> str:
    return subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.com",
                           "-c", "commit.gpgsign=false", *args], check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def git_repo(tmp_path):
    """Two commits: the second adds a route file."""
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    (repo / "app.js").write_text("const express = require('express');\n")
    (repo / "package.json").write_text('{"dependencies": {"express": "4"}}\n')
    git(repo, "add", "."), git(repo, "commit", "-qm", "first")
    (repo / "run.js").write_text("app.get('/run', (req, res) => exec(req.query.cmd));\n")
    git(repo, "add", "."), git(repo, "commit", "-qm", "second")
    return repo


@pytest.fixture
def shallow_repo(git_repo, tmp_path):
    clone = tmp_path / "shallow"
    subprocess.run(["git", "clone", "-q", "--depth", "1", f"file://{git_repo}", str(clone)], check=True,
                   capture_output=True)
    return clone


NEW_FLOW = Change("new_flow", "high", "run.js", 1, "command: run.js:1 -> run.js:1", "new path",
                  {"flow_id": "F0", "sink_uid": "s", "steps": []}, None)
NEW_ENTRY = Change("unguarded_entry_point", "high", "run.js", 1, "GET /run", "new entry point with no known guard",
                   {"kind": "route"}, None)


class Stage:
    """What the patched build, compare and database saw."""

    def __init__(self):
        self.builds: list[dict] = []
        self.compared: list[tuple] = []
        self.cleared: list[str] = []
        self.fail_build_of: str | None = None       # "base" or "head"
        self.changes: list[Change] = []
        self.models_opened = 0


@pytest.fixture
def stage(monkeypatch, tmp_path_factory):
    st = Stage()

    def build(worktree, language=None, on_event=None, **kwargs):
        side = os.path.basename(worktree)
        st.builds.append({"side": side, "worktree": worktree, "files": sorted(os.listdir(worktree)),
                          "commit": git(worktree, "rev-parse", "HEAD"), **kwargs})
        if st.fail_build_of == side:
            raise RuntimeError("joern-parse failed (rc=1):\nboom")
        if kwargs.get("incremental") and on_event:
            on_event({"phase": "build", "event": "timing", "detail": 'incremental: {"mode": "per_file", '
                      '"files_parsed": 1, "files_cached": 2, "seconds": 0.1, "fallback_reason": null}'})
        return kwargs["scan_id"]

    class Db:
        def clear_scan(self, scan_id):
            st.cleared.append(scan_id)
            return {}

        def close(self):
            pass

    def compare(db, base_scan, head_scan, hunks, repo_path):
        st.compared.append((base_scan, head_scan, hunks, repo_path, os.path.isdir(repo_path)))
        changes = [] if base_scan == head_scan else [dataclasses.replace(c) for c in st.changes]
        counts: dict = {}
        for c in changes:
            counts[c.kind] = counts.get(c.kind, 0) + 1
        return ReviewDiff(changes, counts)

    monkeypatch.setattr(run.graph_build, "build", build)
    monkeypatch.setattr(run.graphdb, "GraphDB", Db)
    monkeypatch.setattr(run.review_diff, "compare", compare)
    config = tmp_path_factory.mktemp("config") / "orion.toml"      # an empty file: the user's own is never read
    config.write_text("")
    monkeypatch.setenv("ORION_CONFIG", str(config))
    for name in ("ORION_LLM_PROVIDER", "ORION_LLM_BASE_URL", "ORION_LLM_MODEL", "ORION_LLM_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ORION_LLM_PATH", "/nonexistent/model")
    return st


def worktrees(repo) -> list[str]:
    return [line for line in git(repo, "worktree", "list", "--porcelain").splitlines() if line.startswith("worktree ")]
