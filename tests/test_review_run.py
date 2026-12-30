"""`review.run.review` with the build, the comparison and the database replaced (no Joern, no Neo4j)."""
from __future__ import annotations

import json
import os

import pytest

from orion.review import run
from tests.review_helpers import NEW_ENTRY, NEW_FLOW, git, git_repo, shallow_repo, stage, worktrees  # noqa: F401


def test_two_commits_are_built_in_their_own_worktrees_and_compared(git_repo, stage, tmp_path):
    stage.changes = [NEW_FLOW, NEW_ENTRY]
    out = run.review(str(git_repo), "HEAD~1", "HEAD", out_dir=str(tmp_path / "out"))
    base, head = stage.builds
    assert (base["side"], head["side"]) == ("base", "head")
    assert "run.js" not in base["files"] and "run.js" in head["files"]
    assert base["commit"] == out["base"]["commit"] and head["commit"] == out["head"]["commit"]
    assert base["scan_id"] != head["scan_id"] and base["stream"] is True and base["incremental"] is True
    assert base["profile"].name.endswith("+lm")
    (base_scan, head_scan, hunks, repo_path, there), = stage.compared
    assert (base_scan, head_scan) == (base["scan_id"], head["scan_id"]) and there
    assert [h["file"] for h in hunks] == ["run.js"] and hunks[0]["old_file"] is None
    assert out["counts"] == {"new_flow": 1, "unguarded_entry_point": 1} and out["model"] is None
    assert out["build"]["mode"] == "per_file" and out["build"]["files_parsed"] == 1
    assert isinstance(out["build"]["seconds"], float) and out["id"].endswith("-" + head["commit"][:7])
    assert out["base"]["ref"] == "HEAD~1" and out["repo"] == "repo"
    written = json.loads((tmp_path / "out" / "review.json").read_text())
    assert written["changes"] == out["changes"] and "out_dir" not in written
    assert (tmp_path / "out" / "report.md").read_text().startswith("Orion found 2 security-relevant changes")
    assert json.loads((tmp_path / "out" / "review.sarif").read_text())["version"] == "2.1.0"


def test_the_scan_ids_are_the_review_s_own(git_repo, stage, tmp_path):
    from orion import graph_build
    run.review(str(git_repo), "HEAD~1", "HEAD", out_dir=str(tmp_path / "out"))
    ids = {b["scan_id"] for b in stage.builds}
    assert graph_build.scan_id_for(str(git_repo)) not in ids
    assert graph_build.scan_id_for(str(git_repo), stage.builds[1]["profile"]) not in ids
    assert stage.builds[1]["scan_id"] == run.scan_id_for(os.path.realpath(git_repo), stage.builds[1]["commit"],
                                                         stage.builds[1]["profile"].name)


def test_the_same_commit_is_built_once_and_has_no_changes(git_repo, stage, tmp_path):
    stage.changes = [NEW_FLOW]
    out = run.review(str(git_repo), "HEAD", "main", out_dir=str(tmp_path / "out"))
    assert len(stage.builds) == 1 and out["changes"] == [] and stage.compared[0][2] == []
    assert "no security-relevant changes between HEAD and main" in (tmp_path / "out" / "report.md").read_text()


def test_the_default_folder_is_inside_the_repo(git_repo, stage):
    out = run.review(str(git_repo), "HEAD~1", "HEAD")
    folder = os.path.realpath(git_repo / ".orion" / "reviews" / out["id"])
    assert os.path.realpath(out["out_dir"]) == folder and os.path.exists(os.path.join(folder, "report.md"))


def test_scans_are_deleted_unless_kept(git_repo, stage, tmp_path):
    run.review(str(git_repo), "HEAD~1", "HEAD", out_dir=str(tmp_path / "a"))
    assert stage.cleared == [b["scan_id"] for b in stage.builds]
    stage.cleared.clear()
    run.review(str(git_repo), "HEAD~1", "HEAD", out_dir=str(tmp_path / "b"), keep_scans=True)
    assert stage.cleared == []


def test_no_incremental_is_passed_on_and_said(git_repo, stage, tmp_path):
    out = run.review(str(git_repo), "HEAD~1", "HEAD", out_dir=str(tmp_path / "out"), incremental=False)
    assert all(b["incremental"] is False for b in stage.builds)
    assert out["build"]["mode"] == "full" and out["build"]["fallback_reason"] == "incremental build is off"
    assert out["build"]["files_parsed"] is None


@pytest.mark.parametrize("side", ["base", "head"])
def test_a_failed_build_raises_and_writes_no_report(git_repo, stage, tmp_path, side):
    stage.fail_build_of = side
    with pytest.raises(run.ReviewFailed, match=f"the {side} commit .* did not build: RuntimeError: joern-parse failed"):
        run.review(str(git_repo), "HEAD~1", "HEAD", out_dir=str(tmp_path / "out"))
    assert not (tmp_path / "out").exists() and stage.compared == []


def test_temp_worktrees_are_removed_even_on_failure(git_repo, stage, tmp_path):
    before = worktrees(git_repo)
    status = git(git_repo, "status", "--porcelain")
    run.review(str(git_repo), "HEAD~1", "HEAD", out_dir=str(tmp_path / "ok"))
    paths = [b["worktree"] for b in stage.builds]
    stage.fail_build_of = "head"
    with pytest.raises(run.ReviewFailed):
        run.review(str(git_repo), "HEAD~1", "HEAD", out_dir=str(tmp_path / "bad"))
    paths += [b["worktree"] for b in stage.builds[2:]]
    assert len(paths) == 4 and not any(os.path.exists(p) for p in paths)
    assert worktrees(git_repo) == before and git(git_repo, "status", "--porcelain") == status
    assert len(stage.cleared) == 4                              # a failed review still deletes what it built


def test_a_failed_comparison_is_a_failed_review(git_repo, stage, tmp_path, monkeypatch):
    def boom(*a):
        raise run.review_diff.ReviewError("flows failed on scan x: this scan has no overlay")
    monkeypatch.setattr(run.review_diff, "compare", boom)
    with pytest.raises(run.ReviewFailed, match="no overlay"):
        run.review(str(git_repo), "HEAD~1", "HEAD", out_dir=str(tmp_path / "out"))
    assert not (tmp_path / "out").exists()


def test_a_missing_commit_names_fetch_depth(shallow_repo, stage):
    with pytest.raises(run.UsageError, match="fetch-depth: 0"):
        run.review(str(shallow_repo), "HEAD~1", "HEAD")
    with pytest.raises(run.UsageError, match="fetch-depth: 0"):
        run.review(str(shallow_repo), "deadbeef", "HEAD")
    assert stage.builds == []


def test_a_ref_that_looks_like_an_option_is_refused(git_repo, stage):
    with pytest.raises(run.UsageError, match="not a commit"):
        run.review(str(git_repo), "--upload-pack=x", "HEAD")


def test_a_folder_that_is_not_a_git_repo_is_a_usage_error(tmp_path, stage):
    with pytest.raises(run.UsageError, match="not a git repository"):
        run.review(str(tmp_path), "a", "b")
