"""`orion review` exit codes and files, with the build, the comparison and the database replaced."""
from __future__ import annotations

import json

from orion import cli
from tests.review_helpers import NEW_ENTRY, NEW_FLOW, git_repo, shallow_repo, stage, worktrees  # noqa: F401


def test_same_commit_reports_nothing_and_exits_0(git_repo, stage, capsys):
    assert cli.main(["review", "--repo", str(git_repo), "--base", "HEAD", "--head", "HEAD"]) == 0
    assert capsys.readouterr().out == "Orion found no security-relevant changes between HEAD and HEAD.\n"


def test_a_change_without_fail_on_only_reports(git_repo, stage, tmp_path, capsys):
    stage.changes = [NEW_FLOW]
    assert cli.main(["review", "--repo", str(git_repo), "--base", "HEAD~1", "--head", "HEAD",
                     "--out", str(tmp_path / "o")]) == 0
    assert "| 1 | high | new flow | run.js:1 |" in capsys.readouterr().out


def test_fail_on_turns_a_change_into_exit_3(git_repo, stage, tmp_path):
    stage.changes = [NEW_FLOW, NEW_ENTRY]
    args = ["review", "--repo", str(git_repo), "--base", "HEAD~1", "--head", "HEAD", "--out", str(tmp_path / "o")]
    assert cli.main([*args, "--fail-on", "new_flow,removed_guard"]) == 3
    assert cli.main([*args, "--fail-on", "new_sink"]) == 0
    assert (tmp_path / "o" / "report.md").exists()              # exit 3 still writes the report


def test_an_unknown_fail_on_kind_is_a_usage_error(git_repo, stage, capsys):
    assert cli.main(["review", "--repo", str(git_repo), "--base", "HEAD~1", "--head", "HEAD",
                     "--fail-on", "new_flow,bogus"]) == 2
    assert "bogus" in capsys.readouterr().err and stage.builds == []


def test_a_missing_base_commit_names_fetch_depth(shallow_repo, stage, capsys):
    assert cli.main(["review", "--repo", str(shallow_repo), "--base", "deadbeef", "--head", "HEAD"]) == 2
    assert "fetch-depth: 0" in capsys.readouterr().err


def test_a_missing_repo_is_a_usage_error(tmp_path, stage, capsys):
    assert cli.main(["review", "--repo", str(tmp_path / "nope"), "--base", "a", "--head", "b"]) == 2
    assert cli.main(["review", "--repo", str(tmp_path), "--base", "a", "--head", "b"]) == 2
    assert "not a git repository" in capsys.readouterr().err


def test_a_failed_head_build_exits_1_and_writes_no_report(git_repo, stage, tmp_path, capsys):
    stage.fail_build_of = "head"
    assert cli.main(["review", "--repo", str(git_repo), "--base", "HEAD~1", "--head", "HEAD",
                     "--out", str(tmp_path / "o"), "--md", str(tmp_path / "r.md"),
                     "--sarif", str(tmp_path / "r.sarif")]) == 1
    assert not (tmp_path / "o" / "report.md").exists() and not (tmp_path / "r.md").exists()
    assert not (tmp_path / "r.sarif").exists()
    captured = capsys.readouterr()
    assert "did not build" in captured.err and "joern-parse failed" in captured.err
    assert "no security-relevant changes" not in captured.out + captured.err
    assert worktrees(git_repo) == [f"worktree {git_repo.resolve()}"]


def test_md_and_sarif_copies(git_repo, stage, tmp_path):
    stage.changes = [NEW_FLOW]
    assert cli.main(["review", "--repo", str(git_repo), "--base", "HEAD~1", "--head", "HEAD",
                     "--out", str(tmp_path / "o"), "--md", str(tmp_path / "x" / "r.md"),
                     "--sarif", str(tmp_path / "r.sarif")]) == 0
    assert (tmp_path / "x" / "r.md").read_text() == (tmp_path / "o" / "report.md").read_text()
    assert json.loads((tmp_path / "r.sarif").read_text())["runs"][0]["results"][0]["ruleId"] == "orion/new-flow"


def test_flags_reach_the_review(git_repo, stage, tmp_path):
    assert cli.main(["review", "--repo", str(git_repo), "--base", "HEAD~1", "--head", "HEAD",
                     "--out", str(tmp_path / "o"), "--no-incremental", "--keep-scans", "--no-model"]) == 0
    assert all(b["incremental"] is False for b in stage.builds) and stage.cleared == []


def test_base_and_head_are_required():
    import pytest
    with pytest.raises(SystemExit) as exc:
        cli.main(["review", "--head", "HEAD"])
    assert exc.value.code == 2
