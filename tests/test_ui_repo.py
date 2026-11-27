"""Repo inspection (real language markers, real engine availability) and safe git clone argv."""
import pytest

from orion.ui import repo


def _mk(tmp_path, *files):
    for f in files:
        p = tmp_path / f
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("x\n")
    return str(tmp_path)


def test_inspect_go_repo_disables_lm(tmp_path):
    models = tmp_path / "models"
    (models / "orion-lm").mkdir(parents=True)
    info = repo.inspect(_mk(tmp_path / "r", "go.mod", "main.go"), str(models))
    assert info["exists"] and info["frontend"] == "golang" and info["language"] == "go"
    assert info["markers"] == [{"marker": "go.mod", "frontend": "golang", "language": "go"}]
    assert info["ambiguous"] is False and info["file_count"] == 2
    lm = info["engines"]["lm"]
    assert lm["available"] is False and "JavaScript/TypeScript, Python and Java" in lm["reason"]


def test_inspect_python_repo_enables_lm_when_model_present(tmp_path):
    models = tmp_path / "models"
    (models / "orion-lm").mkdir(parents=True)
    info = repo.inspect(_mk(tmp_path / "r", "requirements.txt", "app.py"), str(models))
    assert info["frontend"] == "pythonsrc" and info["engines"]["lm"] == {"available": True, "reason": None}


def test_inspect_lm_unavailable_without_model_dir(tmp_path):
    info = repo.inspect(_mk(tmp_path / "r", "package.json"), str(tmp_path / "nomodels"))
    assert info["engines"]["lm"]["available"] is False and "orion-lm" in info["engines"]["lm"]["reason"]


def test_inspect_ambiguous_markers(tmp_path):
    info = repo.inspect(_mk(tmp_path / "r", "go.mod", "package.json"), str(tmp_path))
    assert info["ambiguous"] is True and [m["frontend"] for m in info["markers"]] == ["golang", "jssrc"]
    assert info["frontend"] == "golang"


def test_inspect_no_markers_says_so(tmp_path):
    info = repo.inspect(_mk(tmp_path / "r", "README.md"), str(tmp_path))
    assert info["markers"] == [] and info["frontend"] is None and info["engines"]["lm"]["available"] is False


def test_inspect_missing_path(tmp_path):
    info = repo.inspect(str(tmp_path / "nope"), str(tmp_path))
    assert info["exists"] is False and info["markers"] == []


def test_claude_engine_follows_cli_presence(tmp_path, monkeypatch):
    monkeypatch.setattr(repo.shutil, "which", lambda name: None)
    info = repo.inspect(_mk(tmp_path / "r", "package.json"), str(tmp_path))
    assert info["engines"]["claude"]["available"] is False and "claude" in info["engines"]["claude"]["reason"]


@pytest.mark.parametrize("url", ["--upload-pack=touch x", "-oProxyCommand=x", "file:///etc", "/local/path",
                                  "https://github.com/a/b.git; rm -rf ~", "ext::sh -c x", "https://h/a b"])
def test_clone_rejects_option_like_url(tmp_path, url):
    with pytest.raises(repo.RepoError):
        repo.clone(url, str(tmp_path), run=lambda *a, **k: pytest.fail("git must not run"))


def test_clone_argv_and_destination(tmp_path):
    calls = []

    def run(argv, **kw):
        calls.append(argv)
        import os
        os.makedirs(argv[-1])

        class R:
            returncode = 0
            stderr = ""
        return R()

    dest = repo.clone("https://github.com/pensarai/apex.git", str(tmp_path), run=run)
    assert dest == str(tmp_path / "apex")
    assert calls == [["git", "clone", "--depth", "1", "--", "https://github.com/pensarai/apex.git", dest]]
    assert repo.clone("git@github.com:pensarai/apex.git", str(tmp_path), run=run) == str(tmp_path / "apex-2")


def test_is_git_url():
    assert repo.is_git_url("https://github.com/a/b") and repo.is_git_url("git@github.com:a/b.git")
    assert not repo.is_git_url("/Users/me/code") and not repo.is_git_url("./rel")
