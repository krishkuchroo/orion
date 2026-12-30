"""Code windows are confined to the run's repo; drift against the graph's stored code is reported."""
import os

import pytest

from orion.ui import code


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "repo"
    (r / "pkg").mkdir(parents=True)
    (r / "pkg" / "a.go").write_text("".join(f"line {i}\n" for i in range(1, 201)))
    (tmp_path / "secret.txt").write_text("top secret\n")
    return str(r)


def test_window_around_line(repo):
    w = code.window(repo, "pkg/a.go", 100, context=5)
    assert (w["start"], w["end"], w["focus"], w["total_lines"]) == (95, 105, 100, 200)
    assert w["lines"][0] == "line 95" and w["lines"][-1] == "line 105" and w["language"] == "go"


def test_window_without_line_starts_at_top(repo):
    w = code.window(repo, "pkg/a.go", None, context=10)
    assert w["start"] == 1 and w["focus"] is None and len(w["lines"]) == 21


def test_window_focus_clamped(repo):
    w = code.window(repo, "pkg/a.go", 5000, context=5)
    assert w["end"] == 200 and w["focus"] == 200
    assert code.window(repo, "pkg/a.go", -3, context=5)["focus"] == 1


def test_window_caps_size(repo):
    assert len(code.window(repo, "pkg/a.go", 100, context=100000)["lines"]) <= code.MAX_LINES


@pytest.mark.parametrize("bad", ["../secret.txt", "pkg/../../secret.txt", "/etc/passwd", "pkg/a.go\0x", ""])
def test_window_rejects_traversal(repo, bad):
    with pytest.raises(code.CodeError) as e:
        code.window(repo, bad, 1)
    assert e.value.status == 400


def test_window_rejects_symlink_escape(repo, tmp_path):
    os.symlink(str(tmp_path / "secret.txt"), os.path.join(repo, "pkg", "link.go"))
    with pytest.raises(code.CodeError) as e:
        code.window(repo, "pkg/link.go", 1)
    assert e.value.status == 400


def test_missing_file_is_404(repo):
    with pytest.raises(code.CodeError) as e:
        code.window(repo, "pkg/nope.go", 1)
    assert e.value.status == 404


def test_missing_repo_is_404(tmp_path):
    with pytest.raises(code.CodeError) as e:
        code.window(str(tmp_path / "gone"), "a.go", 1)
    assert e.value.status == 404 and "not available on this machine" in str(e.value)


def test_drift_detected():
    lines = ["func a() {", "\tx := compile(input)", "}"]
    assert code.drift(lines, 1, 2, "compile(input)") is False
    assert code.drift(lines, 1, 2, "compile(  input )") is False        # whitespace-insensitive
    assert code.drift(lines, 1, 2, "exec(cmd)") is True
    assert code.drift(lines, 1, 2, "compile(input)\n  .then(more)") is False   # only the call's first line is compared
    assert code.drift(lines, 1, 9, "compile(input)") is True            # line not in the window/file
    assert code.drift(lines, 1, 2, None) is None and code.drift(lines, 1, 2, "") is None
