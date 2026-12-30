"""Zero-context git diffs as line-range hunks, and where a base line is in head.

`orion/` may not import `train/`, so this is the same parser as `train/diffs.py`, written again here.
`parse_u0` gives the same hunks as the training parser, with one addition: a file that was renamed
with no content change has no `@@` hunk in the diff, so it gets one empty marker hunk (all four line
fields 0 / -1). Without it a pure rename could not be followed.

  {"file": <new path>, "old_file": <old path>, "old_start", "old_end", "new_start", "new_end"}

Ranges are 1-based and inclusive. An add-only hunk has `old_end = old_start - 1` (`old_start` is the
old line the insertion follows); a delete-only hunk has `new_end = new_start - 1`. A new file has
`old_file None`; a deleted file has `file None`.
"""
from __future__ import annotations

import re
import subprocess

_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_ESC = {"a": 7, "b": 8, "t": 9, "n": 10, "v": 11, "f": 12, "r": 13, '"': 34, "\\": 92}


def _default_run(cmd: list[str]) -> str:
    # errors="replace": file content in a diff can be in any encoding; only headers are parsed.
    return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                          check=True).stdout


def git_diff_u0(repo_dir: str, a: str, b: str, *, run=None) -> str:
    """Zero-context diff a..b in `repo_dir`. Raises CalledProcessError on a bad revision (default runner)."""
    run = run or _default_run
    return run(["git", "-C", repo_dir, "diff", "-U0", "--no-color", "--find-renames", "--no-ext-diff",
                "--src-prefix=a/", "--dst-prefix=b/", a, b])


def _unquote(s: str) -> str:
    """Undo git's C-style path quoting."""
    if not (len(s) >= 2 and s[0] == '"' and s[-1] == '"'):
        return s
    body, out, i = s[1:-1], bytearray(), 0
    while i < len(body):
        if body[i] == "\\" and i + 1 < len(body):
            if re.fullmatch(r"[0-7]{3}", body[i + 1:i + 4]):
                out.append(int(body[i + 1:i + 4], 8))
                i += 4
                continue
            if body[i + 1] in _ESC:
                out.append(_ESC[body[i + 1]])
                i += 2
                continue
        out.extend(body[i].encode("utf-8"))
        i += 1
    return out.decode("utf-8", errors="replace")


def _path(raw: str, prefix: str) -> str | None:
    if raw.endswith("\t"):          # git appends a tab to ---/+++ names that contain a space
        raw = raw[:-1]
    if raw == "/dev/null":
        return None
    p = _unquote(raw)
    return p[len(prefix):] if p.startswith(prefix) else p


def _marker(old: str, new: str) -> dict:
    return {"file": new, "old_file": old, "old_start": 0, "old_end": -1, "new_start": 0, "new_end": -1}


def parse_u0(diff_text: str) -> list[dict]:
    """Hunks of a `git diff -U0` text, in diff order (see the module doc for the shape)."""
    out: list[dict] = []
    old = new = None
    rename: list[str | None] = [None, None]     # of the current file section, until a hunk is seen
    minus = plus = 0

    def close_section() -> None:
        if rename[0] is not None and rename[1] is not None:
            out.append(_marker(rename[0], rename[1]))
        rename[0] = rename[1] = None

    for line in diff_text.split("\n"):   # not splitlines(): \f, \x1c, U+2028 can sit inside a line
        if minus > 0 or plus > 0:
            if line.startswith("-") and minus > 0:
                minus -= 1
                continue
            if line.startswith("+") and plus > 0:
                plus -= 1
                continue
            if line.startswith("\\"):    # "\ No newline at end of file"
                continue
            minus = plus = 0             # truncated hunk: resync on headers
        if line.startswith("diff --git "):
            close_section()
            old = new = None
        elif line.startswith("rename from "):
            rename[0] = _unquote(line[len("rename from "):])
        elif line.startswith("rename to "):
            rename[1] = _unquote(line[len("rename to "):])
        elif line.startswith("--- "):
            old = _path(line[4:], "a/")
        elif line.startswith("+++ "):
            new = _path(line[4:], "b/")
        else:
            m = _HUNK.match(line)
            if m:
                rename[0] = rename[1] = None        # the hunks themselves carry the rename
                a, c = int(m[1]), int(m[3])
                b = 1 if m[2] is None else int(m[2])
                d = 1 if m[4] is None else int(m[4])
                out.append({"file": new, "old_file": old, "old_start": a, "old_end": a + b - 1,
                            "new_start": c, "new_end": c + d - 1})
                minus, plus = b, d
    close_section()
    return out


def renamed(hunks: list[dict], old_file: str) -> str | None:
    """The head path of base file `old_file`: itself when the diff does not touch it, None when it was deleted."""
    seen = False
    for h in hunks:
        if h["old_file"] == old_file:
            if h["file"] is not None:
                return h["file"]
            seen = True
    return None if seen else old_file


def hunk_at(hunks: list[dict], old_file: str, old_line: int) -> dict | None:
    """The hunk that removes or replaces base line `old_line`, if any."""
    for h in hunks:
        if h["old_file"] == old_file and h["old_start"] <= old_line <= h["old_end"]:
            return h
    return None


def map_line(hunks: list[dict], old_file: str, old_line: int) -> tuple[str | None, int | None]:
    """Where a base line is in head: (new_file, new_line); (None, None) when the line or the file was deleted.

    A line inside a hunk that replaces N lines with N lines keeps its place in the hunk. Inside any other
    replaced range the line counts as deleted."""
    new_file = renamed(hunks, old_file)
    if new_file is None:
        return None, None
    delta = 0
    for h in hunks:
        if h["old_file"] != old_file:
            continue
        old_n = h["old_end"] - h["old_start"] + 1
        new_n = h["new_end"] - h["new_start"] + 1
        if old_n > 0 and h["old_start"] <= old_line <= h["old_end"]:
            if old_n == new_n:
                return new_file, h["new_start"] + (old_line - h["old_start"])
            return None, None
        if (old_n > 0 and h["old_end"] < old_line) or (old_n == 0 and h["old_start"] < old_line):
            delta += new_n - old_n
    return new_file, old_line + delta
