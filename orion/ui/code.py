"""Source windows for the code viewer, confined to the run's repo checkout."""
from __future__ import annotations

import os
import re

MAX_LINES = 400
_LANG = {".go": "go", ".py": "python", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript",
         ".jsx": "jsx", ".ts": "typescript", ".tsx": "tsx", ".java": "java", ".json": "json",
         ".yaml": "yaml", ".yml": "yaml", ".md": "markdown", ".sh": "shellscript", ".mod": "go"}
_WS = re.compile(r"\s+")


class CodeError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def resolve(repo: str, file: str) -> str:
    """The real path of `file` inside `repo`, or CodeError: 400 for anything that points outside the
    checkout (.., absolute, a symlink out), 404 when the checkout or the file is not there."""
    if not isinstance(file, str) or not file or "\0" in file or os.path.isabs(file):
        raise CodeError(400, "invalid path")
    if not repo or not os.path.isdir(repo):
        raise CodeError(404, "source not available on this machine")
    root = os.path.realpath(repo)
    full = os.path.realpath(os.path.join(root, file))
    if full != root and not full.startswith(root + os.sep):
        raise CodeError(400, "path is outside the scanned repo")
    if not os.path.isfile(full):
        raise CodeError(404, f"file not found in the checkout: {file}")
    return full


def window(repo: str, file: str, line: int | None, context: int = 40) -> dict:
    full = resolve(repo, file)
    try:
        with open(full, encoding="utf-8", errors="replace") as f:
            lines = f.read().split("\n")     # "\n" only: the way the graph numbers lines
    except OSError as exc:
        raise CodeError(404, str(exc)) from exc
    if lines and lines[-1] == "":
        lines.pop()
    total = len(lines)
    context = max(0, min(int(context), MAX_LINES))
    if line is None:
        focus, start = None, 1
        end = min(total, 1 + 2 * context)
    else:
        focus = max(1, min(int(line), max(total, 1)))
        start, end = max(1, focus - context), min(total, focus + context)
    if end - start + 1 > MAX_LINES:
        end = start + MAX_LINES - 1
    return {"file": file, "start": start, "end": end, "focus": focus, "total_lines": total,
            "lines": lines[start - 1:end], "language": _LANG.get(os.path.splitext(file)[1].lower(), "text")}


def drift(lines: list[str], start: int, line: int, graph_code: str | None) -> bool | None:
    """Does the checkout still match what was scanned at `line`? Compares the first line of the
    graph's stored `code` for a call with the source line, ignoring whitespace. None = nothing to
    compare with."""
    if not graph_code or not graph_code.strip():
        return None
    idx = line - start
    if idx < 0 or idx >= len(lines):
        return True
    want = _WS.sub("", graph_code.strip().split("\n", 1)[0])
    return bool(want) and want not in _WS.sub("", lines[idx])
