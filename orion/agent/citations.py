"""Check the `file:line` mentions of an answer against what the model was shown.

A citation is grounded only when one tool result showed that file together with that line:

  - a JSON object of a result has the file under `file`, `file_path` or `path` and the line under `line`, with the
    same prefix (`file` + `line`, `sink_file` + `sink_line`, `c.file_path` + `c.line`), or they are the object's
    only file and only line; or
  - it is one of the source lines shown: inside the range of a `read_code` or `read_function` result, as cut, or
    of a `search_code` text; or
  - `seen_text` has plain text of the caller's own, outside any tool result, that says `file:line` or
    `file:first-last`.

What the repo's code, strings and error texts say never grounds anything: code between CODE markers is skipped, and
so are ERROR and NOTE lines. For a cited range, `file:10-20`, the first line is what is checked. This says where a
claim points, not that the claim is true.
"""
from __future__ import annotations

import json
import re
from collections import defaultdict

from ..lm.format import CODE_CLOSE, CODE_OPEN

_EXT = (r"(?:go|py|js|jsx|mjs|cjs|ts|tsx|java|kt|cs|rb|php|c|h|cc|cpp|hpp|rs|swift|scala|mod|json|ya?ml|toml|xml|"
        r"html?|ejs|vue|svelte|sql|sh)")
_PATH = rf"(?:\.{{0,2}}/)?(?:[\w@.-]+/)*[\w@-][\w@.-]*\.{_EXT}"
_LINES = r":(\d{1,9})(?!\d)(?:-(\d{1,9})(?!\d))?"

_BLOCK = re.compile(re.escape(CODE_OPEN) + ".*?" + re.escape(CODE_CLOSE), re.DOTALL)
_JSON_RESULT = re.compile(r"RESULT: [^:]+: (\{.*\})")
_SOURCE_RESULT = re.compile(r"RESULT: \S+ (.+):(\d+)-(\d+)")
_FILE_KEY = re.compile(r"(|.*?[._])(?:file_path|file|path)")
_LINE_KEY = re.compile(r"(|.*[._])line")


class _Seen:
    """The line ranges shown of each file."""

    def __init__(self, seen_text: str, known_files: set[str] | None):
        self.ranges: dict[str, list[tuple[int, int]]] = defaultdict(list)
        plain = []
        for line in _BLOCK.sub("", seen_text).split("\n"):
            if m := _JSON_RESULT.fullmatch(line):
                try:
                    self._object(json.loads(m[1]))
                except (ValueError, RecursionError):
                    pass
            elif m := _SOURCE_RESULT.fullmatch(line):
                self.ranges[m[1]].append((int(m[2]), int(m[3])))
            elif not line.startswith(("RESULT:", "ERROR:", "NOTE:")):
                plain.append(line)
        for file, first, last in _mentions("\n".join(plain), known_files or ()):
            self.ranges[file].append((first, last or first))

    def _object(self, value) -> None:
        if isinstance(value, list):
            for v in value:
                self._object(v)
        if not isinstance(value, dict):
            return
        files = {m[1]: v for k, v in value.items() if isinstance(v, str) and (m := _FILE_KEY.fullmatch(k))}
        lines = {m[1]: v for k, v in value.items() if type(v) is int and (m := _LINE_KEY.fullmatch(k))}
        if len(files) == len(lines) == 1:
            lines = dict(zip(files, lines.values()))
        for prefix in files.keys() & lines.keys():
            self.ranges[files[prefix]].append((lines[prefix], lines[prefix]))
        if "" in files and type(value.get("start")) is int and isinstance(value.get("text"), str):
            self.ranges[files[""]].append((value["start"], value["start"] + value["text"].count("\n")))
        for v in value.values():
            self._object(v)


def _mentions(text: str, files) -> list[tuple[str, int, int | None]]:
    """Each `path:N` and `path:N-M`. `files` are found whatever they are called, `app/[id]/my page.vue` too; any
    other path has to look like one."""
    odd = sorted((f for f in files if f in text and not re.fullmatch(_PATH, f)), key=len, reverse=True)
    path = "|".join([*map(re.escape, odd), _PATH])
    return [(m[1], int(m[2]), int(m[3]) if m[3] else None)
            for m in re.finditer(rf"(?<![\w./@-])({path}){_LINES}", text)]


def _resolve(mention: str, files) -> str | None:
    """The one of `files` that `mention` means: itself, an absolute path that ends with it, or the only one that
    ends with `mention`."""
    if mention in files:
        return mention
    if mention.startswith("/"):
        return max((f for f in files if mention.endswith("/" + f)), key=len, default=None)
    mention = re.sub(r"^(?:\.{1,2}/)+", "", mention)
    if mention in files:
        return mention
    longer = [f for f in files if f.endswith("/" + mention)]
    return longer[0] if len(longer) == 1 else None


def check_citations(text: str, seen_text: str, known_files: set[str] | None) -> list[dict]:
    """[{"file", "line", "grounded"}], one per file and line cited, in order. `seen_text` is `LoopResult.seen_text`.
    `file` is the path in `known_files` that the mention means; one that means none of them, or several, is
    kept as written and is not grounded. With `known_files=None` the files that were shown stand in for them."""
    seen = _Seen(seen_text or "", known_files)
    files = set(seen.ranges) if known_files is None else known_files
    shown: dict[str, list[tuple[int, int]]] = defaultdict(list)
    for file, ranges in seen.ranges.items():
        shown[_resolve(file, files) or file] += ranges
    out: dict[tuple[str, int], dict] = {}
    for mention, line, _ in _mentions(text or "", files):
        file = _resolve(mention, files)
        grounded = file is not None and any(first <= line <= last for first, last in shown.get(file, ()))
        out.setdefault((file or mention, line), {"file": file or mention, "line": line, "grounded": grounded})
    return list(out.values())
