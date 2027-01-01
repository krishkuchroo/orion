"""Check the `file:line` mentions of an answer against what the model was shown.

A line of a file counts as shown when a tool result had it:

  - an object in the JSON of a ready-made tool's result has the file under `file` and the line under `line`; or
  - it is one of the source lines of a `read_code` or `read_function` result, as cut, or of a `search_code` text.

A mention is grounded when every line it names was shown. Nothing else grounds one: not what the repo's code, strings
and error texts say, not text outside a tool result, and not the rows of two tools:

  - `run_cypher`, because a query can return any literal (`RETURN 'b.js' AS file, 42 AS line`);
  - `findings`, because the file and line of a stored finding come from what an earlier model wrote.

A place found through them is grounded once another ready-made tool or the source has shown it too.

This says that the model was shown the place it points at, not that the claim is true.
"""
from __future__ import annotations

import json
import re
from collections import defaultdict

from ..lm.format import CODE_CLOSE, CODE_OPEN

_BLOCK = re.compile(re.escape(CODE_OPEN) + ".*?" + re.escape(CODE_CLOSE), re.DOTALL)
_NOT_EVIDENCE = ("run_cypher", "findings")
_JSON_RESULT = re.compile(r"RESULT: ([^:]+): (\{.*\})")
_SOURCE_RESULT = re.compile(r"RESULT: \S+ (.+):(\d+)-(\d+)")

# A path is taken whole: the end of `lib\a.js` or `app/[id]/a.js` is not a mention of `a.js`.
_PATH_CHARS = r"[\w.@/\\\[\](){}$~+%-]"
_NUMBERS = r"\d+(?:[-–]L?\d+)?"
_LINES = (rf"[`*]{{0,3}}(?::({_NUMBERS}(?:[,/]{_NUMBERS})*)|\#L({_NUMBERS})"
          rf"|,?\s\(?(?:at\s)?lines?\s({_NUMBERS}))")
# "line 12" also follows names in prose, `db.query` or client/server, so there the extension has to be a known one.
_SOURCE_FILE = re.compile(r".*\.(?:go|py|[cm]?[jt]sx?|java|jsp|kt|kts|cs|cshtml|rb|erb|php|[ch]|cc|cpp|hpp|rs|swift|scala|mod|json|"
                          r"ya?ml|toml|xml|html?|ejs|hbs|pug|vue|svelte|sql|sh|tf|env|ini|cfg|conf|properties|gradle|txt|md)")
_LOOKS_LIKE_A_PATH = re.compile(r".*[/\\].*|.*\.[A-Za-z]\w*|(?:Docker|Make|Jenkins|Gem|Rake|Proc|Vagrant)file")


# ─────────────────────────────── what was shown ───────────────────────────────
def _plain(path: str) -> str:
    return re.sub(r"^(?:\./)+", "", path) or path


def _shown(seen_text: str) -> dict[str, list[tuple[int, int]]]:
    """The line ranges shown of each file."""
    ranges: dict[str, list[tuple[int, int]]] = defaultdict(list)

    def add(value) -> None:
        if isinstance(value, dict):
            file, line, start = value.get("file"), value.get("line"), value.get("start")
            if isinstance(file, str) and type(line) is int:
                ranges[_plain(file)].append((line, line))
            if isinstance(file, str) and type(start) is int and isinstance(value.get("text"), str):
                text = value["text"].removesuffix("…").removesuffix("\n")
                last = start + text.count("\n")
                if text:
                    ranges[_plain(file)].append((start, min(last, value["end"]) if type(value.get("end")) is int else last))
            value = list(value.values())
        if isinstance(value, list):
            for v in value:
                add(v)

    for line in _BLOCK.sub("", seen_text).split("\n"):
        if m := _JSON_RESULT.fullmatch(line):
            if m[1] not in _NOT_EVIDENCE:
                try:
                    add(json.loads(m[2]))
                except (ValueError, RecursionError):
                    pass
        elif m := _SOURCE_RESULT.fullmatch(line):
            ranges[_plain(m[1])].append((int(m[2]), int(m[3])))
    return ranges


def _all_shown(first: int, last: int, ranges: list[tuple[int, int]]) -> bool:
    for low, high in sorted(ranges):
        if low <= first <= high:
            first = high + 1
    return first > last


# ─────────────────────────────── what is cited ───────────────────────────────
def _after_open_bracket(token: str) -> str:
    """`token` after its last bracket that is not closed: `a.js` for `[a.js` and `see(a.js`, all of `app/[id]/a.js`."""
    closed, cut = 0, 0
    for i in range(len(token) - 1, -1, -1):
        if token[i] in ")]}":
            closed += 1
        elif token[i] in "([{":
            if not closed:
                cut = i + 1
                break
            closed -= 1
    return token[cut:]


def _number(digits: str) -> int:
    return int(digits.lstrip("L")[:18])     # int() refuses thousands of digits, and no file has so many lines


def _mentions(text: str, files: set[str]) -> list[tuple[str, int, int]]:
    """Each (path, first line, last line) in `text`. Any path counts, whatever its extension; one of `files` counts
    however it is spelled, such as `my page` or `LICENSE`."""
    odd = sorted((f for f in files if f in text and not re.fullmatch(_PATH_CHARS + "+", f)), key=len, reverse=True)
    known = rf"(?<!{_PATH_CHARS})({'|'.join(map(re.escape, odd))})|" if odd else "()(?!)|"
    out = []
    for m in re.finditer(rf"(?:{known}(?<!{_PATH_CHARS})({_PATH_CHARS}+)){_LINES}", text):
        path = m[1] or _after_open_bracket(m[2])
        if path not in files and (not (_SOURCE_FILE if m[5] else _LOOKS_LIKE_A_PATH).fullmatch(path)
                                  or (path.startswith("//") and text[:m.start()].endswith(":"))):     # http://host:80
            continue
        for numbers in re.split("[,/]", m[3] or m[4] or m[5]):
            first, *rest = map(_number, re.split("[-–]", numbers))
            out.append((path, first, rest[0] if rest else first))
    return out


def _resolve(mention: str, shown, known_files: set[str]) -> str:
    """The file that `mention` means: itself, or for a bare or partial path, the only known file that ends with it. An
    absolute path, or one with "..", means only itself."""
    mention = _plain(mention)
    if mention in shown or mention in known_files or mention.startswith(("/", "\\", "~")) or ".." in re.split(r"[/\\]", mention):
        return mention
    longer = [f for f in known_files if f.endswith("/" + mention)]
    return longer[0] if len(longer) == 1 else mention


def check_citations(text: str, seen_text: str, known_files: set[str] | None) -> list[dict]:
    """[{"file", "line", "grounded"}], one per file and first line cited, in order.

    `seen_text` must be tool results only: `LoopResult.seen_text`, joined with newlines when a session has several
    runs. Never add the user's text or an earlier answer to it.

    `file` is the known file that the mention means, or else the path as written. With `known_files=None` the files that
    were shown stand in for them. `line` is the first line of a range. When one place is cited more than once, also as
    the start of a longer range, it is grounded only if each of them is."""
    shown = _shown(seen_text or "")
    files = {_plain(f): f for f in (shown if known_files is None else known_files)}
    out: dict[tuple[str, int], dict] = {}
    for mention, first, last in _mentions(text or "", files.keys() | shown.keys()):
        file = _resolve(mention, shown, files.keys())
        grounded = _all_shown(min(first, last), max(first, last), shown.get(file, []))
        row = out.setdefault((file, first), {"file": files.get(file, file), "line": first, "grounded": True})
        row["grounded"] &= grounded
    return list(out.values())
