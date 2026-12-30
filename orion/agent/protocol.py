"""The text the loop and a model exchange: the model's reply in, a tool's result out.

A reply is prose or one JSON object with an "action": a tool's name, or "final". Decoding is unconstrained, so
`split_reply` has to cope with fences, narration before the action, and invented results after it.

A result is repo-derived all the way through: rows, code, names, paths and error texts. `render_result` is the
only way it becomes a message:

    RESULT: <tool>: <JSON on one line>
    ERROR: <tool>: <one line>
    RESULT: <tool> <file>:<first>-<last>        for source, with numbered lines between CODE markers, and then
    NOTE: <JSON on one line>                    if there is more to say about it

Every string goes through `orion.lm.format._s`, and loses what a chat template would read as a turn. A line of repo
text never starts a line of a message, so it cannot pass for a RESULT. `citations` reads this format back.
"""
from __future__ import annotations

import json
import re
from typing import Any

from ..lm import format as fmt

_THINKING = re.compile(r"^\s*<think>.*?</think>", re.DOTALL)
_FENCE_OPEN = re.compile(r"```(?:json)?\s*$", re.IGNORECASE)
_ACTION_START = re.compile(r'\s*"action"\s*:')
_NAME_CHARS = 60
_SHORT, _SHORTER = 600, 200     # what a long string is cut to when a result is over the limit

# Turn and special tokens of the usual chat templates. A tokenizer reads them as such inside a message too.
_CHAT_MARKUP = re.compile(
    r"<(?=[|｜]|\w+[|｜]>|/?(?:start_of_turn|end_of_turn|bos|eos|s|think|tool_call|tool_response|tts_\w+)>)"
    r"|\[(?=/?(?:INST|SYSTEM_PROMPT|TOOL_CALLS|TOOL_RESULTS|AVAILABLE_TOOLS)\])")
_LINE_BREAKS = re.compile("[\r\x0b\x0c\x1c-\x1e\x85\u2028\u2029]")      # every line break but "\n"


# ─────────────────────────────── the model's reply ───────────────────────────────
def _objects(text: str) -> tuple[list[tuple[int, int, dict]], bool]:
    """(each JSON object in `text` as (start, end, object), whether an action was started but is not JSON)."""
    found, broken, at = [], False, text.find("{")
    while at >= 0:
        try:
            obj, end = json.JSONDecoder().raw_decode(text, at)
        except (ValueError, RecursionError):
            broken |= _ACTION_START.match(text, at + 1) is not None
            end = at + 1
        else:
            found.append((at, end, obj))
        at = text.find("{", end)
    return found, broken


def split_reply(text: str, tool_names: tuple[str, ...]) -> tuple[str, str, Any]:
    """(the prose before the action, kind, value). The kinds are those of `parse_reply`, plus "unknown": an
    object whose action is no tool that was offered.

    The first tool call wins: what follows it was written without its result. A "final" after prose counts only at
    the end of the reply, and never next to another one, because the model may be quoting the repo."""
    text = _THINKING.sub("", text or "").strip()
    if not text:
        return "", "invalid", "the reply is empty"
    body = re.sub(r"^```(?:json)?\s*(?=\{)", "", text, flags=re.IGNORECASE)
    objects, broken = _objects(body)
    if body[0] == "{" and (not objects or objects[0][0] != 0):
        return "", "invalid", "the reply is not valid JSON, or was cut off"

    actions = [(start, end, obj) for start, end, obj in objects if isinstance(obj.get("action"), str)]
    if body[0] == "{" and (not actions or actions[0][0] != 0):
        return "", "invalid", 'the JSON object has no "action" that is a string'
    finals = sum(obj["action"] == "final" for _, _, obj in actions)
    for start, end, obj in actions:
        name = obj["action"]
        prose = _FENCE_OPEN.sub("", body[:start]).strip()
        if name in tool_names:
            return prose, "action", obj
        if start == 0 or not body[end:].strip("` \n"):
            if name != "final":
                return prose, "unknown", obj
            return ("", "invalid", "the reply holds more than one final") if finals > 1 else (prose, "final", obj)
    if broken:
        return "", "invalid", "the JSON action in the reply is not valid JSON, or was cut off"
    return "", "answer", text


def parse_reply(text: str, tool_names: tuple[str, ...]) -> tuple[str, Any]:
    """("action", {"action": name, ...}) | ("final", dict) | ("answer", str) | ("invalid", reason)."""
    _, kind, value = split_reply(text, tool_names)
    return ("invalid", unknown_tool(value["action"], tool_names)) if kind == "unknown" else (kind, value)


def unknown_tool(name: str, tool_names: tuple[str, ...]) -> str:
    return f"no tool named {tool_label(name)!r}; the tools are: {', '.join(tool_names)}"


# ─────────────────────────────── a tool's result ───────────────────────────────
def clean(text: Any) -> str:
    """Repo text that can no longer close a CODE block, or open a turn."""
    return _CHAT_MARKUP.sub(lambda m: m.group() + "\\", _LINE_BREAKS.sub(" ", fmt._s(text)))


def _one_line(text: Any) -> str:
    return " ".join(clean(text).split())


def tool_label(name: str) -> str:
    """A tool's name as shown; an unknown one is whatever the model wrote."""
    return _one_line(name[:_NAME_CHARS])


def _clean_all(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, dict):
        return {clean(k): _clean_all(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_clean_all(v) for v in value]
    return clean(value)


def _dumps(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _shorten(value: Any, items: int, chars: int) -> Any:
    """`value` with at most `items` of every list and `chars` of every string."""
    if isinstance(value, dict):
        return {k: _shorten(v, items, chars) for k, v in value.items()}
    if isinstance(value, list):
        return [_shorten(v, items, chars) for v in value[:items]]
    return value[:chars] + "…" if isinstance(value, str) and len(value) > chars else value


def _longest_list(value: Any) -> int:
    inner = value.values() if isinstance(value, dict) else value if isinstance(value, list) else ()
    return max([len(value) if isinstance(value, list) else 0, *map(_longest_list, inner)])


def _fit_json(value: dict, room: int) -> str:
    """`value` as JSON of at most `room` characters: whole rows are left out, so what is left can be trusted."""
    note = {"truncated": True, "cut": "too long; only part of this result is shown"}
    for chars in (_SHORT, _SHORTER):
        best, low, high = None, 1, max(1, _longest_list(value))
        while low <= high:
            middle = (low + high) // 2
            text = _dumps({**_shorten(value, middle, chars), **note})
            if len(text) <= room:
                best, low = text, middle + 1
            else:
                high = middle - 1
        if best is not None:
            return best
    return _dumps(note)


def _render_source(name: str, result: dict, limit: int) -> tuple[str, bool]:
    file, start = _one_line(result["file"]), int(result["start"])
    lines = str(result["lines"]).split("\n") if result["end"] >= start else []
    extra = {k: v for k, v in _clean_all(result).items() if k not in ("file", "start", "end", "lines")}
    extra = {k: v for k, v in extra.items() if v not in (None, False)}

    def render(shown: list[str], extra: dict) -> str:
        numbered = "\n".join(f"{n}| {clean(line)}" for n, line in enumerate(shown, start))
        note = f"\nNOTE: {_dumps(extra)}" if extra else ""
        return f"RESULT: {name} {file}:{start}-{start + len(shown) - 1}\n{fmt.code_block(numbered)}{note}"

    text = render(lines, extra)
    if len(text) <= limit:
        return text, False
    extra = {**_shorten(extra, 1, _SHORTER), "truncated": True, "cut": "too long; the lines after these are not shown"}
    room = limit - len(render([], extra)) - 20      # 20: the last line's number is longer than the "0" of no lines
    kept: list[str] = []
    for n, line in enumerate(lines, start):
        size = len(f"{n}| {clean(line)}\n")
        if size > room:
            if not kept and room > 40:      # one endless line, as in minified code: show its beginning
                kept = [clean(line)[:room - 20] + "…"]
            break
        kept.append(line)
        room -= size
    text = render(kept, extra)
    return (text, True) if len(text) <= limit else (_cut_error(name, limit), True)


def _cut_error(name: str, limit: int) -> str:
    return f"ERROR: {name}: the result is too long to show"[:limit]


def render_result(name: str, result: dict, limit: int) -> tuple[str, bool]:
    """(the message that shows `result` to a model, at most `limit` characters; whether it was cut to fit)."""
    name = tool_label(name)
    if "error" in result:
        text = f"ERROR: {name}: {_one_line(result['error'])}"
        return (text, False) if len(text) <= limit else (text[:max(0, limit - 1)] + "…", True)
    if "lines" in result and "file" in result:
        return _render_source(name, result, limit)
    head, value = f"RESULT: {name}: ", _clean_all(result)
    text = head + _dumps(value)
    if len(text) <= limit:
        return text, False
    text = head + _fit_json(value, limit - len(head))
    return (text if len(text) <= limit else _cut_error(name, limit)), True
