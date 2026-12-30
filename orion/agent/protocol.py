"""The text the loop and a model exchange: the model's reply in, a tool's result out.

A reply is prose or one JSON object with an "action": a tool's name, or "final". Decoding is unconstrained, so
`split_reply` has to cope with thinking, fences, narration before a tool call, and invented results after it. It also has
to tell what the model says from what it quotes: the repo can hold ready-made actions.

A result is repo-derived all the way through: rows, code, names, paths and error texts. `render_result` is the
only way it becomes a message:

    RESULT: <tool>: <JSON on one line>
    ERROR: <tool>: <one line>                   for a wrong call, with the tool's arguments and an example
    RESULT: <tool> <file>:<first>-<last>        for source, with numbered lines between CODE markers, and then
    NOTE: <JSON on one line>                    if there is more to say about it

Every string goes through `orion.lm.format._s`, and loses what a chat template would read as a turn. A line of repo
text never starts a line of a message, so it cannot pass for a RESULT. `citations` reads this format back.
"""
from __future__ import annotations

import json
import re
from typing import Any, NamedTuple

from ..lm import format as fmt

MAX_REPLY_CHARS = 20_000        # a longer reply is not parsed: looking for JSON in it could take for ever
_FENCE = re.compile(r"^```(?:json)?\s*(?=\{)", re.IGNORECASE)
_FENCE_OPEN = re.compile(r"```(?:json)?\s*$", re.IGNORECASE)
_BETWEEN = re.compile(r"[\s`]*(?:json\s*)?", re.IGNORECASE)      # two JSON objects, fenced or not
_THINK_OPEN = re.compile(r"^\s*<think>", re.MULTILINE)
_THINK_CLOSE = "</think>"
_ACTION_START = re.compile(r'\s*"action"\s*:')
_INVENTED = re.compile(r"RESULT:|ERROR:|NOTE:|<\|")     # what a model writes when it goes on as if it had been answered
_ALONE = "send one JSON object alone"
FINAL_ANSWER = '{"action":"final","answer":"<your answer>"}'
_NAME_CHARS = 60
_SHORT, _SHORTER = 600, 200     # what a long string is cut to when a result is over the limit

# How `guarded` is shown. The tools keep "true", "false" and "unknown"; read bare, "unknown" passes for "not guarded".
_GUARDED = {"false": "false (no known guard)", "unknown": "unknown (could be guarded)"}

# Turn and special tokens of the usual chat templates. A tokenizer reads them as such inside a message too, and any
# model can sit behind an endpoint, so this is not only about our own.
_CHAT_MARKUP = re.compile(
    r"<(?=[|｜]|\w+[|｜]>|</?SYS>>|/?(?:start_of_turn|end_of_turn|start_of_image|bos|eos|s|pad|unk|mask|cls|sep|think|"
    r"tool_call|tool_response|tts_\w+)>)"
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


class Reply(NamedTuple):
    kind: str           # as in `parse_reply`, or "unknown": an action that is no tool that was offered
    value: Any
    prose: str = ""     # what the model said before its tool call
    kept: str = ""      # for a tool call: the reply without anything after the call


def _without_thinking(text: str) -> str | None:
    """`text` after its thinking, also when a template wrote the opening tag; None if the thinking never ends."""
    if _FENCE.sub("", text)[:1] == "{":
        return text
    if _THINK_CLOSE in text:
        text = text.partition(_THINK_CLOSE)[2].strip()
        return _without_thinking(text) if text.startswith("<think>") else text
    return None if _THINK_OPEN.search(text) else text


def split_reply(text: str, tool_names: tuple[str, ...]) -> Reply:
    """What the model wants. A "final" counts only as the whole reply, thinking and one code fence aside. A tool call
    may follow prose, but it starts a line or a fence of its own, and nothing follows it except what a model makes up
    when it does not wait: a result, or more tool calls. That is discarded.

    An action in the middle of a sentence is a quote. One that could be either is invalid, so the model is asked."""
    text = _without_thinking((text or "").strip())
    if text is None:
        return Reply("invalid", "the reply is only thinking (<think>) that never ends")
    if not text:
        return Reply("invalid", "the reply is empty")
    if len(text) > MAX_REPLY_CHARS:
        return Reply("invalid", f"the reply is too long (over {MAX_REPLY_CHARS} characters)")
    body = _FENCE.sub("", text)
    objects, broken = _objects(body)
    if body[0] == "{":
        if not objects or objects[0][0] != 0:
            return Reply("invalid", "the reply is not valid JSON, or was cut off")
        if not isinstance(objects[0][2].get("action"), str):
            return Reply("invalid", 'the JSON object has no "action" that is a string')

    actions = [(start, end, obj) for start, end, obj in objects if isinstance(obj.get("action"), str)]
    for i, (start, end, obj) in enumerate(actions):
        name = obj["action"]
        before, after = body[:start], body[end:].strip("` \r\n")
        own_line = _FENCE_OPEN.search(before) is not None or not before.rpartition("\n")[2].strip()
        if name == "final":
            if start == 0 and not after:
                return Reply("final", obj)
        elif own_line:
            goes_on = _INVENTED.match(after) or (
                i + 1 < len(actions) and _BETWEEN.fullmatch(body, end, actions[i + 1][0])
                and all(o["action"] != "final" for _, _, o in actions[i + 1:]))
            if not after or (goes_on and name in tool_names):
                prose = _FENCE_OPEN.sub("", before).strip()
                call = body[start:end]
                return Reply("action" if name in tool_names else "unknown", obj, prose,
                             f"{prose}\n{call}" if prose else call)
        if not after or (own_line and (name == "final" or name in tool_names)):
            return Reply("invalid", f"there is other text around the action {tool_label(name)!r}: {_ALONE}")
    if broken:
        return Reply("invalid", "the JSON action in the reply is not valid JSON, or was cut off")
    return Reply("answer", text)


def parse_reply(text: str, tool_names: tuple[str, ...]) -> tuple[str, Any]:
    """("action", {"action": name, ...}) | ("final", dict) | ("answer", str) | ("invalid", reason)."""
    reply = split_reply(text, tool_names)
    if reply.kind == "unknown":
        return "invalid", unknown_tool(reply.value["action"], tool_names)
    return reply.kind, reply.value


def unknown_tool(name: str, tool_names: tuple[str, ...]) -> str:
    return f"no tool named {tool_label(name)!r}; the tools are: {', '.join(tool_names)}"


def call_text(name: str, args: dict) -> str:
    """A tool call as the model has to write it."""
    return json.dumps({"action": name, **args}, separators=(",", ":"), ensure_ascii=False)


def signature(name: str, params: dict) -> str:
    """`name(argument: type = default, ...)`, from a ToolSpec's params."""
    return f"{name}({', '.join(f'{k}: {p['type']}' + ('' if p['required'] else f' = {json.dumps(p['default'])}')
                               for k, p in params.items())})"


# ─────────────────────────────── a tool's result ───────────────────────────────
def clean(text: Any) -> str:
    """Text of the repo, or of a model that may be quoting it, that can no longer close a CODE block or open a turn."""
    return _CHAT_MARKUP.sub(lambda m: m.group() + "\\", _LINE_BREAKS.sub(" ", fmt._s(text)))


def _one_line(text: Any) -> str:
    return " ".join(clean(text).split())


def tool_label(name: str) -> str:
    """A tool's name as shown; an unknown one is whatever the model wrote."""
    return _one_line(name[:_NAME_CHARS])


def _is_guarded(key: Any) -> bool:
    return isinstance(key, str) and key.rpartition(".")[2] == "guarded"     # `r.guarded` in a query's own rows


def _clean_all(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, dict):
        return {clean(k): _GUARDED[v] if _is_guarded(k) and v in ("false", "unknown") else _clean_all(v)
                for k, v in value.items()}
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
        if result.get("arguments") and result.get("example"):
            text += (f". Call it as {signature(name, result['arguments'])}, for example "
                     f"{call_text(name, result['example'])}")
        return (text, False) if len(text) <= limit else (text[:max(0, limit - 1)] + "…", True)
    if "lines" in result and "file" in result:
        return _render_source(name, result, limit)
    head, value = f"RESULT: {name}: ", _clean_all(result)
    text = head + _dumps(value)
    if len(text) <= limit:
        return text, False
    text = head + _fit_json(value, limit - len(head))
    return (text if len(text) <= limit else _cut_error(name, limit)), True
