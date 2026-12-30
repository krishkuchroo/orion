"""The agent loop: ask the model, run the tool it names, show it the result, until it ends or a budget does.

It works with any `generate` (`orion.agent.models`). Decoding is unconstrained and every reply is checked here. A run ends
only on a {"action": "final"} that the model wrote. Prose never ends it: "I will look into it" is not an answer. When the
model does not end properly, `LoopResult.error` says why, and `answer` and `final` stay None.
"""
from __future__ import annotations

import json
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from ..lm.model import ContextOverflow, merge_consecutive_roles
from . import protocol
from . import tools as agent_tools
from .tools import ALL, ToolContext

# For a model that cannot count tokens itself. Only ever used to decide what to drop, never reported.
CHARS_PER_TOKEN = 3
_MISSTEP_CHARS = 2000       # how much of an unusable reply the model gets to see again
_COUNTS = ("prompt_tokens", "completion_tokens", "cached_tokens")


@dataclass(frozen=True)
class Budget:
    max_steps: int = 12         # tool calls, failed ones too
    max_missteps: int = 2       # replies in a row that are neither a tool call nor an ending
    # Kept free for the reply when the prompt is fitted. A reservation, not a cap: `generate` takes no limit, and the
    # local model's own `max_tokens` (1024) can go past it.
    reply_tokens: int = 700
    result_chars: int = 6000    # of one tool result, as shown to the model


@dataclass
class LoopResult:
    answer: str | None = None       # the text of the final's "answer", when the caller asked for no other keys
    final: dict | None = None       # the whole {"action": "final", ...} object
    steps: list[dict] = field(default_factory=list)
    stopped: bool = False
    error: str | None = None
    unstructured: str | None = None     # with an `error`: the prose the model wrote last instead of a final. Not an answer
    # Every tool result as the model saw it, also those dropped later, and nothing else: this is the evidence that
    # `citations.check_citations` goes by. For a session of several runs, join their `seen_text`s. Never add what the
    # user wrote or an earlier answer.
    seen_text: str = ""
    # Summed over every call of the model, missteps and the ending too. A call that failed or did not report all its
    # counts adds only to `calls` and `unknown_calls`. A prompt refused for its length is no call.
    usage: dict = field(default_factory=lambda: {**dict.fromkeys(_COUNTS, 0), "calls": 0, "unknown_calls": 0})


@dataclass
class _Exchange:
    """One reply of the model and what it was told."""
    reply: str
    told: str
    tool: str | None = None         # None for a misstep
    dropped: bool = False

    def messages(self) -> list[dict]:
        return [{"role": "assistant", "content": self.reply}, {"role": "user", "content": self.told}]


def _drop_one(exchanges: list[_Exchange]) -> bool:
    """Free some of the prompt: the oldest result, or once they are all gone, the oldest exchange. The newest result
    and the newest exchange stay. False when there is nothing left to drop."""
    newest = next((e for e in reversed(exchanges) if e.tool is not None), None)
    old = [e for e in exchanges[:-1] if e is not newest]
    for e in old:
        if e.tool is not None and not e.dropped:
            e.told, e.dropped = f"RESULT: {e.tool}: [dropped to make room]", True
            return True
    if old:
        exchanges[:] = [e for e in exchanges if e is not old[0]]
    return bool(old)


def _count_usage(usage: dict, reply) -> None:
    counts = [getattr(reply, k, -1) for k in _COUNTS]
    usage["calls"] += 1
    if min(counts) < 0:
        usage["unknown_calls"] += 1
        return
    for k, n in zip(_COUNTS, counts):
        usage[k] += n


def _size(model, messages: list[dict]) -> int:
    """The prompt's tokens: the model's own count if it has one, else an estimate."""
    count = getattr(model, "prompt_tokens", None)
    if callable(count):
        return len(count(messages))
    return sum(len(m["content"]) for m in messages) // CHARS_PER_TOKEN


def _ask(model, base: list[dict], exchanges: list[_Exchange], last: list[dict], budget: Budget, on_token, should_stop):
    """One reply, after dropping what does not fit. ContextOverflow gets out only when nothing is left to drop."""
    cap = getattr(model, "context_cap", None)
    while True:
        messages = merge_consecutive_roles([*base, *(m for e in exchanges for m in e.messages()), *last])
        if cap is not None and _size(model, messages) > cap - budget.reply_tokens and _drop_one(exchanges):
            continue
        try:
            return model.generate(messages, constrain=False, on_token=on_token, should_stop=should_stop)
        except ContextOverflow:
            if not _drop_one(exchanges):
                raise


def _how_to_end(final_keys: tuple[str, ...] | None) -> str:
    if final_keys is None:
        return protocol.FINAL_ANSWER
    return '{"action":"final"' + "".join(f',"{k}":...' for k in final_keys) + "}"


def _how_to_go_on(tools: tuple[str, ...], final_keys: tuple[str, ...] | None) -> str:
    name = next((t for t in tools if t in agent_tools.REGISTRY and agent_tools.REGISTRY[t].example), None)
    example = f", for example {protocol.call_text(name, agent_tools.REGISTRY[name].example)}" if name else ""
    return (f"Reply with one JSON object and nothing else. To use a tool{example}; the tools are: {', '.join(tools)}. "
            f"To end: {_how_to_end(final_keys)}")


def _wrong_ending(kind: str, value, final_keys: tuple[str, ...] | None) -> str | None:
    """Why this reply cannot end the run; None if it can."""
    if kind == "invalid":
        return value
    if kind != "final":
        return ("text outside a JSON object does nothing: no tool was run, and the task has not ended"
                if kind == "answer" else "a tool call does not end the task")
    if final_keys is None:
        answer = value.get("answer")
        return None if isinstance(answer, str) and answer.strip() else 'final needs an "answer" that is a text'
    missing = [k for k in final_keys if k not in value]
    return f"final is missing: {', '.join(missing)}" if missing else None


def _found_something(result: dict) -> bool:
    """Whether a tool result shows anything of the repo: a row, a line of source, or one described thing."""
    return "error" not in result and bool(result.get("rows", result.get("lines", True)))


def run(model, ctx: ToolContext, messages: list[dict], *, tools: tuple[str, ...] = ALL, budget: Budget = Budget(),
        final_keys: tuple[str, ...] | None = None, allow_final_without_lookup: bool = False,
        on_step: Callable[[dict], None] | None = None, on_token: Callable[[str], None] | None = None,
        should_stop: Callable[[], bool] | None = None) -> LoopResult:
    """Run `model` until it ends. `messages` (the system message, any history, the task) is sent whole every time and
    is not changed; only what the loop itself adds is ever dropped to fit the context.

    Only {"action": "final"} ends the run, and `final` is that object. With `final_keys=None` it has to carry an "answer",
    which becomes `answer`; otherwise it has to carry those keys, and `answer` stays None. Any other reply that is not a
    tool call is a misstep and gets a correction. So does, once, a final from a model that no tool has shown anything
    yet, unless `allow_final_without_lookup`. After `budget.max_steps` tool calls the model is asked once to end, and its
    next reply is the last.

    `on_step(step)` is called after each tool call. A step's `result` is the tool's whole dict, which can be more than
    the model was shown; `truncated` is True if either the tool or the loop cut it. `on_token` gets the text of every
    turn, so also the JSON of tool calls. `should_stop` is asked before and after each turn, and by the model while
    it writes; a reply that was cut short is thrown away."""
    out = LoopResult()
    exchanges: list[_Exchange] = []
    seen: list[str] = []
    missteps = 0
    looked_up = allow_final_without_lookup      # or already told to
    stop = should_stop or (lambda: False)

    while True:
        if stop():
            out.stopped = True
            break
        forced = len(out.steps) >= budget.max_steps
        last = [{"role": "user", "content": "The tool budget is used up. End now, using only what the results showed. "
                                            f"Reply with only this JSON object: {_how_to_end(final_keys)}"}] if forced else []
        started = time.perf_counter()
        try:
            reply = _ask(model, messages, exchanges, last, budget, on_token, should_stop)
        except ContextOverflow as exc:
            out.error = f"the task does not fit the model's context ({exc})"
            break
        except Exception as exc:  # noqa: BLE001 -- a model failure is reported, never an invented ending
            _count_usage(out.usage, None)
            out.error = f"the model failed: {type(exc).__name__}: {exc}"
            break
        _count_usage(out.usage, reply)
        wall = time.perf_counter() - started
        if stop():
            out.stopped = True
            break

        text = reply.text or ""
        kind, value, prose, kept = protocol.split_reply(text, tools)
        if forced or kind not in ("action", "unknown"):
            problem = _wrong_ending(kind, value, final_keys)
            if problem is None and not looked_up and not forced:
                looked_up, problem = True, "no tool has shown you anything yet; look it up first"
            if problem is None:
                out.final = value
                out.answer = value["answer"] if final_keys is None else None
                break
            missteps += 1
            if forced or missteps >= budget.max_missteps:
                when = "after the tool budget was used up" if forced else f"after {missteps} unusable replies in a row"
                out.unstructured = value if kind == "answer" else None
                out.error = f"the model did not end properly {when}: {problem}"
                break
            exchanges.append(_Exchange(protocol.clean(text.strip()[:_MISSTEP_CHARS]) or "(empty reply)",
                                       f"ERROR: {problem}. {_how_to_go_on(tools, final_keys)}"))
            continue

        missteps = 0
        name, args = value["action"], {k: v for k, v in value.items() if k != "action"}
        started = time.perf_counter()
        result = (agent_tools.call(ctx, name, args) if kind == "action"
                  else {"error": protocol.unknown_tool(name, tools)})
        tool_s = time.perf_counter() - started
        shown, cut = protocol.render_result(name, result, budget.result_chars)
        looked_up = looked_up or _found_something(result)
        seen.append(shown)
        exchanges.append(_Exchange(protocol.clean(kept), shown, tool=protocol.tool_label(name)))
        step = {"n": len(out.steps) + 1, "tool": name, "args": args, "caption": prose, "result": result,
                "row_count": result.get("row_count"), "truncated": cut or bool(result.get("truncated")),
                "error": result.get("error"), "wall_s": round(wall, 2), "tool_s": round(tool_s, 2),
                **{k: getattr(reply, k) for k in _COUNTS}}
        out.steps.append(step)
        if on_step is not None:
            on_step(step)

    out.seen_text = "\n".join(seen)
    return out


def step_to_json(step: dict) -> dict:
    """`step` for a JSON log: a token count the model did not report (-1) is None, and any value JSON has no form for
    is its text."""
    out = json.loads(json.dumps(step, default=str))
    return {**out, **{k: None for k in _COUNTS if out.get(k) is not None and out[k] < 0}}
