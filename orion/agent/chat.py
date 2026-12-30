"""Chat about one scan: a thin runner around the shared agent loop.

`answer` builds the messages (system prompt, the session's earlier questions and answers, the new question), runs
`loop.run` with every tool, and reports what happens through `emit(kind, payload)`:

    start                       once, first
    notice                      a remote model is in use (once per session); earlier messages were left out; ...
    token  {"text"}             the text of the answer as the model writes it, and nothing else
    step   {...}                one tool call, see `to_step_event`
    answer {"text", "citations"}   or   error {"text"}
    done   {"wall_s", "stopped"}   always last

The turn is appended to the session whatever happened. Nothing here raises for a model or a tool failure. Standard
library plus the agent package only: the command line (`orion ask`) and the server (`orion.ui.chat`) both call it.
"""
from __future__ import annotations

import json
import re
import time
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

from .. import check
from . import citations, loop, prompts, protocol
from .config import host_of
from .loop import Budget
from .sessions import ChatSession, _now
from .tools import ALL, ToolContext

CHAT_BUDGET = Budget(max_steps=8, max_missteps=2, reply_tokens=700, result_chars=6000)
CONTEXT_MARGIN = 200          # kept free on top of the reply and one tool result when the history is trimmed
REMOTE_NOTICE = "Using the remote model {name} at {host}. Code from this repo is sent to it."
TRIM_NOTICE = ("Earlier messages were left out of the model's context to make room "
               "(they are still in this transcript).")
NO_OVERLAY_ANSWER = ("This scan has no security overlay, so Orion's graph tools cannot answer questions about it. "
                     "Rebuild the scan, then ask again: orion scan {repo}")
OVERLAY_NOTICE = ("This scan has no security overlay, so most graph tools could not run and the answer rests on the "
                  "rest. Rebuild the scan for full answers: orion scan {repo}")
_OVERLAY_TRIES = 2            # ready-made tools that may fail for the missing overlay before the run is ended
_FAILED_OVERLAY = check._FAILED_OVERLAY.split("(")[0]

# A final as the prompt asks for it: the action first, then the answer. Anything else is not streamed; the `answer`
# event still carries it.
_FINAL_OPEN = re.compile(r'\s*(?:```(?:json)?\s*)?\{\s*"action"\s*:\s*"final"\s*,\s*"answer"\s*:\s*"')
_FINAL_OPEN_CHARS = 200       # a reply that has not matched by then is something else
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "/": "/", "\\": "\\", '"': '"'}


def task_text() -> str:
    return (Path(__file__).parent / "chat_prompt.txt").read_text(encoding="utf-8").strip()


def system_prompt(tool_names: tuple[str, ...] = ALL) -> str:
    return prompts.system_prompt(tool_names, task_text())


# ─────────────────────────────── streaming the answer ───────────────────────────────
def _decode_partial(text: str, at: int) -> tuple[str, int, bool]:
    """Decode the JSON string body of `text` from `at`: (the text decoded, where to go on next time, whether the
    string has ended). An escape that has not arrived whole is left for the next call."""
    out, n = [], len(text)
    while at < n:
        c = text[at]
        if c == '"':
            return "".join(out), at, True
        if c != "\\":
            out.append(c)
            at += 1
            continue
        if at + 1 >= n:
            break
        e = text[at + 1]
        if e != "u":
            out.append(_ESCAPES.get(e, e))
            at += 2
            continue
        if at + 6 > n:
            break
        try:
            code = int(text[at + 2:at + 6], 16)
        except ValueError:
            return "".join(out), at, True       # not JSON any more: show nothing further
        if 0xD800 <= code < 0xDC00:             # the first half of a pair
            if at + 12 > n:
                break
            try:
                low = int(text[at + 8:at + 12], 16) if text[at + 6:at + 8] == "\\u" else 0
            except ValueError:
                low = 0
            if 0xDC00 <= low < 0xE000:
                out.append(chr(0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)))
                at += 12
                continue
        out.append(chr(code) if not 0xD800 <= code < 0xE000 else "\ufffd")
        at += 6
    return "".join(out), at, False


class _AnswerStream:
    """Turns the JSON a model streams into `token` events: only the text inside a final's "answer", decoded as it
    arrives. A tool call, a misstep or prose shows nothing."""

    def __init__(self, emit):
        self.emit = emit
        self.reset()

    def reset(self) -> None:
        self.text, self.at, self.over = "", None, False

    def feed(self, piece: str) -> None:
        if self.over or not piece:
            return
        self.text += piece
        if self.at is None:
            m = _FINAL_OPEN.match(self.text)
            if m is None:
                self.over = len(self.text) > _FINAL_OPEN_CHARS
                return
            self.at = m.end()
        out, self.at, self.over = _decode_partial(self.text, self.at)
        if out:
            self.emit("token", {"text": out})


class _Watched:
    """The model, with the answer stream started afresh for every reply."""

    def __init__(self, model, stream: _AnswerStream):
        self._model, self._stream = model, stream

    def __getattr__(self, name):
        return getattr(self._model, name)

    def generate(self, messages, **kwargs):
        self._stream.reset()
        return self._model.generate(messages, **kwargs)


# ─────────────────────────────── the messages ───────────────────────────────
def _clip(text, n: int) -> str:
    text = protocol.clean("" if text is None else str(text).strip())
    return text if len(text) <= n else text[:n - 1] + "…"


def finding_context(f: dict) -> str:
    """The pinned finding, for the top of the user's message. It is what an earlier run claimed, so it goes through
    `protocol.clean` like any repo text, and it never grounds a citation."""
    head = f"FINDING IN FOCUS (lead {_clip(f.get('index'), 20)}, verdict {_clip(f.get('decision'), 20)}"
    if f.get("cwe"):
        head += f", {_clip(f['cwe'], 40)}"
    lines = [head + ")", f"Claim: {_clip(f.get('claim'), 900)}"]
    reason = str(f.get("reason") or "")
    if reason.startswith("unverified (engine="):
        lines.append("No verifier ran for this lead.")
    elif reason:
        lines.append(f"Verifier's reason: {_clip(reason, 900)}")
    if f.get("file"):
        lines.append("Location: " + _clip(f["file"], 300) + (f":{f['line']}" if f.get("line") is not None else ""))
    path = [n for n in (f.get("path") or []) if isinstance(n, dict)]
    if path:
        lines.append("Path:")
        for i, n in enumerate(path):
            role = n.get("role") or ("source" if i == 0 else "sink" if i == len(path) - 1 else "step")
            code = " ".join(str(n.get("code") or "").split())
            lines.append(f"  [{_clip(role, 20)}] {_clip(n.get('file'), 300)}:{_clip(n.get('line'), 12)} "
                         f"in {_clip(n.get('function'), 200)}: {_clip(code, 160)}")
    return "\n".join(lines)


def _history(turns: list[dict]) -> list[dict]:
    """Earlier exchanges as plain question / answer turns (their tool traffic stays in the transcript)."""
    out = []
    for t in turns:
        text = str(t.get("text") or "").strip()
        if text and t.get("role") in ("user", "assistant"):
            out.append({"role": t["role"], "content": text})
    return out


def _fit(model, messages: list[dict], n_history: int, budget: Budget) -> bool:
    """Drop the oldest earlier exchanges until the prompt leaves room for one tool result and a reply. The system
    message and the newest question are never dropped. True if anything was dropped."""
    cap = getattr(model, "context_cap", None)
    if cap is None:
        return False
    room = int(cap) - budget.reply_tokens - budget.result_chars // loop.CHARS_PER_TOKEN - CONTEXT_MARGIN
    dropped = False
    while n_history > 0 and loop._size(model, messages) > room:
        drop = 2 if n_history >= 2 else 1
        del messages[1:1 + drop]
        n_history -= drop
        dropped = True
    return dropped


def _earlier_evidence(turns: list[dict], budget: Budget) -> list[str]:
    """What the tools showed in this session's earlier turns, rendered as the model saw it."""
    out = []
    for t in turns:
        for s in t.get("steps") or []:
            if isinstance(s, dict) and isinstance(s.get("tool"), str) and isinstance(s.get("result"), dict):
                try:
                    out.append(protocol.render_result(s["tool"], s["result"], budget.result_chars)[0])
                except Exception:  # noqa: BLE001 -- a step saved in a shape we cannot render grounds nothing
                    continue
    return out


# ─────────────────────────────── steps ───────────────────────────────
def to_step_event(step: dict) -> dict:
    """A loop step as the `step` event the UI reads and the session file stores. `kind` is the tool's name; the
    keys the old two-tool chat had are all there (None where a tool has no such thing), plus `tool`, `args`,
    `result` and `tool_s`. A token count the model did not report is None."""
    s = loop.step_to_json(step)
    tool = s.get("tool")
    args = s["args"] if isinstance(s.get("args"), dict) else {}
    result = s["result"] if isinstance(s.get("result"), dict) else {}
    ok = "error" not in result
    ev = {"n": s.get("n"), "kind": tool, "caption": s.get("caption") or "", "query": None, "file": None, "start": None,
          "end": None, "lines": None, "rows": None, "row_count": s.get("row_count"),
          "truncated": bool(s.get("truncated")), "error": s.get("error"), "wall_s": s.get("wall_s"),
          "tool_s": s.get("tool_s"), "prompt_tokens": s.get("prompt_tokens"),
          "completion_tokens": s.get("completion_tokens"), "cached_tokens": s.get("cached_tokens"),
          "tool": tool, "args": args, "result": result}
    if tool == "run_cypher":
        query = args.get("query")
        ev["query"] = query if isinstance(query, str) else json.dumps(query)
    if tool in ("read_code", "read_function"):
        ev.update(file=args.get("file"), start=args.get("start"), end=args.get("end"))
        if ok:
            ev.update(file=result.get("file", ev["file"]), start=result.get("start", ev["start"]),
                      end=result.get("end", ev["end"]), lines=result.get("lines"))
    if ok and isinstance(result.get("rows"), list):
        ev["rows"] = result["rows"]
    return ev


def _missing_overlay(error) -> bool:
    return isinstance(error, str) and (error == check.NO_OVERLAY or error.startswith(_FAILED_OVERLAY))


def _error_text(error: str) -> str:
    if error.startswith("the task does not fit"):
        return f"The conversation no longer fits the model's context ({error}). Start a new chat."
    if error.startswith("the model did not end properly"):
        return f"The model did not answer in the expected form ({error}). Try rephrasing the question."
    return error[:1].upper() + error[1:]


def model_info(model) -> dict:
    """{"name", "remote"} of a model from `orion.agent.models` (or a stand-in for one)."""
    name = getattr(model, "name", None) or getattr(model, "backend", None) or type(model).__name__
    return {"name": str(name), "remote": bool(getattr(model, "remote", False))}


def remote_notice(model) -> str:
    host = host_of(str(getattr(model, "base_url", "") or "")) or "another machine"
    return REMOTE_NOTICE.format(name=model_info(model)["name"], host=host)


def _sampling_of(model) -> dict:
    """What the session's meta records. Only what the model object says of itself; nothing is assumed."""
    own = getattr(model, "sampling", None)
    own = own if isinstance(own, dict) else {}
    out = {"constrain": False}
    for key in ("max_tokens", "context_cap", "seed", "temperature", "top_p", "top_k"):
        value = own.get(key, getattr(model, key, None))
        if isinstance(value, (int, float, str)) or value is None:
            out[key] = value
    return out


# ─────────────────────────────── one turn ───────────────────────────────
def answer(model, ctx: ToolContext, session: ChatSession, message: str, finding: dict | None,
           emit: Callable[[str, dict], None], should_stop: Callable[[], bool], *,
           known_files: set[str] | None = None, budget: Budget = CHAT_BUDGET) -> None:
    """Answer one user message in `session`. Everything observable goes through `emit`; see the module docstring.

    A citation is grounded only by what a tool showed in this session, in this turn or an earlier one. The user's
    text, the pinned finding and earlier answers ground nothing."""
    started = time.perf_counter()
    earlier = session.turns()
    info = model_info(model)
    context = finding_context(finding) if finding else ""
    history = _history(earlier)
    messages = [{"role": "system", "content": system_prompt()}, *history,
                {"role": "user", "content": (context + "\n\n" if context else "") + message}]
    session.append({"role": "user", "text": message, "finding": finding.get("n") if finding else None, "ts": _now()},
                   meta={"sampling": _sampling_of(model), "model": info})
    emit("start", {"session": session.id})

    told = any(isinstance(t.get("model"), dict) and t["model"].get("remote") and t["model"].get("name") == info["name"]
               for t in earlier)
    if info["remote"] and not told:
        emit("notice", {"text": remote_notice(model)})
    if _fit(model, messages, len(history), budget):
        emit("notice", {"text": TRIM_NOTICE})

    evidence = _earlier_evidence(earlier, budget)
    steps: list[dict] = []
    overlay = {"missing": 0, "worked": 0}

    def on_step(step: dict) -> None:
        if _missing_overlay(step.get("error")):
            overlay["missing"] += 1
        elif step.get("error") is None:
            overlay["worked"] += 1
        event = to_step_event(step)
        steps.append(event)
        emit("step", event)

    def no_overlay() -> bool:
        return overlay["missing"] >= _OVERLAY_TRIES and not overlay["worked"]

    stream = _AnswerStream(emit)
    try:
        result = loop.run(_Watched(model, stream), ctx, messages, tools=ALL, budget=budget,
                          # A follow-up may rest on what earlier turns looked up; a first question may not.
                          allow_final_without_lookup=bool(evidence),
                          on_step=on_step, on_token=stream.feed, should_stop=lambda: should_stop() or no_overlay())
    except Exception as exc:  # noqa: BLE001 -- the turn is still saved and the stream still ends
        result = loop.LoopResult(error=f"the chat run failed: {type(exc).__name__}: {exc}")

    repo = ctx.repo_path or "<repo>"
    text, error, stopped = result.answer, result.error, result.stopped
    if result.stopped and not no_overlay():
        pass                                            # the user stopped it: nothing is put in its place
    elif overlay["missing"] and not overlay["worked"]:
        # Not a guess from memory: no tool could look, so the answer is what to do about it.
        text, error, stopped = NO_OVERLAY_ANSWER.format(repo=repo), None, False
    elif overlay["missing"] and text:
        emit("notice", {"text": OVERLAY_NOTICE.format(repo=repo)})
    if error:
        error = _error_text(error)

    cited = citations.check_citations(text, "\n".join([*evidence, result.seen_text]), known_files) if text else []
    wall = round(time.perf_counter() - started, 2)
    turn = {"role": "assistant", "text": text or "", "steps": steps, "citations": cited, "stopped": stopped,
            "error": error, "wall_s": wall, "ts": _now(), "model": info, "usage": result.usage}
    if result.unstructured and not text:
        turn["unstructured"] = result.unstructured      # what the model wrote instead of an answer; never shown as one
    session.append(turn)
    if text:
        emit("answer", {"text": text, "citations": cited})
    if error:
        emit("error", {"text": error})
    emit("done", {"wall_s": wall, "stopped": stopped})


def with_steps(budget: Budget, max_steps: int) -> Budget:
    return replace(budget, max_steps=max_steps)
