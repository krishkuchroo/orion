"""An optional model explanation for one change. The review is complete without it: any failure gives None."""
from __future__ import annotations

from importlib import resources

from ..agent import loop, prompts
from ..agent.loop import Budget
from ..agent.tools import ToolContext
from ..lm.format import _s
from .diff import Change

TOOLS = ("flow", "read_function", "read_code", "entry_points", "callers", "callees")
MAX_EXPLAINED = 10


def _task() -> str:
    return resources.files("orion.review").joinpath("explain_prompt.txt").read_text(encoding="utf-8")


def _describe(change: Change) -> str:
    """The change as a user message. Every value from the repo goes through `_s`."""
    lines = [f"kind: {change.kind}", f"severity: {change.severity}", f"file: {_s(change.file)}", f"line: {change.line}",
             f"what: {_s(change.title)}", f"detail: {_s(change.detail)}"]
    flow_id = (change.head or {}).get("flow_id")
    if flow_id:
        lines.append(f"flow_id: {_s(flow_id)}")
    return "\n".join(lines)


def explain(model, ctx: ToolContext, change: Change, *,
            budget: Budget = Budget(max_steps=5, reply_tokens=300)) -> str | None:
    """A few sentences on `change`, from a run of the agent loop against the head scan; None on any failure."""
    try:
        messages = [{"role": "system", "content": prompts.system_prompt(TOOLS, _task())},
                    {"role": "user", "content": _describe(change)}]
        result = loop.run(model, ctx, messages, tools=TOOLS, budget=budget)
    except Exception:  # noqa: BLE001 -- an explanation is an extra; the review stands without it
        return None
    if result.error or result.stopped or not result.answer:
        return None
    return result.answer.strip() or None
