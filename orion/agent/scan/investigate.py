"""The first pass of an agent scan: one work item, one run of the loop, zero or more leads.

A lead is kept only when its file is in the repo and its `file:line` was shown: by the item's own tool result
(`worklist.evidence`) or by a tool the model called in this run. What the model was told in a correction, and what
it wrote itself, is never evidence. A model that fails or does not end properly gives no leads and an `error`.
"""
from __future__ import annotations

import functools
from pathlib import Path

from ...contracts import Lead
from .. import citations, loop, prompts
from ..loop import Budget
from ..tools import ALL, ToolContext
from . import worklist
from .worklist import WorkItem

# `findings` is left out: a stored verdict of an earlier run is another model's opinion, not something to look up.
TOOLS: tuple[str, ...] = tuple(t for t in ALL if t != "findings")

# max_missteps is 3, not the plan's 2. docs/notes/new-day-foundation-facts.md: the base model answered in prose first
# in 14 of 15 runs, and a final before any lookup is sent back once. Those two in a row must not end the run. The
# other values are the plan's and have not been measured on a real scan yet.
INVESTIGATE_BUDGET = Budget(max_steps=8, max_missteps=3, reply_tokens=500, result_chars=5000)
_CONFIDENCE = ("LOW", "MEDIUM", "HIGH")
_TEXT_CHARS = 2000      # of a claim or its evidence, as kept on the lead


@functools.lru_cache(maxsize=None)
def prompt(name: str) -> str:
    return (Path(__file__).parent / name).read_text(encoding="utf-8").strip()


def _line(value) -> int | None:
    """A line number the model wrote: 42, or "42" (models mix the two up). Anything else is None."""
    if isinstance(value, str) and value.strip().isdigit() and len(value.strip()) <= 9:
        value = int(value.strip())
    return value if type(value) is int and value > 0 else None


def _text(value) -> str | None:
    return value.strip()[:_TEXT_CHARS] if isinstance(value, str) and value.strip() else None


def place_shown(file, line: int, seen_text: str, known_files: set[str]) -> str | None:
    """The repo file that `file` means, if it is one and `seen_text` showed that line of it; else None."""
    if not isinstance(file, str) or not file.strip() or "\n" in file:
        return None
    cited = citations.check_citations(f"{file.strip()}:{line}", seen_text, known_files)
    if len(cited) != 1 or not cited[0]["grounded"] or cited[0]["line"] != line:
        return None
    return cited[0]["file"] if cited[0]["file"] in known_files else None


def _lead(raw, item: WorkItem, seen_text: str, known_files: set[str]) -> Lead | str:
    """The lead, or why it is dropped."""
    if not isinstance(raw, dict):
        return "a lead that is not an object"
    line, claim = _line(raw.get("line")), _text(raw.get("claim"))
    if line is None:
        return "a lead whose line is not a number"
    if claim is None:
        return "a lead with no claim"
    file = place_shown(raw.get("file"), line, seen_text, known_files)
    if file is None:
        return f"a lead at a place no tool result showed, or outside the repo (line {line})"
    confidence = str(raw.get("confidence") or "").strip().upper()
    flow = item.payload if item.kind == "flow" else {}
    path = [{k: s.get(k) for k in ("file", "function", "line", "code", "role")} for s in flow.get("steps") or []]
    return Lead(index=0, shape="AG", text=claim, evidence=_text(raw.get("evidence")) or "",
                confidence=confidence if confidence in _CONFIDENCE else "LOW",
                source_uid=flow.get("source_uid") or None, sink_uid=flow.get("sink_uid") or None,
                file=file, function=_text(raw.get("function")), line=line, cwe=_text(raw.get("cwe")),
                path=path or None)


def investigate(model, ctx: ToolContext, item: WorkItem, *, known_files: set[str], budget: Budget = INVESTIGATE_BUDGET,
                on_step=None, should_stop=None) -> tuple[list[Lead], dict]:
    """(leads, stats). stats = {"steps", "dropped", "error", "stopped", "why_dropped", "usage"}; `error` is None
    unless the model failed or did not end properly, and then there are no leads."""
    shown = worklist.evidence(item, budget.result_chars)
    messages = [{"role": "system", "content": prompts.system_prompt(TOOLS, prompt("investigate_prompt.txt"))},
                {"role": "user", "content": worklist.render(item, budget.result_chars)}]
    result = loop.run(model, ctx, messages, tools=TOOLS, budget=budget, final_keys=("leads",),
                      on_step=on_step, should_stop=should_stop)
    stats = {"steps": len(result.steps), "dropped": 0, "error": result.error, "stopped": result.stopped,
             "why_dropped": [], "usage": result.usage}
    if result.final is None:
        return [], stats
    raw_leads = result.final.get("leads")
    if not isinstance(raw_leads, list):
        stats["error"] = 'the final\'s "leads" is not a list'
        return [], stats
    seen_text = f"{shown}\n{result.seen_text}"
    leads = []
    for raw in raw_leads:
        lead = _lead(raw, item, seen_text, known_files)
        if isinstance(lead, Lead):
            leads.append(lead)
        else:
            stats["dropped"] += 1
            stats["why_dropped"].append(lead)
    return leads, stats
