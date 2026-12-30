"""The second pass of an agent scan: one lead, checked from a new message list.

The verifier is given the lead and nothing else: none of the first pass's steps, results or reasoning. What it decides
counts only when it is one of the three decisions, and a CONFIRM only when its evidence cites a place that its own tool
results showed. Everything else is ERROR or INCONCLUSIVE, never CONFIRM.

The limit of this check: both passes use one model. The second pass is independent in context, not in model.
"""
from __future__ import annotations

import re

from ...contracts import Lead, Verdict
from .. import citations, loop, prompts, protocol
from .. import tools as agent_tools
from ..loop import Budget
from ..tools import ToolContext
from .investigate import TOOLS, prompt

# max_missteps is 3, not the plan's 2, for the reason given at investigate.INVESTIGATE_BUDGET. The other values are
# the plan's and have not been measured on a real scan yet.
VERIFY_BUDGET = Budget(max_steps=6, max_missteps=3, reply_tokens=400, result_chars=5000)
DECISIONS = ("CONFIRM", "REJECT", "INCONCLUSIVE")
_TEXT_CHARS = 2000
_ENTRY_ROWS = 1000
_NO_ENDING = "the model did not end properly"       # how `loop.run` starts the error of a run with no usable final
# A claim that a guard is missing. Checked against the graph's own value, because a model reads "unknown" as "unguarded".
_SAYS_NO_GUARD = re.compile(
    r"\bunguarded\b|\bunauthenticated\b|\b(?:no|without|missing|lacks?|lacking|absent)\s+(?:an?\s+|any\s+|the\s+)?"
    r"(?:auth\w*|guards?|permission\w*|access[- ]control\w*|log-?in\w*)", re.IGNORECASE)


def _one_line(value) -> str:
    return " ".join(protocol.clean(value).split())


def lead_message(lead: Lead) -> str:
    """All that the verifier is told. The lead's text was written by a model that had read the repo, so it is
    neutralised and kept to one line per field: it cannot pass for a tool result or for a turn."""
    place = f"{_one_line(lead.file or 'not given')}:{lead.line if lead.line is not None else 'not given'}"
    return "\n".join([
        "An analyst working separately made the claim below. It is unverified: a claim to check, not a fact.",
        f"CLAIM: {_one_line(lead.text)}",
        f"PLACE: {place}",
        f"FUNCTION: {_one_line(lead.function or 'not given')}",
        f"CWE: {_one_line(lead.cwe or 'not given')}",
        f"THE ANALYST'S CONFIDENCE: {_one_line(lead.confidence)}",
        f"THE ANALYST'S EVIDENCE (unverified): {_one_line(lead.evidence or 'none given')}",
    ])


def guard_state(ctx: ToolContext, lead: Lead) -> str | None:
    """What the graph says of the guard on the entry point or route at the lead's place: "false" if any row there
    has no known guard, else the value the rows have ("true" or "unknown"). None when the lead does not say that a
    guard is missing, when no row is at that place, or when the graph cannot be asked."""
    if not lead.file or not _SAYS_NO_GUARD.search(lead.text or ""):
        return None
    out = agent_tools.call(ctx, "entry_points", {"limit": _ENTRY_ROWS})
    if "error" in out:
        return None
    states = {r.get("guarded") for r in out["rows"]
              if r.get("file") == lead.file and (r.get("line") == lead.line or (
                  lead.function and re.split(r"[:.]+", r.get("function") or "")[-1] == lead.function))}
    if not states:
        return None
    return "false" if "false" in states else "unknown" if "unknown" in states else "true"


def verify(model, ctx: ToolContext, lead: Lead, *, budget: Budget = VERIFY_BUDGET, known_files: set[str] | None = None,
           on_step=None, should_stop=None) -> Verdict:
    """The verdict on `lead`: CONFIRM, REJECT or INCONCLUSIVE from the model, or ERROR when it gave none."""
    messages = [{"role": "system", "content": prompts.system_prompt(TOOLS, prompt("verify_prompt.txt"))},
                {"role": "user", "content": lead_message(lead)}]
    result = loop.run(model, ctx, messages, tools=TOOLS, budget=budget, final_keys=("decision", "reason", "evidence"),
                      on_step=on_step, should_stop=should_stop)
    if result.stopped:
        return Verdict(lead, "ERROR", "the check was stopped before it gave a verdict")
    if result.final is None:
        # Only a model that answered, but never with a verdict, is INCONCLUSIVE. A model call that failed is an ERROR,
        # also when it failed on the last turn.
        if len(result.steps) >= budget.max_steps and (result.error or "").startswith(_NO_ENDING):
            return Verdict(lead, "INCONCLUSIVE", f"the check used all {budget.max_steps} of its steps without a verdict")
        return Verdict(lead, "ERROR", result.error or "the check gave no verdict")

    final = result.final
    decision = final["decision"].strip().upper() if isinstance(final["decision"], str) else None
    reason = final["reason"].strip()[:_TEXT_CHARS] if isinstance(final["reason"], str) else ""
    evidence = final["evidence"].strip()[:_TEXT_CHARS] if isinstance(final["evidence"], str) else ""
    if decision not in DECISIONS:
        return Verdict(lead, "ERROR", f"the check gave no usable decision (it must be one of {', '.join(DECISIONS)})",
                       evidence)
    if decision == "CONFIRM":
        cited = citations.check_citations(evidence, result.seen_text, known_files)
        if not any(c["grounded"] for c in cited):
            return Verdict(lead, "INCONCLUSIVE", "confirmed without citing a file:line that the check's own tool "
                                                 f"results showed, so not counted as confirmed. Its reason: {reason}",
                           evidence)
        state = guard_state(ctx, lead)
        if state in ("true", "unknown"):
            return Verdict(lead, "INCONCLUSIVE", f'the lead says a guard is missing, but the graph\'s guard state for '
                                                 f'this place is "{state}", not "false", so not counted as confirmed. '
                                                 f"Its reason: {reason}", evidence)
    return Verdict(lead, decision, reason, evidence)
