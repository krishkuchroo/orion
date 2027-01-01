"""What an agent scan works through: the top candidate flows, then the entry points with no known guard.

Each item carries the result of the graph tool it came from (`flow` for a flow, the `entry_points` row for an entry
point). `render` shows that result to the model in the loop's own RESULT format, and `evidence` is the same text: so
what the item itself shows counts as shown for the citation check, and nothing else in the task message does.

Flows are taken in `rank` order as the graph gives it. Whether flows whose sink was matched by name should go before
those matched by text is not decided here: no count of the two kinds on NodeGoat and PyGoat has been taken yet.
"""
from __future__ import annotations

from dataclasses import dataclass

from .. import protocol
from .. import tools as agent_tools
from ..tools import ToolContext

_ENTRY_ROWS = 1000          # the tool's own maximum; the rows are sorted here before the cap is applied
RENDER_CHARS = 5000


class WorkListError(RuntimeError):
    """A graph tool could not answer, so there is no work list. The message is the tool's own."""


@dataclass
class WorkItem:
    kind: str            # "flow" | "entry"
    id: str              # "F<rank>" for a flow, "E<n>" for an entry-point or route row
    title: str
    payload: dict        # the `flow` tool's result, or the `entry_points` row (`kind` "route" or "entry")
    lm_signal: str | None = None     # "flagged" | "not_flagged" | None


def _call(ctx: ToolContext, name: str, args: dict) -> dict:
    out = agent_tools.call(ctx, name, args)
    if "error" in out:
        raise WorkListError(f"{name}: {out['error']}")
    return out


def _place(spot: dict | None) -> str:
    spot = spot or {}
    return f"{spot.get('file') or '?'}:{spot.get('line') or '?'}"


def _flow_title(flow: dict) -> str:
    return f"{flow.get('category') or 'unknown'} flow {_place(flow.get('source'))} -> {_place(flow.get('sink'))}"


def _entry_title(row: dict) -> str:
    if row.get("kind") == "route":
        return f"{row.get('http_method') or '?'} {row.get('route') or '?'}"
    return f"entry {row.get('function') or _place(row)}"


def build(ctx: ToolContext, *, max_flows: int = 50, max_entries: int = 20,
          lm_signals: dict[str, str] | None = None) -> list[WorkItem]:
    """The flows in `rank` order, then the routes and entry points whose `guarded` is "false", by file and line.
    A row whose `guarded` is "unknown" or "true" is never an item. Raises WorkListError when a tool fails."""
    signals = lm_signals or {}
    items: list[WorkItem] = []
    if max_flows > 0:
        for row in _call(ctx, "flows", {"limit": max_flows})["rows"][:max_flows]:
            flow = _call(ctx, "flow", {"flow_id": row["flow_id"]})
            items.append(WorkItem("flow", row["flow_id"], _flow_title(flow), flow, signals.get(row["flow_id"])))
    if max_entries > 0:
        rows = _call(ctx, "entry_points", {"guarded": "false", "limit": _ENTRY_ROWS})["rows"]
        rows = sorted((r for r in rows if r.get("guarded") == "false"),
                      key=lambda r: (r.get("file") or "", r.get("line") or 0))
        for n, row in enumerate(rows[:max_entries]):
            items.append(WorkItem("entry", f"E{n}", _entry_title(row), row))
    return items


def evidence(item: WorkItem, limit: int = RENDER_CHARS) -> str:
    """The item's own tool result, as a model is shown it. Add this to a run's `seen_text` for the citation check."""
    if item.kind == "flow":
        return protocol.render_result("flow", item.payload, limit)[0]
    return protocol.render_result("entry_points", {"rows": [item.payload], "row_count": 1, "truncated": False}, limit)[0]


def render(item: WorkItem, limit: int = RENDER_CHARS) -> str:
    """The task text for one item. Everything from the repo is inside the RESULT line, neutralised by `protocol`;
    the lines around it are Orion's own words."""
    if item.kind == "flow":
        head = (f"ITEM {item.id}: a candidate flow from outside input to a dangerous call. Decide whether it is a real "
                "flaw. The graph tool `flow` gave this for it:")
    else:
        head = (f"ITEM {item.id}: a place where outside input comes in and Orion knows of no guard. Decide whether "
                "it lacks a check it needs. The graph tool `entry_points` gave this for it:")
    lines = [head, evidence(item, limit)]
    if item.lm_signal in ("flagged", "not_flagged"):
        said = "flagged this flow as vulnerable" if item.lm_signal == "flagged" else "did not flag this flow"
        lines.append(f"HINT: another model {said}. That is a hint, not evidence: check the code yourself.")
    return "\n".join(lines)
