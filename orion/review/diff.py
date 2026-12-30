"""Comparing two graphs: what the head scan has that the base scan did not, in security terms.

Everything is read through the agent's tools (`entry_points`, `sinks`, `flows`, `flow`), so the review sees
exactly what the chat and the scan agent see. Rules:

| Kind                    | Reported when                                                                       | Severity |
|-------------------------|-------------------------------------------------------------------------------------|----------|
| `unguarded_entry_point` | a head entry row is guarded "false" and it is new, or its base row was "true"         | high     |
| `removed_guard`         | a guard name of a matched base row is gone from the head row                          | high     |
| `removed_sanitizer`     | a matched flow was sanitized in base and is not in head                               | high     |
| `new_flow`              | a head flow whose source and sink calls have no matched base flow                     | by sink  |
| `new_entry_point`       | a head entry row with no base row, when not already reported as unguarded             | low      |
| `new_sink`              | a head name-matched sink call with no base call, when not the sink of a new flow      | low      |

"unknown" is never read as unguarded: a row going from "true" to "unknown" reports nothing, and a guard name
is only called removed when the head row's guard state is known. Route rows are matched by
(http_method, route), never by line; entry rows by `identity.function_key`.

A list the tools cut short (`truncated`) cannot prove that something is new, so the "new" kinds of that
list are left out and `warnings` says so. After `orion reanalyze` a scan's roles are stale: compare two
builds, never a reanalyzed scan.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field

from ..agent import tools
from ..graph import pathfind
from . import identity

KINDS = ("unguarded_entry_point", "removed_guard", "removed_sanitizer", "new_flow", "new_entry_point", "new_sink")
_RANK = {"high": 0, "medium": 1, "low": 2}
_LIMIT = 1000


class ReviewError(RuntimeError):
    """A scan could not be read, so there is nothing that may be called a review."""


@dataclass
class Change:
    kind: str
    severity: str
    file: str
    line: int
    title: str
    detail: str
    head: dict | None
    base: dict | None
    explanation: str | None = None


@dataclass
class ReviewDiff:
    changes: list[Change]
    counts: dict[str, int]
    warnings: list[str] = field(default_factory=list)


def _rows(ctx: tools.ToolContext, name: str, args: dict, warnings: list[str]) -> tuple[list[dict], bool]:
    out = tools.call(ctx, name, {**args, "limit": _LIMIT})
    if "error" in out:
        raise ReviewError(f"{name} failed on scan {ctx.scan_id}: {out['error']}")
    if out.get("warning"):
        warnings.append(f"scan {ctx.scan_id}: {out['warning']}")
    return out["rows"], bool(out.get("truncated"))


def flow_severity(category: str | None) -> str:
    level = pathfind._SINK_SEVERITY.get(category, pathfind._DEFAULT_SEVERITY)
    return "high" if level >= 4 else "medium" if level == 3 else "low"


def _entry_title(row: dict) -> str:
    if row.get("kind") == "route":
        return " ".join(str(p) for p in (row.get("http_method"), row.get("route")) if p) or "route"
    return row.get("function") or "entry point"


def _pairs(base: list[dict], head: list[dict], key_base, key_head) -> list[tuple[dict | None, dict]]:
    """(base row or None, head row) for every head row. Rows that share a key pair up in order."""
    waiting: dict = defaultdict(list)
    for b in base:
        waiting[key_base(b)].append(b)
    out = []
    for h in head:
        same = waiting.get(key_head(h))
        out.append((same.pop(0) if same else None, h))
    return out


def _entry_changes(base: list[dict], head: list[dict], hunks: list[dict], can_be_new: bool) -> list[Change]:
    out: list[Change] = []
    pairs: list[tuple[dict | None, dict]] = []
    for kind, key_base, key_head in (
            ("route", lambda r: (r.get("http_method"), r.get("route")), lambda r: (r.get("http_method"), r.get("route"))),
            ("entry", lambda r: identity.function_key(r, hunks), identity.function_key)):
        pairs += _pairs([r for r in base if r.get("kind") == kind], [r for r in head if r.get("kind") == kind],
                        key_base, key_head)
    for b, h in pairs:
        title, file, line = _entry_title(h), h.get("file") or "", h.get("line") or 0
        if b is None:
            if not can_be_new:
                continue
            if h.get("guarded") == "false":
                out.append(Change("unguarded_entry_point", "high", file, line, title,
                                  "new entry point with no known guard", h, None))
            else:
                out.append(Change("new_entry_point", "low", file, line, title,
                                  f"new entry point (guarded: {h.get('guarded')})", h, None))
            continue
        if h.get("guarded") != "unknown":
            for name in b.get("guards") or []:
                if name not in (h.get("guards") or []):
                    out.append(Change("removed_guard", "high", file, line, title,
                                      f"guard {name} is no longer on this entry point", h, b))
        if h.get("guarded") == "false" and b.get("guarded") == "true":
            out.append(Change("unguarded_entry_point", "high", file, line, title,
                              "was guarded in base, has no known guard in head", h, b))
    return out


def _flow_title(flow: dict) -> str:
    source, sink = flow.get("source") or {}, flow.get("sink") or {}
    return (f"{flow.get('category') or 'flow'}: {source.get('file')}:{source.get('line')} -> "
            f"{sink.get('file')}:{sink.get('line')}")


def _flow_changes(ctx_head, base: list[dict], head: list[dict], calls: dict[str, str], can_be_new: bool,
                  warnings: list[str]) -> list[Change]:
    by_ends: dict[tuple, list[dict]] = defaultdict(list)
    for h in head:
        by_ends[(h.get("source_uid"), h.get("sink_uid"))].append(h)
    matched: set[int] = set()
    out: list[Change] = []

    def whole(flow: dict) -> dict:
        full = tools.call(ctx_head, "flow", {"flow_id": flow["flow_id"]})
        if "error" in full:
            warnings.append(f"the steps of {flow['flow_id']} could not be read: {full['error']}")
            return flow
        return full

    for b in base:
        ends = (calls.get(b.get("source_uid")), calls.get(b.get("sink_uid")))
        free = [h for h in by_ends.get(ends, []) if id(h) not in matched] if None not in ends else []
        if not free:
            continue
        h = free[0]
        matched.add(id(h))
        if b.get("sanitized") and not h.get("sanitized"):
            sink = h.get("sink") or {}
            out.append(Change("removed_sanitizer", "high", sink.get("file") or "", sink.get("line") or 0,
                              _flow_title(h), "this flow passed a known sanitizer in base and does not in head",
                              whole(h), b))
    if can_be_new:
        for h in head:
            if id(h) in matched:
                continue
            sink = h.get("sink") or {}
            out.append(Change("new_flow", flow_severity(h.get("category")), sink.get("file") or "",
                              sink.get("line") or 0, _flow_title(h),
                              f"new candidate path from input to a {h.get('category')} sink"
                              + ("" if not h.get("sanitized") else " (passes a known sanitizer)"), whole(h), None))
    return out


def compare(db, base_scan: str, head_scan: str, hunks: list[dict], repo_path: str) -> ReviewDiff:
    """What head has that base did not. `hunks` is `diffmap.parse_u0` of the diff base..head; `repo_path` is
    where head's source can be read ("" when it is not at hand)."""
    warnings: list[str] = []
    if base_scan == head_scan:
        return ReviewDiff([], {}, warnings)
    ctx_base = tools.ToolContext(db, base_scan, repo_path)
    ctx_head = tools.ToolContext(db, head_scan, repo_path)

    def both(name: str, args: dict, what: str) -> tuple[list[dict], list[dict], bool]:
        base, cut_base = _rows(ctx_base, name, args, warnings)
        head, cut_head = _rows(ctx_head, name, args, warnings)
        if cut_base or cut_head:
            warnings.append(f"more than {_LIMIT} {what}: new {what} are not reported")
        return base, head, not (cut_base or cut_head)

    try:
        calls = identity.match_calls(identity.call_rows(db, base_scan), identity.call_rows(db, head_scan), hunks)
    except RuntimeError as exc:
        raise ReviewError(str(exc)) from exc

    base_entries, head_entries, whole_entries = both("entry_points", {"guarded": "any", "kind": "any"}, "entry points")
    changes = _entry_changes(base_entries, head_entries, hunks, whole_entries)
    base_flows, head_flows, whole_flows = both("flows", {}, "flows")
    changes += _flow_changes(ctx_head, base_flows, head_flows, calls, whole_flows, warnings)
    _, head_sinks, whole_sinks = both("sinks", {"match": "name"}, "sinks")
    if whole_sinks:
        known = set(calls.values())
        in_new_flow = {(c.head or {}).get("sink_uid") for c in changes if c.kind == "new_flow"}
        for s in head_sinks:
            if s["uid"] not in known and s["uid"] not in in_new_flow:
                changes.append(Change("new_sink", "low", s.get("file") or "", s.get("line") or 0,
                                      f"{s.get('category')} sink: {s.get('code')}",
                                      "new call to a known sink; no candidate path from input reaches it", s, None))
    changes.sort(key=lambda c: (_RANK[c.severity], c.file, c.line, KINDS.index(c.kind), c.title))
    counts = Counter(c.kind for c in changes)
    return ReviewDiff(changes, {k: counts[k] for k in KINDS if counts[k]}, list(dict.fromkeys(warnings)))
