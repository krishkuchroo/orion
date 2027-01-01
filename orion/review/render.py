"""A review as JSON (`review.json`, which the web app reads), Markdown (the pull request comment) and SARIF.

`meta` is what `run.review` knows and the diff does not:
  {"id", "repo", "base": {"ref", "commit", "scan_id"}, "head": {...}, "created", "model": None | {"name", "remote"},
   "build": {"mode", "files_parsed", "files_cached", "seconds", "fallback_reason"}}

Titles, paths and code come from the scanned repo. In Markdown they are escaped so they cannot break out of
a table cell or start markup of their own.
"""
from __future__ import annotations

from .diff import KINDS, Change, ReviewDiff

SARIF_VERSION = "2.1.0"
_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_LEVEL = {"high": "error", "medium": "warning", "low": "note"}
_FLOW_KINDS = ("new_flow", "removed_sanitizer")
_WHAT = {
    "unguarded_entry_point": "An entry point with no known guard",
    "removed_guard": "A guard was removed from an entry point",
    "removed_sanitizer": "A flow no longer passes a known sanitizer",
    "new_flow": "A new candidate path from input to a sink",
    "new_entry_point": "A new entry point",
    "new_sink": "A new call to a known sink",
}


def rule_id(kind: str) -> str:
    return "orion/" + kind.replace("_", "-")


def _change(n: int, c: Change) -> dict:
    return {"n": n, "kind": c.kind, "severity": c.severity, "file": c.file, "line": c.line, "title": c.title,
            "detail": c.detail, "explanation": c.explanation,
            "flow": c.head if c.kind in _FLOW_KINDS else None}


def to_json(diff: ReviewDiff, meta: dict) -> dict:
    return {"id": meta["id"], "repo": meta["repo"], "base": dict(meta["base"]), "head": dict(meta["head"]),
            "created": meta["created"], "model": meta.get("model"), "build": dict(meta["build"]),
            "counts": dict(diff.counts), "warnings": list(diff.warnings),
            "changes": [_change(n, c) for n, c in enumerate(diff.changes, 1)]}


def _uri(path: str) -> str:
    return path.replace("\\", "/").lstrip("/")


def to_sarif(diff: ReviewDiff, meta: dict) -> dict:
    present = [k for k in KINDS if any(c.kind == k for c in diff.changes)]
    rules = [{"id": rule_id(k), "name": k, "shortDescription": {"text": _WHAT[k]}} for k in present]
    results = []
    for c in diff.changes:
        text = f"{c.title}: {c.detail}" + (f"\n\n{c.explanation}" if c.explanation else "")
        results.append({
            "ruleId": rule_id(c.kind), "ruleIndex": present.index(c.kind), "level": _LEVEL[c.severity],
            "message": {"text": text},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": _uri(c.file)},
                                                "region": {"startLine": max(int(c.line or 1), 1)}}}]})
    return {"version": SARIF_VERSION, "$schema": _SARIF_SCHEMA,
            "runs": [{"tool": {"driver": {"name": "Orion", "rules": rules}}, "results": results}]}


def _cell(text) -> str:
    text = " ".join(str(text).split())
    for ch in ("\\", "|", "`", "<", ">", "[", "]", "*", "_"):
        text = text.replace(ch, "\\" + ch)
    return text


def _name(side: dict) -> str:
    return str(side.get("ref") or side.get("commit") or "?")


def to_markdown(diff: ReviewDiff, meta: dict) -> str:
    base, head = _name(meta["base"]), _name(meta["head"])
    if not diff.changes and not diff.warnings:
        return f"Orion found no security-relevant changes between {base} and {head}."
    counts = ", ".join(f"{n} {k.replace('_', ' ')}" for k, n in diff.counts.items()) or "none"
    lines = [f"Orion found {len(diff.changes)} security-relevant change{'' if len(diff.changes) == 1 else 's'} "
             f"between {_cell(base)} and {_cell(head)}: {counts}.", ""]
    if diff.changes:
        lines += ["| # | Severity | Kind | Location | What |", "|---|---|---|---|---|"]
        lines += [f"| {n} | {c.severity} | {c.kind.replace('_', ' ')} | {_cell(c.file)}:{c.line} | {_cell(c.title)} |"
                  for n, c in enumerate(diff.changes, 1)]
    for n, c in enumerate(diff.changes, 1):
        if c.severity != "high":
            continue
        lines += ["", f"### {n}. {_cell(c.title)}", "",
                  f"{_WHAT[c.kind]} at {_cell(c.file)}:{c.line}. {_cell(c.detail)}."]
        if c.explanation:
            lines += ["", _cell(c.explanation)]
    if diff.warnings:
        lines += ["", "Not everything could be compared:", ""] + [f"- {_cell(w)}" for w in diff.warnings]
    build = meta.get("build") or {}
    if build.get("fallback_reason"):
        lines += ["", f"Graph build: full parse ({_cell(build['fallback_reason'])})."]
    return "\n".join(lines)
