"""The agent scan engine: work list -> investigate each item -> dedup -> verify each lead.

It returns the existing `Verdict` contract, so the report, verdicts.json and the findings writer work as for the
other engines. A failure inside one item or one check is an event and, for a check, an ERROR verdict; the rest still
runs. The engine refuses to start on a scan whose overlay is not complete.

The two passes share one model. Before each run the model's prompt cache is dropped (when it has one), and the verifier
gets a new message list holding only the lead: the check is independent in context, not in model.
"""
from __future__ import annotations

import datetime
import os
import re
from dataclasses import replace

from ...contracts import Lead, OnEvent, ProgressEvent, Verdict
from ...graph import overlay_store
from .. import protocol
from .. import tools as agent_tools
from ..tools import ToolContext
from . import investigate as investigate_mod
from . import verify as verify_mod
from . import worklist

SHAPE = "AG"
_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".orion"}
_MAX_FILES = 200_000
_DETAIL_CHARS = 300
_CWE_NUMBER = re.compile(r"^\s*(?:CWE[-\s_]*)?0*(\d+)", re.IGNORECASE)


class EngineRefused(RuntimeError):
    """The scan cannot be worked by this engine as it is. The message says why and what to do."""


def _event(phase: str, event: str, detail: str = "", *, lead: int | None = None, turn: int | None = None) -> ProgressEvent:
    return {"ts": datetime.datetime.now(datetime.timezone.utc).isoformat(), "phase": phase, "shape": SHAPE,
            "lead": lead, "turn": turn, "event": event, "detail": detail}


def check_ready(scan_id: str) -> None:
    """Raise EngineRefused unless the scan's overlay is complete. Needs no model, so call it before loading one."""
    try:
        state = overlay_store.status(scan_id)
    except Exception as exc:  # noqa: BLE001 -- cannot tell -> do not start
        raise EngineRefused(f"cannot read the overlay state of scan {scan_id}: {type(exc).__name__}: {exc}") from None
    if state != overlay_store.COMPLETE:
        raise EngineRefused(f"the agent engine needs the scan's overlay, and the overlay of scan {scan_id} is "
                            f"not complete ({state}); rebuild it with: orion scan <repo> --engine agent")


def repo_files(repo_path: str) -> set[str]:
    """The repo-relative paths of the files in the checkout: a lead has to name one of them."""
    out: set[str] = set()
    root = os.path.realpath(repo_path)
    for folder, folders, names in os.walk(root):
        folders[:] = [d for d in folders if d not in _SKIP_DIRS]
        for name in names:
            out.add(os.path.relpath(os.path.join(folder, name), root).replace(os.sep, "/"))
            if len(out) >= _MAX_FILES:
                return out
    return out


def _cwe(text: str | None) -> str:
    """The number of a CWE however the model wrote it ("CWE-89", "cwe-089: SQL injection", "89"); else the text."""
    found = _CWE_NUMBER.search(text or "")
    return found[1] if found else (text or "").strip().upper()


def _keys(lead: Lead) -> list[tuple]:
    keys: list[tuple] = []
    if lead.file and lead.line is not None:
        keys.append(("place", lead.file, lead.line, _cwe(lead.cwe)))
        if lead.source_uid and lead.sink_uid:
            keys.append(("flow", lead.source_uid, lead.sink_uid, lead.file, lead.line))
    keys.append(("text", lead.shape, (lead.text or "")[:80]))
    return keys


def _first_of_each(leads: list[Lead]) -> list[Lead]:
    seen: set[tuple] = set()        # the keys of the leads that were kept
    kept = []
    for lead in leads:
        keys = _keys(lead)
        if not seen.intersection(keys):
            kept.append(lead)
            seen.update(keys)
    return kept


def dedup(leads: list[Lead]) -> list[Lead]:
    """The first of any leads that share a place (file, line and CWE number), a flow and a place (source_uid,
    sink_uid, file and line, whatever the CWE), or a shape and the first 80 characters of their text; `index` is
    renumbered from 0.

    The flow alone does not make two leads one: every lead of a flow item carries that flow's endpoints, and one
    flow can show two different flaws at two places."""
    return [replace(lead, index=i) for i, lead in enumerate(_first_of_each(leads))]


def signals_from_judge(ctx: ToolContext, leads: list[Lead], max_flows: int, *, complete: bool) -> dict[str, str]:
    """{flow_id: "flagged" | "not_flagged"} from another model's leads on the same top flows. A flow with a lead is
    "flagged". The others are "not_flagged" only when that model's pass was `complete`: a flow it never got to
    judge has no signal. Empty when the flows cannot be listed."""
    if max_flows <= 0:
        return {}
    out = agent_tools.call(ctx, "flows", {"limit": max_flows})
    if "error" in out:
        return {}
    flagged = {(lead.source_uid, lead.sink_uid) for lead in leads if lead.source_uid and lead.sink_uid}
    signals = {}
    for row in out["rows"][:max_flows]:
        if (row.get("source_uid"), row.get("sink_uid")) in flagged:
            signals[row["flow_id"]] = "flagged"
        elif complete:
            signals[row["flow_id"]] = "not_flagged"
    return signals


def _short(text) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= _DETAIL_CHARS else text[:_DETAIL_CHARS] + "…"


def _step_hook(on_event: OnEvent, on_step, phase: str, pass_name: str, item_id: str, *, turn=None, lead=None):
    def hook(step: dict) -> None:
        args = protocol.call_text(step["tool"], step["args"]) if isinstance(step.get("args"), dict) else ""
        failed = f" -> error: {step['error']}" if step.get("error") else ""
        on_event(_event(phase, "query" if step["tool"] == "run_cypher" else "tool",
                        _short(f"{item_id}: {args}{failed}"), turn=turn, lead=lead))
        if on_step is not None:
            on_step({**step, "pass": pass_name, "item": item_id, **({"lead": lead} if lead is not None else {})})
    return hook


def _fresh(model) -> None:
    reset = getattr(model, "reset_cache", None)
    if callable(reset):
        reset()


def run(scan_id: str, repo_path: str, on_event: OnEvent, *, model, db=None, max_flows: int = 50, max_entries: int = 20,
        lm_signals: dict[str, str] | None = None, on_step=None, stop=None) -> list[Verdict]:
    """Work the scan and return one Verdict per lead that survived dedup.

    `model` is an open model (`orion.agent.models.open_model`). `db` is an open GraphDB; None opens one and closes
    it at the end. `stop` is anything with `is_set()`: it is asked before each item and each check, and by the loop
    while it runs; once set, the rest is skipped and the verdicts made so far are returned. `on_step(step)` gets every
    loop step with `pass` ("investigate" or "verify") and `item` added.

    Raises EngineRefused when the overlay is not complete or the work list cannot be built."""
    check_ready(scan_id)
    stopped = (lambda: stop.is_set()) if stop is not None else (lambda: False)
    own_db = db is None
    if own_db:
        from ...graphdb import GraphDB      # the driver connects on the first query
        db = GraphDB()
    try:
        ctx = ToolContext(db=db, scan_id=scan_id, repo_path=repo_path)
        try:
            items = worklist.build(ctx, max_flows=max_flows, max_entries=max_entries, lm_signals=lm_signals)
        except worklist.WorkListError as exc:
            raise EngineRefused(f"the work list of scan {scan_id} could not be built: {exc}") from None
        known_files = repo_files(repo_path)
        return _work(model, ctx, items, known_files, on_event, on_step, stopped)
    finally:
        if own_db:
            db.close()


def _work(model, ctx: ToolContext, items, known_files: set[str], on_event: OnEvent, on_step, stopped) -> list[Verdict]:
    n_flows = sum(i.kind == "flow" for i in items)
    on_event(_event("discover", "start", f"agent scan starting: {n_flows} flows and {len(items) - n_flows} entry points "
                                         f"to investigate (model {getattr(model, 'name', 'unknown')})"))
    if getattr(model, "remote", False):
        on_event(_event("discover", "warn", "the model is not on this machine: code from this repository is sent to it"))

    # ---- pass 1: investigate ----
    found: list[tuple[Lead, str]] = []      # (lead, the id of the item it came from)
    worked = dropped = failed = 0
    halted = False
    for turn, item in enumerate(items, start=1):
        if stopped():
            halted = True
            break
        on_event(_event("discover", "tool", _short(f"{item.id}: investigating {item.title}"), turn=turn))
        try:
            _fresh(model)
            leads, stats = investigate_mod.investigate(
                model, ctx, item, known_files=known_files, should_stop=stopped,
                on_step=_step_hook(on_event, on_step, "discover", "investigate", item.id, turn=turn))
        except Exception as exc:  # noqa: BLE001 -- one item's failure is an event; the others still run
            failed += 1
            on_event(_event("discover", "error", _short(f"{item.id} failed: {type(exc).__name__}: {exc}"), turn=turn))
            continue
        if stats.get("stopped"):
            halted = True
            break
        worked += 1
        if stats.get("error"):
            failed += 1
            on_event(_event("discover", "error", _short(f"{item.id} gave no result: {stats['error']}"), turn=turn))
        if stats.get("dropped"):
            dropped += stats["dropped"]
            why = "; ".join(stats.get("why_dropped") or [])
            on_event(_event("discover", "warn", _short(f"{item.id}: dropped {stats['dropped']} lead(s): {why}"), turn=turn))
        found += [(lead, item.id) for lead in leads]

    kept = _first_of_each([lead for lead, _ in found])
    item_of = {id(lead): item_id for lead, item_id in found}
    leads = [replace(lead, index=i) for i, lead in enumerate(kept)]
    origin = [item_of[id(lead)] for lead in kept]
    for lead, item_id in zip(leads, origin):
        on_event(_event("discover", "lead", _short(f"{item_id}: {lead.text}"), lead=lead.index))
    if halted:
        on_event(_event("discover", "warn", f"stop requested: {len(items) - worked} of {len(items)} items were not "
                                            f"finished, and {len(leads)} lead(s) were not checked"))
    on_event(_event("discover", "done", f"{len(leads)} leads from {worked} of {len(items)} items "
                                        f"({len(found) - len(leads)} duplicates, {dropped} dropped, {failed} items failed)"))
    if halted:
        on_event(_event("verify", "done", "skipped: the scan was stopped"))
        return []

    # ---- pass 2: verify, from a new context each time ----
    on_event(_event("verify", "start", f"checking {len(leads)} leads, each from a new context"))
    verdicts: list[Verdict] = []
    for lead, item_id in zip(leads, origin):
        if stopped():
            on_event(_event("verify", "warn", f"stop requested: {len(leads) - len(verdicts)} lead(s) were not checked"))
            break
        try:
            _fresh(model)
            verdict = verify_mod.verify(
                model, ctx, lead, known_files=known_files, should_stop=stopped,
                on_step=_step_hook(on_event, on_step, "verify", "verify", item_id, lead=lead.index))
        except Exception as exc:  # noqa: BLE001 -- a failed check is an ERROR verdict, never a CONFIRM
            verdict = Verdict(lead, "ERROR", f"the check failed: {type(exc).__name__}: {exc}")
        if verdict.decision == "ERROR":
            on_event(_event("verify", "error", _short(f"lead {lead.index}: {verdict.reason}"), lead=lead.index))
        on_event(_event("verify", "verdict", _short(f"{verdict.decision}: {verdict.reason}"), lead=lead.index))
        verdicts.append(verdict)
    counts = {d: sum(v.decision == d for v in verdicts) for d in ("CONFIRM", "REJECT", "INCONCLUSIVE", "ERROR")}
    on_event(_event("verify", "done", f"{len(verdicts)} verdicts: " + ", ".join(f"{n} {d}" for d, n in counts.items())))
    return verdicts
