"""Interrogate: a multi-turn chat with a model about one scan, for the server.

The turn itself is `orion.agent.chat.answer`: the shared agent loop with every graph and code tool, the same code
`orion ask` runs. This module keeps what the server adds: the one model it may hold (`ModelSlot`), the starter
questions, and `run_turn`, whose signature, events (start, token, step, answer, notice, error, done) and session
files the frontend reads.
"""
from __future__ import annotations

import contextlib
import os
import threading
import time
from dataclasses import replace

from orion.agent import chat as agent_chat
from orion.agent.chat import CHAT_BUDGET, REMOTE_NOTICE, finding_context  # noqa: F401 -- re-exported
from orion.agent.sessions import SAMPLING, ChatSession, list_sessions  # noqa: F401 -- re-exported
from orion.agent.tools import ToolContext

MAX_TOOLS = CHAT_BUDGET.max_steps
ROW_LIMIT = 15                # kept for callers that pass it; each tool now has its own row limit
MAX_REPLY_TOKENS = 700
CONTEXT_CAP = 8000


# ---- the model slot ------------------------------------------------------------------------------

def _default_loader(path: str):
    from orion.lm import model as lm_model    # MLX is imported only when a model is really loaded
    return lm_model.load(path, constrain=False, max_tokens=MAX_REPLY_TOKENS, context_cap=CONTEXT_CAP, seed=0)


class ModelSlot:
    """The one chat model the server may hold. Loaded on first use, used by one generation at a
    time, and unloaded (after cancelling any generation in flight) when a scan needs the memory."""

    def __init__(self, path: str, loader=_default_loader):
        self.path, self._loader = path, loader
        self._lock = threading.Lock()
        self._model = None
        self._cancel = threading.Event()
        self._state = {"loading": False, "load_seconds": None, "backend": None, "error": None}

    @contextlib.contextmanager
    def acquire(self):
        with self._lock:
            if self._model is None:
                self._state.update(loading=True, error=None)
                t0 = time.perf_counter()
                try:
                    self._model = self._loader(self.path)
                except BaseException as exc:
                    self._state.update(loading=False, error=f"{exc.__class__.__name__}: {exc}")
                    raise
                self._state.update(loading=False, load_seconds=round(time.perf_counter() - t0, 2),
                                   backend=getattr(self._model, "backend", None))
            yield self._model

    def cancelled(self) -> bool:
        return self._cancel.is_set()

    def busy(self) -> bool:
        return self._lock.locked()

    def unload(self) -> None:
        self._cancel.set()              # a generation in flight sees this through its should_stop
        try:
            with self._lock:
                model, self._model = self._model, None
                if model is not None and hasattr(model, "unload"):
                    model.unload()
                self._state.update(load_seconds=None, backend=None)
        finally:
            self._cancel.clear()

    def state(self) -> dict:
        return {"loaded": self._model is not None, "path": self.path,
                "exists": os.path.isdir(self.path), "busy": self.busy(), **self._state}


# ---- starter questions ---------------------------------------------------------------------------

def _why(f: dict) -> str | None:
    idx, decision = f.get("index"), f.get("decision")
    if idx is None:
        return None
    if decision == "CONFIRM":
        return f"Why was lead {idx} confirmed?"
    if decision == "REJECT":
        return f"Why was lead {idx} rejected?"
    if decision == "ERROR":
        return f"What went wrong verifying lead {idx}?"
    return None


def suggestions(findings: list[dict], finding: dict | None, has_graph: bool) -> list[str]:
    """Starter questions built only from fields the run really has. No graph -> none (chat is off)."""
    if not has_graph:
        return []
    out: list[str] = []

    def add(q):
        if q and q not in out:
            out.append(q)

    def about(f: dict):
        add(_why(f))
        if f.get("file") and f.get("line") is not None:
            add(f"How does input reach {f['file']}:{f['line']}?")
            add(f"Is {f['file']}:{f['line']} reachable from an entry point?")
        if f.get("function"):
            add(f"What calls {f['function']}?")

    if finding:
        about(finding)
    else:
        located = next((f for f in findings if f.get("file") and f.get("line") is not None), None)
        if located:
            add(f"How does input reach {located['file']}:{located['line']}?")
        for decision in ("REJECT", "CONFIRM"):
            add(_why(next((f for f in findings if f.get("decision") == decision), {})))
        if located:
            add(f"Is {located['file']}:{located['line']} reachable from an entry point?")
    if not out:
        out = ["Which entry points does this scan have?",
               "Which files contain the most candidate flows?",
               "What sink categories do the candidate flows fall into?"]
    return out[:4]


# ---- the turn ------------------------------------------------------------------------------------

def run_turn(model, db, scan_id: str, repo: str, session: ChatSession, message: str, finding: dict | None,
             emit, should_stop, *, known_files: set[str] | None = None, max_tools: int = MAX_TOOLS,
             row_limit: int = ROW_LIMIT) -> None:
    """Answer one user message. Everything observable goes through `emit(kind, payload)`:
    start, token, step, answer, notice, error, done. Never raises for a model or tool failure.

    `max_tools` is the most tool calls in the turn. `row_limit` is accepted and unused: the tools set their own."""
    ctx = ToolContext(db=db, scan_id=scan_id, repo_path=repo or "")
    agent_chat.answer(model, ctx, session, message, finding, emit, should_stop, known_files=known_files,
                      budget=replace(CHAT_BUDGET, max_steps=max_tools))
