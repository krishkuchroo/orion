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
from orion.agent import config as agent_config
from orion.agent.chat import CHAT_BUDGET, REMOTE_NOTICE, finding_context  # noqa: F401 -- re-exported
from orion.agent.config import ModelConfig
from orion.agent.sessions import SAMPLING, ChatSession, list_sessions  # noqa: F401 -- re-exported
from orion.agent.tools import ToolContext

MAX_TOOLS = CHAT_BUDGET.max_steps
ROW_LIMIT = 15                # kept for callers that pass it; each tool now has its own row limit


# ---- the model slot ------------------------------------------------------------------------------

def _default_loader(cfg: ModelConfig):
    from orion.agent import models    # MLX is imported only when a local model is really loaded
    return models.open_model(cfg)


class ModelSlot:
    """The one chat model the server may hold: the local model or a configured endpoint (`orion.agent.config`).
    Loaded on first use, used by one generation at a time, and unloaded (after cancelling any generation in
    flight) when a scan needs the memory. A plain folder path instead of a config means the local model there."""

    def __init__(self, cfg: ModelConfig | str, loader=_default_loader):
        if isinstance(cfg, str):
            cfg = ModelConfig(provider="local", path=cfg, base_url=None, model=None, api_key=None,
                              context_cap=agent_config.DEFAULT_CONTEXT_CAP)
        self.cfg, self._loader = cfg, loader
        self.path = cfg.path if cfg.provider == "local" else None
        self.error: str | None = None           # why the last load failed
        self.load_seconds: float | None = None
        self._lock = threading.Lock()
        self._model = None
        self._cancel = threading.Event()

    @contextlib.contextmanager
    def acquire(self):
        with self._lock:
            if self._model is None:
                self.error = None
                t0 = time.perf_counter()
                try:
                    self._model = self._loader(self.cfg)
                except BaseException as exc:
                    self.error = f"{exc.__class__.__name__}: {exc}"
                    raise
                self.load_seconds = round(time.perf_counter() - t0, 2)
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
                self.load_seconds = None
        finally:
            self._cancel.clear()

    def available(self) -> tuple[bool, str | None]:
        """(whether a question can be asked, why not). Nothing is loaded or contacted to find out."""
        if self.cfg.provider == "local":
            ok = bool(self.path) and os.path.isdir(self.path)
            return ok, None if ok else f"Chat model not found at {self.path}."
        ok = bool(self.cfg.base_url and self.cfg.model)
        return ok, None if ok else "The model endpoint needs ORION_LLM_BASE_URL and ORION_LLM_MODEL."

    def state(self) -> dict:
        """What `GET /api/model` returns. The API key is never part of it."""
        local = self.cfg.provider == "local"
        name = os.path.basename(os.path.normpath(self.path)) if local and self.path else self.cfg.model
        return {"loaded": self._model is not None, "busy": self.busy(), "name": name or "",
                "provider": self.cfg.provider, "remote": agent_config.is_remote(self.cfg),
                "path": self.path, "host": None if local else agent_config.host_of(self.cfg.base_url or "")}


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


def _overlay_questions(overview: dict | None) -> list[str]:
    """Questions the overlay's own counts suggest: only for a count that is really above zero."""
    counts = overview.get("counts") if isinstance(overview, dict) else None
    if not isinstance(counts, dict):
        return []

    def n(key: str) -> int:
        value = counts.get(key, 0)
        return value if isinstance(value, int) and not isinstance(value, bool) else 0

    return [q for key, q in (("n_unguarded", "Which entry points have no guard?"),
                             ("n_routes_unguarded", "Which routes have no guard?")) if n(key) > 0]


def suggestions(findings: list[dict], finding: dict | None, has_graph: bool, overview: dict | None = None) -> list[str]:
    """Starter questions built only from fields the run really has. No graph -> none (chat is off).
    `overview` is the `overview` tool's result for the whole repo, when the scan has an overlay: its counts add
    the guard questions, right after the first question (which stays about the pinned finding, if there is one)."""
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
        return (_overlay_questions(overview) + out)[:4]
    return (out[:1] + [q for q in _overlay_questions(overview) if q not in out] + out[1:])[:4]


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
