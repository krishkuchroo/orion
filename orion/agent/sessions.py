"""Chat transcripts on disk: one append-only JSONL file per session, at `<run_dir>/chat/<session>.jsonl`.

Line 1 is the session's meta; every other line is one turn. Standard library only, so the command line can use it
without the web extra. `orion.ui.chat` re-exports both names.
"""
from __future__ import annotations

import datetime
import json
import os
import re

# What a session's meta says about sampling when the caller knows no better. Decoding is never constrained in chat.
SAMPLING = {"constrain": False, "max_tokens": None, "context_cap": None, "seed": None,
            "temperature": None, "top_p": None}
_SESSION_ID = re.compile(r"^[A-Za-z0-9_-]{1,40}$")


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


class ChatSession:
    """Append-only JSONL transcript at `<run_dir>/chat/<session>.jsonl`. Line 1 is the session's
    meta (the sampling settings in force); every other line is one turn."""

    def __init__(self, run_dir: str, session_id: str):
        if not isinstance(session_id, str) or not _SESSION_ID.match(session_id):
            raise ValueError("invalid session id")
        self.id = session_id
        self.path = os.path.join(run_dir, "chat", session_id + ".jsonl")

    def _lines(self) -> list[dict]:
        if not os.path.exists(self.path):
            return []
        out = []
        with open(self.path, encoding="utf-8") as f:
            for line in f:
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                if isinstance(row, dict):
                    out.append(row)
        return out

    def meta(self) -> dict:
        lines = self._lines()
        return lines[0]["meta"] if lines and "meta" in lines[0] else {}

    def turns(self) -> list[dict]:
        return [row for row in self._lines() if "meta" not in row]

    def append(self, turn: dict, *, meta: dict | None = None) -> None:
        """Add one turn. `meta` is written only when this creates the file: extra keys for line 1, where a
        "sampling" dict fills in SAMPLING."""
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        new = not os.path.exists(self.path)
        with open(self.path, "a", encoding="utf-8") as f:
            if new:
                extra = dict(meta or {})
                sampling = {**SAMPLING, **(extra.pop("sampling", None) or {})}
                f.write(json.dumps({"meta": {"created": _now(), "sampling": sampling, **extra}}, default=str) + "\n")
            f.write(json.dumps(turn, default=str) + "\n")


def list_sessions(run_dir: str) -> list[dict]:
    d = os.path.join(run_dir, "chat")
    if not os.path.isdir(d):
        return []
    out = []
    for name in sorted(os.listdir(d)):
        if not name.endswith(".jsonl"):
            continue
        try:
            turns = ChatSession(run_dir, name[:-6]).turns()
        except ValueError:
            continue
        first = next((t.get("text") for t in turns if t.get("role") == "user"), None)
        out.append({"id": name[:-6], "turns": len(turns), "first": first})
    return out
