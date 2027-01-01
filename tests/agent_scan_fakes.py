"""Shared by the tests of `orion.agent.scan`: a scripted model, a small repo on disk and two work items."""
from __future__ import annotations

import copy
import json

from orion.agent import tools
from orion.agent.scan.worklist import WorkItem
from orion.lm.model import GenResult

FILES = {"routes.js", "app.js"}
INVESTIGATOR_STEP_TEXT = "the investigator read line 41 and thought hard"


class Scripted:
    """Replies in order, the last one for ever; an exception in the script is raised."""
    name, remote, context_cap = "scripted", False, 8000

    def __init__(self, replies):
        self.replies = list(replies)
        self.calls: list[list[dict]] = []

    def generate(self, messages, *, constrain=None, on_token=None, should_stop=None):
        self.calls.append(copy.deepcopy(messages))
        reply = self.replies.pop(0) if len(self.replies) > 1 else self.replies[0]
        if isinstance(reply, Exception):
            raise reply
        return GenResult(reply, 100, 10, 0)


scripted = Scripted


def make_repo(tmp_path) -> tools.ToolContext:
    """A repo of two files, and a context with no database: only read_code works, which is all these tests call."""
    (tmp_path / "routes.js").write_text("".join(f"route line {n}\n" for n in range(1, 61)))
    (tmp_path / "app.js").write_text("".join(f"app line {n}\n" for n in range(1, 21)))
    return tools.ToolContext(db=None, scan_id="s1", repo_path=str(tmp_path))


def final(**keys) -> str:
    return json.dumps({"action": "final", **keys})


def lead_json(file="routes.js", line=42, **more) -> dict:
    return {"file": file, "function": "handler", "line": line, "cwe": "CWE-89", "confidence": "HIGH",
            "claim": "user input reaches the query unescaped", "evidence": f"{file}:{line} builds the query", **more}


READ_ROUTE = '{"action":"read_code","file":"routes.js","start":40,"end":44}'
FLOW = {"flow_id": "F0", "rank": 0, "category": "sql", "source_kind": "tainted", "sanitized": False,
        "guarded": "unknown", "sink_match": "name", "source_uid": "src-uid", "sink_uid": "sink-uid",
        "source": {"file": "app.js", "line": 3}, "sink": {"file": "routes.js", "line": 50, "code": "db.q(x)"},
        "steps": [{"i": 0, "uid": "src-uid", "role": "source", "file": "app.js", "function": "f", "line": 3,
                   "code": "req.body"},
                  {"i": 1, "uid": "sink-uid", "role": "sink", "file": "routes.js", "function": "g", "line": 50,
                   "code": "db.q(x)"}],
        "entry": [], "guards": []}
FLOW_ITEM = WorkItem("flow", "F0", "sql flow app.js:3 -> routes.js:50", FLOW)
ENTRY_ITEM = WorkItem("entry", "E0", "GET /admin",
                      {"kind": "route", "uid": "r1", "function": None, "file": "routes.js", "line": 42,
                       "route": "/admin", "http_method": "GET", "guarded": "false", "guards": []})
