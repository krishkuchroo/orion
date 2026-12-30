"""Interrogate: a multi-turn chat with the local Orion model about one scan.

The model answers through Orion's own tools, not from memory: a reply is either one tool action
(`run_cypher` / `read_code`, the JSON shape the prompter uses) or a prose answer. Every Cypher goes
through `orion.lm.tools.run_cypher` (scope guard + read-only + timeout) and every source read through
`orion.lm.tools.read_code` (repo sandbox). Nothing here imports claude_cli or touches the network.

This is deliberately a separate loop from `orion.lm.prompter`: the prompter's contract is "judge these
flows and end with final leads", driven by constrained decoding; chat ends with free text. The message
shapes for tool results are shared (`orion.lm.format`).
"""
from __future__ import annotations

import contextlib
import datetime
import json
import os
import re
import threading
import time

from orion.lm import format as fmt
from orion.lm import tools
from orion.lm.model import ContextOverflow

from . import findings as findings_mod

MAX_TOOLS = 6
ROW_LIMIT = 15
MAX_REPLY_TOKENS = 700
CONTEXT_CAP = 8000
CONTEXT_MARGIN = 200          # kept free on top of the reply budget when trimming history
MAX_MISSTEPS = 2              # replies that were neither a usable action nor an answer, per turn
SAMPLING = {"constrain": False, "max_tokens": MAX_REPLY_TOKENS, "context_cap": CONTEXT_CAP, "seed": 0,
            "temperature": "model default", "top_p": "model default"}
_PROMPT_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "chat_prompt.txt")
_SESSION_ID = re.compile(r"^[A-Za-z0-9_-]{1,40}$")
_ACTION_START = re.compile(r'\{\s*"action"')
_STREAM_HOLD = re.compile(r'\{\s*"action"|```')
_HOLD_CHARS = 12              # longest marker prefix that may still be arriving
_CITE = re.compile(rf"(?<![\w./@-])((?:[\w@.-]+/)*[\w@-][\w@.-]*\.{findings_mod._EXT}):(\d+)(?:-(\d+))?")
_CHAT_ACTIONS = ("run_cypher", "read_code")


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def system_prompt() -> str:
    with open(_PROMPT_PATH, encoding="utf-8") as f:
        text = f.read()
    # The first line is a note to the prompt's editor, not to the model.
    body = text.split("\n", 1)[1] if text.startswith("DRAFT") else text
    return body.strip() + "\n\nGRAPH SCHEMA\n" + fmt.schema_card_text()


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


# ---- transcript ----------------------------------------------------------------------------------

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

    def append(self, turn: dict) -> None:
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        new = not os.path.exists(self.path)
        with open(self.path, "a", encoding="utf-8") as f:
            if new:
                f.write(json.dumps({"meta": {"created": _now(), "sampling": SAMPLING}}) + "\n")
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


# ---- parsing -------------------------------------------------------------------------------------

def parse_reply(text: str) -> tuple[str, dict | None]:
    """(prose, action). The whole reply may be one action, or prose followed by one action (the base
    model narrates before it acts). Anything else is prose. `final` is recognised so the loop can
    redirect it; unknown or undecodable actions are not actions."""
    text = text or ""
    whole = fmt.parse_action(text.strip())
    if whole is not None:
        return "", whole
    starts = [m.start() for m in _ACTION_START.finditer(text)]
    for i in reversed(starts):
        try:
            obj, _ = json.JSONDecoder().raw_decode(text[i:])
        except ValueError:
            continue
        if isinstance(obj, dict) and obj.get("action") in (*_CHAT_ACTIONS, "final"):
            prose = re.sub(r"```[a-zA-Z0-9_-]*\s*$", "", text[:i]).strip()
            return prose, obj
    return text.strip(), None


def find_citations(text: str, known_files: set[str] | None, seen_text: str) -> list[dict]:
    """`file:line` mentions in an answer. `file` is the scan's path when the mention resolves to
    one (else None: not linkable). `grounded` says the file's name and that line number both
    appeared in what the model was shown -- a citation that did not is marked, not hidden."""
    out, seen = [], set()
    for m in _CITE.finditer(text or ""):
        raw = m.group(0)
        if raw in seen:
            continue
        seen.add(raw)
        mention, line = m.group(1), int(m.group(2))
        file = findings_mod._resolve(mention, known_files) if known_files else None
        base = os.path.basename(file or mention)
        grounded = base in seen_text and re.search(rf"(?<!\d){line}(?!\d)", seen_text) is not None
        out.append({"raw": raw, "file": file, "line": line, "grounded": bool(grounded)})
    # A file named without a line ("all four are in pkg/a.go") still opens the file -- but only when it
    # resolves to a file of the scan; an unknown bare name is just prose.
    for m in findings_mod._FILE.finditer(text or ""):
        mention = m.group(1)
        if mention in seen or (text[m.end():m.end() + 1] == ":" and text[m.end() + 1:m.end() + 2].isdigit()):
            continue
        file = findings_mod._resolve(mention, known_files) if known_files else None
        if file is None:
            continue
        seen.add(mention)
        out.append({"raw": mention, "file": file, "line": None, "grounded": os.path.basename(file) in seen_text})
    return out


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


# ---- the loop ------------------------------------------------------------------------------------

def _clip(text, n: int) -> str:
    text = str(text or "").strip()
    return text if len(text) <= n else text[:n - 1] + "…"


def finding_context(f: dict) -> str:
    head = f"FINDING IN FOCUS (lead {f.get('index')}, verdict {f.get('decision')}"
    if f.get("cwe"):
        head += f", {f['cwe']}"
    lines = [head + ")", f"Claim: {_clip(f.get('claim'), 900)}"]
    reason = str(f.get("reason") or "")
    if reason.startswith("unverified (engine="):
        lines.append("No verifier ran for this lead.")
    elif reason:
        lines.append(f"Verifier's reason: {_clip(reason, 900)}")
    if f.get("file"):
        lines.append("Location: " + str(f["file"]) + (f":{f['line']}" if f.get("line") is not None else ""))
    path = [n for n in (f.get("path") or []) if isinstance(n, dict)]
    if path:
        lines.append("Path:")
        for i, n in enumerate(path):
            role = n.get("role") or ("source" if i == 0 else "sink" if i == len(path) - 1 else "step")
            code = " ".join(str(n.get("code") or "").split())
            lines.append(f"  [{role}] {n.get('file')}:{n.get('line')} in {n.get('function')}: {_clip(code, 160)}")
    return "\n".join(lines)


class _ProseStream:
    """Forwards a reply's text as it grows, but never the tool action: once a `{"action"` or a code
    fence starts, the rest is withheld (the UI shows it as a step instead). A few characters are held
    back while streaming so a marker split across tokens is not half-shown."""

    def __init__(self, emit):
        self.emit, self.text, self.sent, self.blocked = emit, "", 0, False

    def feed(self, piece: str) -> None:
        self.text += piece
        if self.blocked:
            return
        m = _STREAM_HOLD.search(self.text, max(self.sent - _HOLD_CHARS, 0))
        if m:
            self.blocked = True
            self._send(m.start())
        else:
            self._send(len(self.text) - _HOLD_CHARS)

    def finish(self) -> None:
        if not self.blocked:
            self._send(len(self.text))

    def _send(self, upto: int) -> None:
        if upto > self.sent:
            self.emit("token", {"text": self.text[self.sent:upto]})
            self.sent = upto


def _history(session: ChatSession) -> list[dict]:
    """Earlier exchanges as plain question / answer turns (their tool traffic stays in the transcript)."""
    out = []
    for t in session.turns():
        text = str(t.get("text") or "").strip()
        if text and t.get("role") in ("user", "assistant"):
            out.append({"role": t["role"], "content": text})
    return out


def _fit(model, messages: list[dict], n_history: int, emit, notified: list) -> int:
    """Drop the oldest earlier exchanges until the prompt leaves room for a reply. Returns how many
    history messages remain. Only possible when the wrapper can count tokens."""
    count = getattr(model, "prompt_tokens", None)
    if count is None:
        return n_history
    budget = int(getattr(model, "context_cap", CONTEXT_CAP)) - MAX_REPLY_TOKENS - CONTEXT_MARGIN
    while n_history > 0 and len(count(messages)) > budget:
        drop = 2 if n_history >= 2 else 1
        del messages[1:1 + drop]
        n_history -= drop
        if not notified:
            notified.append(True)
            emit("notice", {"text": "Earlier messages were left out of the model's context to make room "
                                    "(they are still in this transcript)."})
    return n_history


def run_turn(model, db, scan_id: str, repo: str, session: ChatSession, message: str, finding: dict | None,
             emit, should_stop, *, known_files: set[str] | None = None, max_tools: int = MAX_TOOLS,
             row_limit: int = ROW_LIMIT) -> None:
    """Answer one user message. Everything observable goes through `emit(kind, payload)`:
    start, token, step, answer, notice, error, done. Never raises for a model or tool failure."""
    t_turn = time.perf_counter()
    history = _history(session)
    context = finding_context(finding) if finding else ""
    user_text = (context + "\n\n" if context else "") + message
    messages = [{"role": "system", "content": system_prompt()}, *history, {"role": "user", "content": user_text}]
    session.append({"role": "user", "text": message, "finding": finding.get("n") if finding else None, "ts": _now()})
    emit("start", {"session": session.id})

    seen_text = user_text + "\n" + json.dumps(session.turns(), default=str)
    steps: list[dict] = []
    n_history, notified = len(history), []
    tools_used = missteps = 0
    forced = False
    answer = error = None
    stopped = False

    def finish():
        citations = find_citations(answer or "", known_files, seen_text) if answer else []
        session.append({"role": "assistant", "text": answer or "", "steps": steps, "citations": citations,
                        "stopped": stopped, "error": error, "wall_s": round(time.perf_counter() - t_turn, 2),
                        "ts": _now()})
        if answer:
            emit("answer", {"text": answer, "citations": citations})
        if error:
            emit("error", {"text": error})
        emit("done", {"wall_s": round(time.perf_counter() - t_turn, 2), "stopped": stopped})

    while True:
        if should_stop():
            stopped = True
            break
        if tools_used >= max_tools and not forced:
            forced = True
            messages.append({"role": "user", "content": "Tool budget reached. Answer now in plain English, "
                                                        "using only what the results above showed."})
        n_history = _fit(model, messages, n_history, emit, notified)
        stream = _ProseStream(emit)
        t0 = time.perf_counter()
        try:
            res = model.generate(messages, constrain=False, on_token=stream.feed, should_stop=should_stop)
        except ContextOverflow as exc:
            error = f"The conversation no longer fits the model's context ({exc}). Start a new chat."
            break
        except Exception as exc:  # noqa: BLE001 -- a model failure is shown, never a crashed stream
            error = f"The model failed: {exc.__class__.__name__}: {exc}"
            break
        wall = round(time.perf_counter() - t0, 2)
        if should_stop():
            stopped = True
            break
        messages.append({"role": "assistant", "content": res.text})
        prose, action = parse_reply(res.text)

        if action is None:
            stream.finish()
            if prose:
                answer = prose
            else:
                error = "The model returned an empty reply."
            break

        usable = action.get("action") in _CHAT_ACTIONS and not forced
        if not usable:
            missteps += 1
            if missteps > MAX_MISSTEPS or (forced and missteps > 1):
                error = "The model did not answer in plain language (it kept asking for tools). Try rephrasing."
                break
            messages.append({"role": "user", "content": "Do not reply with JSON now. Answer the question in "
                                                        "plain English, using what you have already seen."})
            continue

        tools_used += 1
        step = {"n": len(steps) + 1, "kind": action["action"], "caption": prose, "query": None, "file": None,
                "start": None, "end": None, "lines": None, "rows": None, "row_count": None, "truncated": False,
                "error": None, "wall_s": wall, "prompt_tokens": res.prompt_tokens,
                "completion_tokens": res.completion_tokens, "cached_tokens": res.cached_tokens}
        t_tool = time.perf_counter()
        if action["action"] == "run_cypher":
            query = action.get("query")
            step["query"] = query if isinstance(query, str) else json.dumps(query)
            if not isinstance(query, str) or not query.strip():
                result = {"error": 'run_cypher needs a non-empty string field "query".'}
            else:
                result = tools.run_cypher(db, scan_id, query, limit=row_limit)
            if "error" not in result:
                step.update(rows=result.get("rows"), row_count=result.get("row_count"),
                            truncated=bool(result.get("truncated")))
        else:
            step.update(file=action.get("file"), start=action.get("start"), end=action.get("end"))
            result = tools.read_code(repo, action.get("file"), action.get("start"), action.get("end"))
            if "error" not in result:
                step.update(lines=result.get("lines"), start=result.get("start"), end=result.get("end"))
        step["error"] = result.get("error")
        step["tool_s"] = round(time.perf_counter() - t_tool, 2)
        steps.append(step)
        emit("step", step)
        reply = fmt.tool_result_message(action, result)
        seen_text += "\n" + reply["content"]
        messages.append(reply)

    finish()
