"""The server's chat turn (orion/ui/chat.py), which runs the shared agent loop: a scripted model, a stub graph and a
temp repo -- no MLX, no Neo4j. A turn ends on a {"action": "final"} reply; prose alone never ends one."""
import dataclasses
import io
import json
import threading

import pytest

from orion.agent.config import ModelConfig
from orion.lm.model import ContextOverflow, GenResult
from orion.ui import chat

SCOPED = 'MATCH (c:CpgCall {scan_id:$scan_id}) WHERE c.name = "dial" RETURN c.file_path AS file, c.line AS line'
ACTION = json.dumps({"action": "run_cypher", "query": SCOPED})


def final(text):
    return json.dumps({"action": "final", "answer": text})


class FakeModel:
    """Replies from a script; streams each reply to on_token in 3-character pieces."""
    context_cap = 8000
    backend = "fake"

    def __init__(self, replies, tokens_per_message=10):
        self.replies, self.calls, self.tpm = list(replies), [], tokens_per_message

    def prompt_tokens(self, messages):
        return [0] * (self.tpm * len(messages))

    def reset_cache(self):
        pass

    def generate(self, messages, *, constrain=None, on_token=None, should_stop=None):
        self.calls.append([dict(m) for m in messages])
        assert constrain is False
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        out = ""
        for i in range(0, len(reply), 3):
            if should_stop is not None and should_stop():
                break
            out += reply[i:i + 3]
            if on_token is not None:
                on_token(reply[i:i + 3])
        return GenResult(text=out, prompt_tokens=100, completion_tokens=len(out), cached_tokens=0, spliced=False)


class FakeDB:
    def __init__(self, rows=None):
        self.rows = rows if rows is not None else [{"file": "pkg/s.go", "line": 9}]
        self.queries = []

    def run_cypher(self, scan_id, query, limit=50, **kw):
        if query.startswith("EXPLAIN "):
            return {"rows": [], "row_count": 0, "query_type": "r"}
        self.queries.append(query)
        return {"rows": self.rows[:limit], "row_count": len(self.rows[:limit])}


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "repo"
    (r / "pkg").mkdir(parents=True)
    (r / "pkg" / "s.go").write_text("".join(f"line {i}\n" for i in range(1, 30)))
    return str(r)


def _run(model, repo, tmp_path, message="who calls dial?", db=None, finding=None, stop=None, session=None, **kw):
    events = []
    session = session or chat.ChatSession(str(tmp_path / "run"), "s1")
    chat.run_turn(model, db or FakeDB(), "scan", repo, session, message, finding,
                  lambda kind, payload: events.append((kind, payload)), stop or (lambda: False),
                  known_files={"pkg/s.go"}, **kw)
    return events, session


def _kinds(events):
    return [k for k, _ in events if k != "token"]


# ---- the loop -----------------------------------------------------------------------------------

def test_turn_runs_tool_then_answers(repo, tmp_path):
    model = FakeModel(["Let me check.\n" + ACTION, final("dial is called at pkg/s.go:9.")])
    db = FakeDB()
    events, _ = _run(model, repo, tmp_path, db=db)
    assert _kinds(events) == ["start", "step", "answer", "done"]
    step = dict(events)["step"]
    assert step["kind"] == "run_cypher" and step["query"] == SCOPED and step["row_count"] == 1
    assert step["rows"] == [{"file": "pkg/s.go", "line": 9}] and step["caption"] == "Let me check."
    assert step["error"] is None and step["prompt_tokens"] == 100 and step["wall_s"] >= 0
    assert db.queries == [SCOPED]
    answer = dict(events)["answer"]
    assert answer["text"] == "dial is called at pkg/s.go:9."
    # the rows of a model's own query never ground a citation (a query can return any literal)
    assert answer["citations"] == [{"file": "pkg/s.go", "line": 9, "grounded": False}]
    # the tool result went back to the model as a RESULT turn
    assert model.calls[1][-1]["role"] == "user" and model.calls[1][-1]["content"].startswith("RESULT: run_cypher")


def test_streamed_tokens_are_the_answer_only(repo, tmp_path):
    model = FakeModel(["Let me check.\n" + ACTION, final("Answer text here.")])
    events, _ = _run(model, repo, tmp_path)
    streamed = "".join(p["text"] for k, p in events if k == "token")
    assert streamed == "Answer text here."


def test_system_prompt_carries_the_tools_and_the_schema(repo, tmp_path):
    model = FakeModel([ACTION, final("ok.")])
    _run(model, repo, tmp_path)
    system = model.calls[0][0]
    assert system["role"] == "system" and "GRAPH, FOR run_cypher" in system["content"] and "CpgCall" in system["content"]
    assert "$scan_id" in system["content"] and "- callers(" in system["content"]


def test_scope_guard_error_goes_back_to_model(repo, tmp_path):
    unscoped = json.dumps({"action": "run_cypher", "query": "MATCH (c:CpgCall) RETURN c.name"})
    model = FakeModel([unscoped, ACTION, final("done at pkg/s.go:9.")])
    db = FakeDB()
    events, _ = _run(model, repo, tmp_path, db=db)
    steps = [p for k, p in events if k == "step"]
    assert "scan_id" in steps[0]["error"] and steps[0]["row_count"] is None and steps[1]["error"] is None
    assert db.queries == [SCOPED]                       # the unscoped query never reached the graph
    assert model.calls[1][-1]["content"].startswith("ERROR: run_cypher")


def test_write_query_is_refused(repo, tmp_path):
    bad = json.dumps({"action": "run_cypher", "query": "MATCH (c:CpgCall {scan_id:$scan_id}) DELETE c"})
    db = FakeDB()
    events, _ = _run(FakeModel([bad, final("could not."), final("could not.")]), repo, tmp_path, db=db)
    assert "read-only" in dict(events)["step"]["error"] and db.queries == []


def test_read_code_step_and_sandbox(repo, tmp_path):
    ok = json.dumps({"action": "read_code", "file": "pkg/s.go", "start": 3, "end": 4})
    escape = json.dumps({"action": "read_code", "file": "../../etc/passwd", "start": 1, "end": 2})
    events, _ = _run(FakeModel([ok, escape, final("fine.")]), repo, tmp_path)
    steps = [p for k, p in events if k == "step"]
    assert steps[0]["kind"] == "read_code" and steps[0]["lines"] == "line 3\nline 4" and (steps[0]["start"], steps[0]["end"]) == (3, 4)
    assert "escapes the repo" in steps[1]["error"] and steps[1]["lines"] is None


def test_tool_budget_forces_answer(repo, tmp_path):
    model = FakeModel([ACTION] * 2 + [final("final answer.")])
    events, _ = _run(model, repo, tmp_path, max_tools=2)
    assert _kinds(events) == ["start", "step", "step", "answer", "done"]
    assert "tool budget is used up" in model.calls[2][-1]["content"]
    assert dict(events)["answer"]["text"] == "final answer."


def test_action_after_budget_is_reported_not_run(repo, tmp_path):
    db = FakeDB()
    events, _ = _run(FakeModel([ACTION, ACTION, ACTION]), repo, tmp_path, db=db, max_tools=1)
    assert len(db.queries) == 1 and _kinds(events)[-2:] == ["error", "done"]
    assert "did not answer" in dict(events)["error"]["text"]


def test_prose_is_sent_back_and_the_final_is_the_answer(repo, tmp_path):
    model = FakeModel(["No flow is vulnerable.", ACTION, final("No flow is vulnerable.")])
    events, _ = _run(model, repo, tmp_path)
    assert dict(events)["answer"]["text"] == "No flow is vulnerable."
    assert model.calls[1][-1]["content"].startswith("ERROR:") and '"action":"final"' in model.calls[1][-1]["content"]


def test_a_ready_made_tool_is_a_step_of_its_own_kind(repo, tmp_path):
    model = FakeModel(['{"action":"callers","function":"x"}', ACTION, final("done.")])
    events, _ = _run(model, repo, tmp_path)
    steps = [p for k, p in events if k == "step"]
    assert steps[0]["kind"] == "callers" and steps[0]["tool"] == "callers" and steps[0]["args"] == {"function": "x"}
    assert steps[1]["kind"] == "run_cypher"


def test_disconnect_stops_before_the_next_step(repo, tmp_path):
    events = []
    session = chat.ChatSession(str(tmp_path / "run"), "s1")
    model = FakeModel([ACTION, ACTION, final("never.")])
    chat.run_turn(model, FakeDB(), "scan", repo, session, "q", None, lambda kind, payload: events.append((kind, payload)),
                  lambda: any(k == "step" for k, _ in events), known_files=set())
    assert [k for k, _ in events] == ["start", "step", "done"] and dict(events)["done"]["stopped"] is True
    turn = session.turns()[-1]
    assert turn["stopped"] is True and len(turn["steps"]) == 1 and len(model.calls) == 1


def test_stop_requested_ends_turn_and_emits_done(repo, tmp_path):
    flag = threading.Event()
    model = FakeModel([final("A long answer that keeps going and going.")])
    events = []
    session = chat.ChatSession(str(tmp_path / "run"), "s1")

    def emit(kind, payload):
        events.append((kind, payload))
        if kind == "token":
            flag.set()
    chat.run_turn(model, FakeDB(), "scan", repo, session, "q", None, emit, flag.is_set, known_files=set())
    assert _kinds(events) == ["start", "done"] and dict(events)["done"]["stopped"] is True
    assert session.turns()[-1]["stopped"] is True


def test_overflow_emits_error(repo, tmp_path):
    events, _ = _run(FakeModel([ContextOverflow(9000, 8000)]), repo, tmp_path)
    assert _kinds(events) == ["start", "error", "done"] and "context" in dict(events)["error"]["text"].lower()


def test_model_crash_emits_error_and_done(repo, tmp_path):
    events, _ = _run(FakeModel([RuntimeError("metal died")]), repo, tmp_path)
    assert _kinds(events) == ["start", "error", "done"] and "metal died" in dict(events)["error"]["text"]


def test_old_history_is_dropped_with_a_notice_when_context_is_tight(repo, tmp_path):
    session = chat.ChatSession(str(tmp_path / "run"), "s1")
    for i in range(6):
        session.append({"role": "user", "text": f"question {i}"})
        session.append({"role": "assistant", "text": f"answer {i}"})
    model = FakeModel([ACTION, final("short.")], tokens_per_message=700)       # 14 messages * 700 > 8000 - reply budget
    events, _ = _run(model, repo, tmp_path, session=session)
    assert "notice" in _kinds(events)
    sent = model.calls[0]
    assert sent[0]["role"] == "system" and sent[-1]["content"].endswith("who calls dial?")
    assert not any("question 0" in m["content"] for m in sent) and len(sent) < 14


def test_finding_context_is_in_the_user_turn(repo, tmp_path):
    finding = {"n": 3, "index": 2, "decision": "REJECT", "claim": "regex DoS in library", "reason": "anchored regex",
               "file": "pkg/s.go", "line": 9, "cwe": None,
               "path": [{"file": "pkg/s.go", "line": 3, "function": "f", "code": "src()", "role": "source"},
                        {"file": "pkg/s.go", "line": 9, "function": "g", "code": "sink()", "role": "sink"}]}
    model = FakeModel([ACTION, final("It was rejected because the regex is anchored (pkg/s.go:9).")])
    events, session = _run(model, repo, tmp_path, message="why rejected?", finding=finding)
    user = model.calls[0][-1]["content"]
    assert "lead 2" in user and "REJECT" in user and "anchored regex" in user and "[sink] pkg/s.go:9" in user
    assert user.endswith("why rejected?")
    # the finding is an earlier claim, not a tool result: it grounds nothing
    assert dict(events)["answer"]["citations"] == [{"file": "pkg/s.go", "line": 9, "grounded": False}]
    assert session.turns()[0]["finding"] == 3


# ---- history ------------------------------------------------------------------------------------

def test_history_persisted_and_reloaded(repo, tmp_path):
    model = FakeModel([ACTION, final("first answer at pkg/s.go:9."), final("second answer.")])
    _, session = _run(model, repo, tmp_path, message="first?")
    _run(model, repo, tmp_path, message="second?", session=chat.ChatSession(str(tmp_path / "run"), "s1"))
    turns = chat.ChatSession(str(tmp_path / "run"), "s1").turns()
    assert [(t["role"], t["text"]) for t in turns] == [
        ("user", "first?"), ("assistant", "first answer at pkg/s.go:9."), ("user", "second?"), ("assistant", "second answer.")]
    assert turns[1]["steps"][0]["query"] == SCOPED and turns[1]["citations"][0]["file"] == "pkg/s.go"
    # the second turn's prompt carried the first exchange, without its tool traffic
    sent = model.calls[2]
    assert [m["content"] for m in sent[1:3]] == ["first?", "first answer at pkg/s.go:9."]
    assert chat.ChatSession(str(tmp_path / "run"), "s1").meta()["sampling"]["constrain"] is False


def test_sessions_listing(tmp_path, repo):
    _run(FakeModel([ACTION, final("a.")]), repo, tmp_path, message="hello there")
    rows = chat.list_sessions(str(tmp_path / "run"))
    assert rows == [{"id": "s1", "turns": 2, "first": "hello there"}]
    assert chat.list_sessions(str(tmp_path / "none")) == []


@pytest.mark.parametrize("bad", ["../x", "a/b", "", "a" * 41, "x.jsonl", "a b"])
def test_session_id_rejects_path(tmp_path, bad):
    with pytest.raises(ValueError):
        chat.ChatSession(str(tmp_path), bad)


# ---- suggestions --------------------------------------------------------------------------------

FINDINGS = [
    {"n": 1, "index": 4, "decision": "CONFIRM", "file": "pkg/a.go", "line": 300, "function": None},
    {"n": 2, "index": 0, "decision": "REJECT", "file": None, "line": None, "function": None},
]


def test_suggestions_use_real_fields_only():
    general = chat.suggestions(FINDINGS, None, True)
    assert "How does input reach pkg/a.go:300?" in general and "Why was lead 0 rejected?" in general
    assert len(general) <= 4 and all("None" not in s for s in general)
    pinned = chat.suggestions(FINDINGS, FINDINGS[1], True)
    assert pinned[0] == "Why was lead 0 rejected?" and all("None" not in s and ":None" not in s for s in pinned)
    lm = chat.suggestions([], {"n": 1, "index": 0, "decision": "INCONCLUSIVE", "file": "a.py", "line": 3,
                               "function": "views.login"}, True)
    assert "What calls views.login?" in lm and "Is a.py:3 reachable from an entry point?" in lm


def test_suggestions_without_findings_or_graph():
    assert chat.suggestions([], None, False) == []
    generic = chat.suggestions([], None, True)
    assert generic and all("lead" not in s for s in generic)


def test_suggestions_use_the_overlay_counts():
    unguarded = {"counts": {"n_unguarded": 2, "n_routes_unguarded": 0}}
    routes = {"counts": {"n_unguarded": 0, "n_routes_unguarded": 3}}
    assert "Which entry points have no guard?" in chat.suggestions(FINDINGS, None, True, unguarded)
    assert "Which routes have no guard?" not in chat.suggestions(FINDINGS, None, True, unguarded)
    got = chat.suggestions(FINDINGS, None, True, routes)
    assert "Which routes have no guard?" in got and "Which entry points have no guard?" not in got and len(got) <= 4
    assert chat.suggestions([], None, True, routes)[0] == "Which routes have no guard?"
    # a pinned finding still comes first
    pinned = chat.suggestions(FINDINGS, FINDINGS[1], True, unguarded)
    assert pinned[0] == "Why was lead 0 rejected?" and "Which entry points have no guard?" in pinned
    # nothing to go by: exactly what it was
    for overview in (None, {}, {"counts": {}}, {"counts": {"n_unguarded": 0}}, {"counts": {"n_unguarded": None}}):
        for args in ((FINDINGS, None, True), (FINDINGS, FINDINGS[0], True), ([], None, True), ([], None, False)):
            assert chat.suggestions(*args, overview) == chat.suggestions(*args)
    assert chat.suggestions(FINDINGS, None, False, unguarded) == []


# ---- the model slot -----------------------------------------------------------------------------

def test_model_slot_loads_once_and_unloads():
    loads, unloaded = [], []

    class M:
        backend = "fake"

        def unload(self):
            unloaded.append(1)

    slot = chat.ModelSlot("/m/base", loader=lambda cfg: loads.append(cfg.path) or M())
    assert slot.state()["loaded"] is False and slot.state()["path"] == "/m/base"
    with slot.acquire() as a:
        pass
    with slot.acquire() as b:
        assert a is b
    assert loads == ["/m/base"] and slot.state()["loaded"] is True and slot.load_seconds >= 0
    slot.unload()
    assert unloaded == [1] and slot.state()["loaded"] is False


def test_model_slot_unload_cancels_a_running_generation():
    slot = chat.ModelSlot("/m", loader=lambda path: object())
    entered, release = threading.Event(), threading.Event()

    def worker():
        with slot.acquire():
            entered.set()
            while not slot.cancelled():
                release.wait(0.01)
    t = threading.Thread(target=worker)
    t.start()
    entered.wait(2)
    slot.unload()                      # blocks until the worker lets go; must not deadlock
    t.join(2)
    assert not t.is_alive() and slot.state()["loaded"] is False and slot.cancelled() is False


def test_model_slot_load_failure_is_reported():
    def boom(path):
        raise FileNotFoundError("no weights")
    slot = chat.ModelSlot("/m", loader=boom)
    with pytest.raises(FileNotFoundError):
        with slot.acquire():
            pass
    assert slot.state()["loaded"] is False and "no weights" in slot.error


LOCAL_CFG = ModelConfig(provider="local", path="/m/qwen-4bit", base_url=None, model=None, api_key=None, context_cap=8000)
REMOTE_CFG = ModelConfig(provider="openai", path=None, base_url="https://api.example.com/v1", model="big-model",
                         api_key="sk-secret", context_cap=8000)


def test_slot_state_shape():
    state = chat.ModelSlot(LOCAL_CFG, loader=lambda cfg: object()).state()
    assert set(state) == {"loaded", "busy", "name", "provider", "remote", "path", "host"}
    assert state == {"loaded": False, "busy": False, "name": "qwen-4bit", "provider": "local", "remote": False,
                     "path": "/m/qwen-4bit", "host": None}


def test_slot_state_for_an_endpoint_never_has_the_key():
    slot = chat.ModelSlot(REMOTE_CFG, loader=lambda cfg: object())
    assert slot.state() == {"loaded": False, "busy": False, "name": "big-model", "provider": "openai", "remote": True,
                            "path": None, "host": "api.example.com"}
    assert "sk-secret" not in json.dumps(slot.state()) and slot.available() == (True, None)
    local = dataclasses.replace(REMOTE_CFG, base_url="http://localhost:8080/v1")
    assert chat.ModelSlot(local).state()["remote"] is False
    missing = chat.ModelSlot(dataclasses.replace(REMOTE_CFG, model=None)).available()
    assert missing[0] is False and "ORION_LLM_MODEL" in missing[1]


def test_slot_availability_of_a_local_model(tmp_path):
    assert chat.ModelSlot(str(tmp_path)).available() == (True, None)
    ok, why = chat.ModelSlot(str(tmp_path / "none")).available()
    assert ok is False and "not found" in why


# ---- a remote model -----------------------------------------------------------------------------

class RemoteModel(FakeModel):
    name, remote, base_url = "big-model", True, "https://api.example.com/v1"


def test_remote_model_emits_the_notice_once_per_session(repo, tmp_path):
    model = RemoteModel([ACTION, final("one."), final("two.")])
    first, session = _run(model, repo, tmp_path)
    second, _ = _run(model, repo, tmp_path, session=session, message="and again?")
    notices = [p["text"] for k, p in first + second if k == "notice"]
    assert notices == [chat.REMOTE_NOTICE.format(name="big-model", host="api.example.com")]
    assert notices[0] == "Using the remote model big-model at api.example.com. Code from this repo is sent to it."


def test_a_dropped_stream_raises_and_chat_reports_one_error(repo, tmp_path):
    """The endpoint goes away in the middle of the answer: one error event, then done, and a valid session file."""
    from orion.agent import models

    def opener(request, timeout=None):
        return io.BytesIO(b'data: {"choices":[{"delta":{"content":"{\\"action\\":\\"final\\",\\"answer\\":\\"It is"}}]}\n\n')

    model = models.OpenAICompatModel("https://api.example.com/v1", "big-model", opener=opener)
    events, session = _run(model, repo, tmp_path)
    assert [k for k, _ in events if k not in ("token", "notice")] == ["start", "error", "done"]
    assert sum(k == "error" for k, _ in events) == 1 and "closed the stream early" in dict(events)["error"]["text"]
    assert "".join(p["text"] for k, p in events if k == "token") == "It is"
    with open(session.path, encoding="utf-8") as f:
        rows = [json.loads(line) for line in f]
    assert [r.get("role") for r in rows] == [None, "user", "assistant"] and rows[2]["text"] == "" and rows[2]["error"]
