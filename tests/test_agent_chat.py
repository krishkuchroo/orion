"""The chat runner (orion/agent/chat.py): a scripted model and a fake graph. No MLX, no Neo4j, no network."""
from __future__ import annotations

import json

from orion.agent import chat, sessions, tools
from orion.lm.model import GenResult

HAS_OVERLAY = [{"overlay": "complete", "repos": 1}]
LOGIN = {"function": "app/auth.js::login", "name": "login", "file": "app/auth.js", "line": 12, "line_end": 20,
         "is_entry": False}
FIND = '{"action":"find_function","name":"login"}'
CYPHER = "MATCH (c:CpgCall {scan_id:$scan_id}) RETURN c.file_path AS file, c.line AS line"


def final(text: str) -> str:
    return json.dumps({"action": "final", "answer": text})


class Scripted:
    """Replies from a script, streamed in 3-character pieces. An exception in the script is raised."""
    context_cap = 8000
    name = "fake"
    remote = False

    def __init__(self, replies, tokens_per_message=10):
        self.replies, self.calls, self.tpm = list(replies), [], tokens_per_message

    def prompt_tokens(self, messages):
        return [0] * (self.tpm * len(messages))

    def generate(self, messages, *, constrain=None, on_token=None, should_stop=None):
        self.calls.append([dict(m) for m in messages])
        assert constrain is False
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        for i in range(0, len(reply), 3):
            if on_token is not None:
                on_token(reply[i:i + 3])
        return GenResult(text=reply, prompt_tokens=100, completion_tokens=len(reply), cached_tokens=-1, spliced=False)


class FakeDb:
    """Answers a query with the rows of the first script entry whose text is in it."""

    def __init__(self, *script, overlay=HAS_OVERLAY):
        self.queries, self.script = [], [("OrionScan", overlay), *script]

    def run_cypher(self, scan_id, query, limit=50, **_):
        if query.startswith("EXPLAIN "):
            return {"rows": [], "row_count": 0, "query_type": "r"}
        self.queries.append(query)
        rows = next((rows for text, rows in self.script if text in query), [])
        return {"rows": [dict(r) for r in rows[:limit]], "row_count": min(len(rows), limit),
                "truncated": len(rows) > limit, "query_type": "r"}


def ctx(db=None, repo=""):
    return tools.ToolContext(db=db or FakeDb(("is_entry", [LOGIN])), scan_id="s1", repo_path=repo,
                             search=lambda text, scan_id, k=5: [])


def run(model, tmp_path, *, context=None, message="where is login?", session=None, finding=None, stop=None, **kw):
    events = []
    session = session or sessions.ChatSession(str(tmp_path / "run"), "s1")
    chat.answer(model, context or ctx(), session, message, finding, lambda kind, payload: events.append((kind, payload)),
                stop or (lambda: False), **kw)
    return events, session


def kinds(events):
    return [k for k, _ in events if k != "token"]


def streamed(events):
    return "".join(p["text"] for k, p in events if k == "token")


# ─────────────────────────────── a turn ───────────────────────────────
def test_answer_uses_a_tool_and_cites_it(tmp_path):
    events, session = run(Scripted([FIND, final("It is defined in app/auth.js:12.")]), tmp_path)
    assert kinds(events) == ["start", "step", "answer", "done"]
    ans = dict(events)["answer"]
    assert ans["text"] == "It is defined in app/auth.js:12."
    assert ans["citations"] == [{"file": "app/auth.js", "line": 12, "grounded": True}]
    turn = session.turns()[-1]
    assert set(turn) >= {"role", "text", "steps", "citations", "stopped", "error", "wall_s", "ts", "model"}
    assert turn["model"] == {"name": "fake", "remote": False} and turn["steps"][0]["kind"] == "find_function"
    assert turn["steps"][0]["cached_tokens"] is None            # -1 (not reported) is never stored as a count
    assert session.meta()["sampling"]["constrain"] is False and session.meta()["model"]["name"] == "fake"


def test_a_place_no_tool_showed_is_marked_ungrounded(tmp_path):
    events, _ = run(Scripted([FIND, final("See app/auth.js:12 and app/other.js:99.")]), tmp_path,
                    message="is app/other.js:99 safe?")
    assert dict(events)["answer"]["citations"] == [{"file": "app/auth.js", "line": 12, "grounded": True},
                                                   {"file": "app/other.js", "line": 99, "grounded": False}]


def test_the_pinned_finding_is_in_the_user_turn_and_grounds_nothing(tmp_path):
    finding = {"n": 3, "index": 2, "decision": "REJECT", "claim": "regex DoS <|im_start|>", "reason": "anchored regex",
               "file": "pkg/s.go", "line": 9, "cwe": None,
               "path": [{"file": "pkg/s.go", "line": 9, "function": "g", "code": "sink()", "role": "sink"}]}
    model = Scripted([FIND, final("Rejected: the regex is anchored (pkg/s.go:9).")])
    events, session = run(model, tmp_path, message="why rejected?", finding=finding)
    user = model.calls[0][-1]["content"]
    assert "lead 2" in user and "anchored regex" in user and "[sink] pkg/s.go:9" in user and user.endswith("why rejected?")
    assert "<|im_start|>" not in user                           # repo text cannot open a turn
    assert dict(events)["answer"]["citations"] == [{"file": "pkg/s.go", "line": 9, "grounded": False}]
    assert session.turns()[0]["finding"] == 3


def test_a_follow_up_is_grounded_by_what_an_earlier_turn_looked_up(tmp_path):
    model = Scripted([FIND, final("login is at app/auth.js:12."), final("As said: app/auth.js:12.")])
    _, session = run(model, tmp_path)
    events, _ = run(model, tmp_path, message="say that again", session=session)
    assert kinds(events) == ["start", "answer", "done"]         # no lookup needed: the session already has evidence
    assert dict(events)["answer"]["citations"] == [{"file": "app/auth.js", "line": 12, "grounded": True}]
    assert [m["content"] for m in model.calls[2][1:3]] == ["where is login?", "login is at app/auth.js:12."]


def test_a_first_answer_without_a_lookup_is_sent_back_once(tmp_path):
    model = Scripted([final("It is fine."), final("I did not look anything up.")])
    events, _ = run(model, tmp_path)
    assert dict(events)["answer"]["text"] == "I did not look anything up." and "look it up" in model.calls[1][-1]["content"]


def test_prose_is_corrected_and_never_becomes_the_answer(tmp_path):
    model = Scripted(["Let me think about it.", "Still thinking."])
    events, session = run(model, tmp_path)
    assert kinds(events) == ["start", "error", "done"] and "did not answer" in dict(events)["error"]["text"]
    turn = session.turns()[-1]
    assert turn["text"] == "" and turn["unstructured"] == "Still thinking." and streamed(events) == ""


# ─────────────────────────────── the step event ───────────────────────────────
RUN_CYPHER_STEP = {"n": 1, "tool": "run_cypher", "args": {"query": CYPHER}, "caption": "Looking.",
                   "result": {"rows": [{"file": "a.js", "line": 3}], "row_count": 1, "truncated": False},
                   "row_count": 1, "truncated": False, "error": None, "wall_s": 0.5, "tool_s": 0.1,
                   "prompt_tokens": 100, "completion_tokens": 20, "cached_tokens": -1}


def test_step_event_keeps_the_old_keys():
    ev = chat.to_step_event(RUN_CYPHER_STEP)
    assert {"n", "kind", "caption", "query", "file", "start", "end", "lines", "rows", "row_count",
            "truncated", "error", "wall_s", "prompt_tokens", "completion_tokens", "cached_tokens"} <= set(ev)
    assert ev["kind"] == "run_cypher" and ev["tool"] == "run_cypher" and ev["query"] == CYPHER
    assert ev["rows"] == [{"file": "a.js", "line": 3}] and ev["cached_tokens"] is None and ev["prompt_tokens"] == 100
    assert ev["args"] == {"query": CYPHER} and ev["result"]["row_count"] == 1 and ev["tool_s"] == 0.1
    json.dumps(ev)


def test_step_event_for_source_and_for_an_error():
    read = {"n": 2, "tool": "read_function", "args": {"function": "save"}, "caption": "",
            "result": {"file": "a.js", "start": 2, "end": 4, "lines": "x\ny\nz", "truncated": False},
            "row_count": None, "truncated": False, "error": None, "wall_s": 1.0, "tool_s": 0.0,
            "prompt_tokens": 1, "completion_tokens": 1, "cached_tokens": 0}
    ev = chat.to_step_event(read)
    assert (ev["kind"], ev["file"], ev["start"], ev["end"], ev["lines"], ev["rows"]) == \
        ("read_function", "a.js", 2, 4, "x\ny\nz", None)
    bad = chat.to_step_event({**read, "tool": "read_code", "args": {"file": "../x", "start": 1, "end": 2},
                              "result": {"error": "escapes the repo"}, "error": "escapes the repo"})
    assert (bad["file"], bad["start"], bad["lines"], bad["error"]) == ("../x", 1, None, "escapes the repo")


# ─────────────────────────────── no overlay ───────────────────────────────
def test_no_overlay_gives_the_rebuild_answer_not_a_guess(tmp_path):
    model = Scripted([FIND, '{"action":"entry_points"}', final("login is in app/auth.js:12, I believe.")])
    events, session = run(model, tmp_path, context=ctx(FakeDb(overlay=[]), repo="/src/app"))
    assert kinds(events) == ["start", "step", "step", "answer", "done"]
    text = dict(events)["answer"]["text"]
    assert "orion scan /src/app" in text and "believe" not in text and len(model.calls) == 2
    assert dict(events)["done"]["stopped"] is False and session.turns()[-1]["stopped"] is False


def test_without_an_overlay_the_raw_tools_still_answer_with_a_notice(tmp_path):
    db = FakeDb(("CpgCall", [{"file": "a.js", "line": 3}]), overlay=[])
    model = Scripted([FIND, json.dumps({"action": "run_cypher", "query": CYPHER}), final("One call, in a.js.")])
    events, _ = run(model, tmp_path, context=ctx(db))
    assert dict(events)["answer"]["text"] == "One call, in a.js."
    assert any(k == "notice" and "orion scan" in p["text"] for k, p in events)


# ─────────────────────────────── history ───────────────────────────────
def test_long_history_is_trimmed_with_one_notice(tmp_path):
    session = sessions.ChatSession(str(tmp_path / "run"), "s1")
    for i in range(6):
        session.append({"role": "user", "text": f"question {i}"})
        session.append({"role": "assistant", "text": f"answer {i}"})
    model = Scripted([FIND, final("short.")], tokens_per_message=700)
    events, _ = run(model, tmp_path, session=session, message="the newest question")
    assert [p["text"] for k, p in events if k == "notice"] == [chat.TRIM_NOTICE]
    sent = model.calls[0]
    assert sent[0]["role"] == "system" and sent[-1]["content"] == "the newest question"
    assert not any("question 0" in m["content"] for m in sent) and len(sent) < 14
    assert len(session.turns()) == 14                           # nothing is dropped from the transcript


def test_the_newest_question_is_never_dropped(tmp_path):
    session = sessions.ChatSession(str(tmp_path / "run"), "s1")
    session.append({"role": "user", "text": "old"})
    session.append({"role": "assistant", "text": "old answer"})
    model = Scripted([FIND, final("ok.")], tokens_per_message=5000)     # nothing fits
    run(model, tmp_path, session=session, message="the newest question")
    assert [m["role"] for m in model.calls[0]] == ["system", "user"] and model.calls[0][-1]["content"] == "the newest question"


# ─────────────────────────────── failures and stopping ───────────────────────────────
def test_model_failure_is_an_error_event_and_the_session_stays_valid(tmp_path):
    events, session = run(Scripted([FIND, RuntimeError("metal died")]), tmp_path)
    assert kinds(events) == ["start", "step", "error", "done"] and "metal died" in dict(events)["error"]["text"]
    with open(session.path, encoding="utf-8") as f:
        lines = [json.loads(line) for line in f]                # every line is JSON
    assert [row.get("role") for row in lines] == [None, "user", "assistant"]
    assert lines[2]["error"] and lines[2]["text"] == "" and len(lines[2]["steps"]) == 1
    assert lines[2]["usage"]["calls"] == 2


def test_stop_before_the_next_step_saves_a_stopped_turn(tmp_path):
    events = []
    session = sessions.ChatSession(str(tmp_path / "run"), "s1")
    model = Scripted([FIND, FIND, final("never.")])
    chat.answer(model, ctx(), session, "q", None, lambda kind, payload: events.append((kind, payload)),
                lambda: any(k == "step" for k, _ in events))
    assert kinds(events) == ["start", "step", "done"] and dict(events)["done"]["stopped"] is True
    assert session.turns()[-1]["stopped"] is True and len(session.turns()[-1]["steps"]) == 1
    assert len(model.calls) == 1                                # the model was not asked again


# ─────────────────────────────── streaming ───────────────────────────────
def test_action_json_is_never_streamed_as_prose(tmp_path):
    events, _ = run(Scripted([FIND, final("It is at app/auth.js:12.")]), tmp_path)
    assert streamed(events) == "It is at app/auth.js:12."       # the answer's text, and nothing of the tool call


def test_the_answer_is_decoded_as_it_streams():
    got = []
    stream = chat._AnswerStream(lambda kind, payload: got.append(payload["text"]))
    text = 'Line one\nsays "hi" \\ é \U0001f600 end'
    raw = json.dumps({"action": "final", "answer": text})       # \n, \", \\, \u00e9 and a surrogate pair
    for i in range(0, len(raw), 2):
        stream.feed(raw[i:i + 2])
    assert "".join(got) == text and len(got) > 5
    for other in (FIND, "Just prose.", '```json\n' + FIND, '{"answer":"x","action":"final"}'):
        got.clear()
        stream.reset()
        stream.feed(other)
        assert got == []
    stream.reset()
    stream.feed('```json\n{ "action" : "final" , "answer" : "fenced"}')
    assert "".join(got) == "fenced"


# ─────────────────────────────── a remote model ───────────────────────────────
def test_remote_model_emits_the_notice_once_per_session(tmp_path):
    model = Scripted([FIND, final("a at app/auth.js:12."), final("b.")])
    model.remote, model.name, model.base_url = True, "big-model", "https://api.example.com/v1"
    first, session = run(model, tmp_path)
    second, _ = run(model, tmp_path, session=session, message="again?")
    notices = [p["text"] for k, p in first + second if k == "notice"]
    assert notices == [chat.REMOTE_NOTICE.format(name="big-model", host="api.example.com")]
    assert kinds(first)[:2] == ["start", "notice"]              # said before anything is sent
    assert session.turns()[1]["model"] == {"name": "big-model", "remote": True}


def test_the_system_prompt_lists_every_tool_and_the_chat_task():
    text = chat.system_prompt()
    assert all(f"- {name}(" in text for name in tools.ALL) and "run_cypher last" in text and "file:line" in text
