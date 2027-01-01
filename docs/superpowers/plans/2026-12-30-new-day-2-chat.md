# New Day 2: Chat Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let a person ask questions about a scanned repo, from the command line and from the server, and get a cited answer produced by the shared agent loop with every graph and code tool.

**Architecture:** A thin chat runner in `orion/agent/chat.py` builds the messages, calls `orion.agent.loop.run`, and turns its steps into the events the server already streams. The old hand-written loop in `orion/ui/chat.py` is replaced by a call to that runner; its function signature, event names and session files keep their shape. The model comes from `orion.agent.config`, so chat works with the local model or any configured endpoint.

**Tech Stack:** Python 3.12, FastAPI and SSE (existing `ui` extra), pytest.

**Spec:** `docs/superpowers/specs/2026-12-30-new-day-design.md` (sections 6 and 8.1). Depends on plan 1 (foundation) being merged into `new-day`.

## Read first: what the foundation actually built

`docs/notes/new-day-foundation-facts.md` lists where the merged foundation (pull request 9) differs from what this plan assumed, and the machine rules all four sessions share. **Where this plan and that note disagree, the note wins.** Measured results are in `docs/notes/agent-smoke-2026-12-30.md`, `docs/notes/flowbench-2026-12-30.md` and `docs/notes/new-day-graph-gaps.md`. Changes that matter most to this plan:

- A run ends only on a whole-reply `{"action": "final", "answer": ...}`. Prose is a misstep. Any test in this plan that ends a run on a prose reply must end on a `final` action instead.
- `on_token` streams the model's JSON. The chat must show only the text inside the `"answer"` string as it arrives (decode the JSON string incrementally, including escapes) and show nothing for tool-call replies. The SSE `token` events keep their meaning for the UI: answer text only.
- Citations: join the `seen_text` of the session's runs; never add user text or earlier answers.
- The suggestions task also offers `"Which routes have no guard?"` from `n_routes_unguarded` (see Task 6).
- **Added task (do it after Task 2, before the question set): reply prefill for the local model.** The base 4B model answers in prose first in 14 of 15 runs and needs a correction turn (about 1.7 times the time and tokens). In the MLX adapter only, start the model's reply with the opening of the action format so it cannot begin in prose, behind a `ModelConfig` switch that is on for the local provider. For `OpenAICompatModel`, pass a JSON response format only when a config switch asks for it (default off; not every server supports it). Measure with `scripts/agent_smoke.py`, same five questions and seeds 0-2, before and after; report right / partly / wrong by hand, wrong-format replies, and seconds, in `docs/notes/`. One round: no prompt changes, and if prefill makes answers worse, leave it off by default and say so.

## Global Constraints

- Branch `new-day-chat`, cut from `new-day` after the foundation merge, in its own worktree. Pull request into `new-day`. Push only to `krish`.
- No AI attribution in commits or pull requests.
- Owns: `orion/agent/chat.py`, `orion/agent/sessions.py`, `orion/agent/chat_prompt.txt`, `orion/ui/chat.py`, the `ask` block of `orion/cli.py`, `scripts/ask_check.py`. In shared files (`orion/cli.py`, `orion/ui/server.py`, `orion/agent/models.py`) add a clearly separated block and do not reformat existing code.
- Does not edit `orion/lm/`, `orion/graph/`, `orion/agent/loop.py` or `orion/agent/tools.py`. A needed fix there is the smallest possible change and is called out in the pull request.
- The server contract holds: `chat.run_turn(...)`'s signature, the SSE event names (`model`, `start`, `token`, `step`, `answer`, `notice`, `error`, `done`) and the session file lines keep every existing key. New keys may be added.
- An answer never states a file and line that no tool result in that session showed without it being marked ungrounded.
- A remote model is used only when the user configured one, and the user is told before the first question is sent.
- Token-free suite: `./.venv/bin/python -m pytest -m "not slow" -q`, green before every commit.

## Review Focus

1. A scan with no overlay: the answer says the scan must be rebuilt and gives the command; it is not a guess from memory. Test in Task 2.
2. The remote endpoint drops mid-answer: one `error` event, then `done`; the session file is still valid JSON lines. Test in Task 4.
3. The browser disconnects: the loop stops before the next step and the model is released. Test in Task 3.
4. A long conversation: old turns are dropped, a `notice` is emitted once, and the newest question is never dropped. Test in Task 2.
5. `orion ask --finding 99` when there is no finding 99: a usage error naming the valid range, exit code 2, no model call. Test in Task 5.

---

### Task 1: Branch and sessions module

**Files:**
- Create: `orion/agent/sessions.py`
- Modify: `orion/ui/chat.py`
- Test: `tests/test_agent_sessions.py`, existing `tests/test_ui_chat.py`

**Interfaces:**
- Produces: `orion.agent.sessions.ChatSession(run_dir: str, session_id: str)` with `.id`, `.meta()`, `.turns()`, `.append(turn: dict)`, and `list_sessions(run_dir: str) -> list[dict]`. Same behaviour and file layout (`<run_dir>/chat/<session>.jsonl`) as today's classes in `orion/ui/chat.py`, which now re-exports them.

- [ ] **Step 1: Create the worktree**

```bash
cd ~/Documents/OrionLutherLeo/orion-new-day && git fetch krish && git merge --ff-only krish/new-day
git worktree add ../orion-nd-chat -b new-day-chat new-day
cd ../orion-nd-chat && ln -s ../orion/.venv .venv && ln -s ../orion/fixtures fixtures
```

- [ ] **Step 2: Write the failing test:** `from orion.agent.sessions import ChatSession` works without FastAPI installed (import it in a subprocess with `fastapi` blocked), and `orion.ui.chat.ChatSession is orion.agent.sessions.ChatSession`.
- [ ] **Step 3: Move the two definitions, re-export, run `tests/test_ui_chat.py` unmodified, commit** as `refactor(chat): sessions live in orion.agent`.

### Task 2: The chat runner

**Files:**
- Create: `orion/agent/chat.py`, `orion/agent/chat_prompt.txt`
- Test: `tests/test_agent_chat.py`

**Interfaces:**
- Consumes: `loop.run`, `loop.Budget`, `prompts.system_prompt`, `citations.check_citations`, `tools.ToolContext`, `tools.ALL`.
- Produces:

```python
CHAT_BUDGET = Budget(max_steps=8, max_missteps=2, reply_tokens=700, result_chars=6000)
def answer(model, ctx: ToolContext, session: ChatSession, message: str, finding: dict | None,
           emit: Callable[[str, dict], None], should_stop: Callable[[], bool], *,
           known_files: set[str] | None = None, budget: Budget = CHAT_BUDGET) -> None
def to_step_event(step: dict) -> dict
```

- `to_step_event` maps a loop step record to the event the UI already reads: it keeps `n`, `caption`, `error`, `wall_s`, `tool_s`, `row_count`, `truncated` and the three token counts; sets `kind` to the tool name; fills `query` for `run_cypher`; fills `file`, `start`, `end`, `lines` for `read_code` and `read_function`; fills `rows` for every tool that returned rows; and adds `tool`, `args` and `result`. A token count of `-1` becomes `None`.
- The assistant turn appended to the session keeps `role`, `text`, `steps`, `citations`, `stopped`, `error`, `wall_s`, `ts`, and adds `model: {"name": str, "remote": bool}`.
- Events emitted, in order: `start`, then `token` and `step` as they happen, then `notice` when history was trimmed, then `answer` or `error`, then `done`.

- [ ] **Step 1: Write the failing tests** with a scripted model and a fake `ToolContext`:

```python
def test_answer_uses_a_tool_and_cites_it():
    events = run(scripted(['{"action":"find_function","name":"login"}', "It is defined in app/auth.js:12."]))
    kinds = [k for k, _ in events]
    assert kinds[0] == "start" and kinds[-1] == "done" and "step" in kinds and "answer" in kinds
    ans = dict(events)["answer"]
    assert ans["citations"] == [{"file": "app/auth.js", "line": 12, "grounded": True}]

def test_step_event_keeps_the_old_keys():
    ev = chat.to_step_event(RUN_CYPHER_STEP)
    assert {"n", "kind", "caption", "query", "file", "start", "end", "lines", "rows", "row_count",
            "truncated", "error", "wall_s", "prompt_tokens", "completion_tokens", "cached_tokens"} <= set(ev)
    assert ev["kind"] == "run_cypher" and ev["tool"] == "run_cypher"

def test_no_overlay_gives_the_rebuild_answer_not_a_guess():
    events = run(scripted([...]), ctx=ctx_without_overlay)
    assert "orion scan" in dict(events)["answer"]["text"]

def test_long_history_is_trimmed_with_one_notice(): ...
def test_model_failure_is_an_error_event_and_the_session_stays_valid(tmp_path): ...
def test_action_json_is_never_streamed_as_prose():
    # tokens that begin '{"action"' produce no "token" events
```

- [ ] **Step 2: Run to see them fail.**
- [ ] **Step 3: Implement.** `chat_prompt.txt` is the task text handed to `prompts.system_prompt`: answer from tool results only, cite `file:line`, say plainly when the graph does not show something, prefer the ready-made tools and use `run_cypher` last. Port `_ProseStream`, `finding_context`, `_history` and the history trimming from `orion/ui/chat.py`. When every ready-made tool reports the missing-overlay error, the runner ends with a fixed answer that names the rebuild command.
- [ ] **Step 4: Run to pass, then commit** as `feat(chat): chat runner on the shared agent loop`.

### Task 3: The server uses the runner

**Files:**
- Modify: `orion/ui/chat.py`
- Test: existing `tests/test_ui_chat.py`, `tests/test_ui_server.py`

**Interfaces:**
- `chat.run_turn(model, db, scan_id, repo, session, message, finding, emit, should_stop, *, known_files=None, max_tools=MAX_TOOLS, row_limit=ROW_LIMIT) -> None` keeps this signature and delegates to `orion.agent.chat.answer`, building the `ToolContext` from `db`, `scan_id` and `repo`. `max_tools` maps to `Budget.max_steps`.

- [ ] **Step 1: Write the failing test** in `tests/test_ui_chat.py`: a scripted reply using a ready-made tool (`{"action":"callers","function":"x"}`) produces a `step` event with `kind == "callers"`. Add `test_disconnect_stops_before_the_next_step`: with `should_stop` turning true after the first step, exactly one step is recorded and the turn is saved with `stopped: True`.
- [ ] **Step 2: Run to see them fail.**
- [ ] **Step 3: Replace the loop body with the delegation.** Delete the code the runner replaced. Keep `ModelSlot`, `suggestions`, `parse_reply` only if still imported elsewhere.
- [ ] **Step 4: Run both test files.** Tests that pinned the old prompt text or the old six-tool limit may be updated; list each changed test and why in the pull request. Tests about event shape, session files and stop handling must pass unmodified.
- [ ] **Step 5: Commit** as `feat(chat): the server chat endpoint runs the agent loop`.

### Task 4: Any model, and the remote notice

**Files:**
- Modify: `orion/ui/chat.py` (`ModelSlot`), `orion/ui/server.py` (`main` and `/api/model`, own block), `orion/agent/models.py` (streaming, own block)
- Test: `tests/test_ui_chat.py`, `tests/test_agent_models.py`

**Interfaces:**
- `ModelSlot(cfg: ModelConfig, loader=config.open_model)`. `ModelSlot.state()` returns `{"loaded": bool, "busy": bool, "name": str, "provider": "local" | "openai", "remote": bool, "path": str | None, "host": str | None}`. This is the response of `GET /api/model`, which plan 5 (UI) reads.
- `OpenAICompatModel.generate(..., on_token=fn)` streams: it sends `"stream": true`, calls `on_token(piece)` per content delta, and stops reading when `should_stop()` is true.
- `REMOTE_NOTICE = "Using the remote model {name} at {host}. Code from this repo is sent to it."`

- [ ] **Step 1: Write the failing tests**

```python
def test_streaming_calls_on_token_and_returns_the_whole_text():
    m = models.OpenAICompatModel("http://x/v1", "m", opener=fake_stream(["It ", "works."]))
    seen = []; r = m.generate(MSGS, on_token=seen.append)
    assert seen == ["It ", "works."] and r.text == "It works."

def test_a_dropped_stream_raises_and_chat_reports_one_error(tmp_path): ...
def test_remote_model_emits_the_notice_once_per_session():
    # two turns in one session with a remote model: exactly one "notice" event carries REMOTE_NOTICE
def test_slot_state_shape():
    assert set(ModelSlot(LOCAL_CFG, loader=fake).state()) == {"loaded", "busy", "name", "provider", "remote", "path", "host"}
```

- [ ] **Step 2: Run to see them fail.**
- [ ] **Step 3: Implement.** `server.main` builds the slot from `config.load_config()`. The API key never appears in `state()`.
- [ ] **Step 4: Run to pass, then commit** as `feat(chat): any configured model, with a notice for remote ones`.

### Task 5: `orion ask`

**Files:**
- Modify: `orion/cli.py` (new `ask` subparser and `_run_ask`, own block)
- Test: `tests/test_cli_ask.py`

**Interfaces:**
- `orion ask QUESTION (--run RUN_DIR | --scan-id ID --repo PATH) [--session NAME] [--finding N] [--max-steps N] [--json]`
- With `--run`, `scan_id` and the repo path come from `<RUN_DIR>/run.json`, and sessions are saved under `<RUN_DIR>/chat/`. With `--scan-id`, sessions are saved under `.orion/ask/<scan_id>/chat/`.
- Steps print to stderr as one line each (`[3] callers(function=save) 4 rows 0.2s`). The answer prints to stdout. `--json` prints the saved assistant turn as JSON to stdout.
- Exit codes: 0 answered, 1 the model or a tool failed, 2 usage error.

- [ ] **Step 1: Write the failing tests** with the model loader and `GraphDB` patched:

```python
def test_ask_prints_the_answer_and_saves_the_session(tmp_path, capsys):
    rc = cli.main(["ask", "who calls save?", "--run", str(run_dir)])
    assert rc == 0 and "a.js:10" in capsys.readouterr().out
    assert len(list((run_dir / "chat").glob("*.jsonl"))) == 1

def test_ask_needs_a_run_or_a_scan_id_with_a_repo(capsys):
    assert cli.main(["ask", "q"]) == 2 and cli.main(["ask", "q", "--scan-id", "a" * 40]) == 2

def test_unknown_finding_is_a_usage_error_before_any_model_call(tmp_path):
    assert cli.main(["ask", "q", "--run", str(run_dir), "--finding", "99"]) == 2 and loader.calls == 0

def test_remote_model_prints_the_notice_to_stderr(capsys): ...
```

- [ ] **Step 2: Run to see them fail.**
- [ ] **Step 3: Implement.** Heavy imports stay inside `_run_ask`, as `orion/cli.py` already does for `scan`.
- [ ] **Step 4: Run to pass, then commit** as `feat(cli): orion ask`.

### Task 6: Suggestions from the overlay

**Files:**
- Modify: `orion/ui/chat.py` (`suggestions`), `orion/ui/server.py` (the suggestions endpoint, own block)
- Test: `tests/test_ui_chat.py`

**Interfaces:**
- `suggestions(findings: list[dict], finding: dict | None, has_graph: bool, overview: dict | None = None) -> list[str]`, at most four strings.

- [ ] **Step 1: Write the failing tests:** with `overview["counts"]["n_unguarded"] == 2` the list includes `"Which entry points have no guard?"`; with `n_unguarded == 0` and `overview["counts"]["n_routes_unguarded"] == 3` it includes `"Which routes have no guard?"` (read both counts with `.get(..., 0)`); with a pinned finding the first suggestion is still about that finding; with `overview=None` the output equals today's.
- [ ] **Step 2: Run to see them fail, implement, run to pass, commit** as `feat(chat): suggestions use the overlay counts`.

### Task 7: The question check

**Files:**
- Create: `scripts/ask_check.py`, `docs/notes/ask-check/questions.json`
- Test: `tests/test_ask_check_format.py`

**Interfaces:**
- `./.venv/bin/python scripts/ask_check.py --run RUN_DIR --questions FILE --out DIR` asks every question in a fresh session, saves each transcript, and writes `summary.md` with, per question: steps used, seconds, whether every citation was grounded, and an empty `correct` column for a person to fill.
- `questions.json`: `{"status": "draft", "repo": "NodeGoat", "questions": [{"id": str, "text": str, "expect": str, "tool": str}]}`.

- [ ] **Step 1: Write the format test:** the file parses, `status` is `"draft"`, there are twelve questions, and together their `tool` fields cover every ready-made tool except `run_cypher`.
- [ ] **Step 2: Write twelve questions over NodeGoat**, each with the expected answer written from reading NodeGoat's source, not from Orion's output.
- [ ] **Step 3: Run it once** against a NodeGoat scan with the local model and save the result under `docs/notes/ask-check/2026-12-30/`. Report the numbers as they are. This is a check, not an accuracy claim, and the numbers never appear in the UI.
- [ ] **Step 4: Commit** as `chore(chat): question check with twelve draft questions`.

### Task 8: Finish and merge

- [ ] **Step 1: Run** `./.venv/bin/python -m pytest -m "not slow" -q`. Expected: all pass.
- [ ] **Step 2: Show real output.** Paste into the pull request one `orion ask` transcript on NodeGoat (steps and answer) and the `summary.md` table.
- [ ] **Step 3: Bring the branch up to date and merge**

```bash
git fetch krish && git merge krish/new-day
./.venv/bin/python -m pytest -m "not slow" -q
git push krish new-day-chat
gh pr create --repo krishkuchroo/orion --base new-day --head new-day-chat --title "New day 2: chat on the agent loop" --body-file <body>
gh pr merge --repo krishkuchroo/orion --merge
```

If the merge from `new-day` conflicts outside this plan's own files and the fix is not obvious, stop and ask.
