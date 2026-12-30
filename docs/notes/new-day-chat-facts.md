# Chat (plan 2): interface facts for the other plans
Written by the chat session, 2026-12-30. Branch `new-day-chat`. Where this and the plan text disagree, this is what
was built.

## What runs a chat turn
- `orion.agent.chat.answer(model, ctx, session, message, finding, emit, should_stop, *, known_files, budget)` is the
  one runner. `orion ask` and the server (`orion.ui.chat.run_turn`, same signature as before) both call it.
- Events, in order: `start`; `notice` (a remote model, once per session; trimmed history) before the model is called;
  `token` and `step` as they happen; `answer` or `error`; `done`. A `notice` can also come just before `answer` (the
  scan has no overlay but a raw tool still answered).
- `token` carries only the text of the final answer, decoded from the model's JSON as it arrives. A tool call, a
  misstep or prose streams nothing. A final that the loop sends back (no lookup yet) may have streamed already: on
  `answer`, replace what was streamed with `answer.text`.
- Prose never becomes the answer. When a turn ends in `error`, what the model wrote last is saved in the turn as
  `unstructured` and is not shown as an answer.

## Shapes that changed
- A citation is `{"file", "line", "grounded"}` (from `citations.check_citations`). The old `raw` key is gone, and
  `file` is the path as written when it is not a known file (it used to be null). Only tool results of this session
  ground a citation: not the pinned finding, not the user's text, not `run_cypher` or `findings` rows.
- A `step` event keeps every old key and adds `tool`, `args`, `result`, `tool_s`. `kind` is the tool's name (any of
  the 13). A token count the model did not report is null.
- A saved assistant turn adds `model: {"name", "remote"}`, `usage` (the loop's totals) and sometimes `unstructured`.
  The session's meta line adds `model`; its `sampling` keeps its keys, with null where the model does not say.
- `GET /api/model` and `ModelSlot.state()` return exactly `loaded, busy, name, provider, remote, path, host`.
  `exists`, `loading`, `load_seconds`, `backend` and `error` are gone from it; `slot.available()` says whether a
  question can be asked, and `slot.error` / `slot.load_seconds` hold the rest. A load failure still reaches the
  browser as an `error` event.
- `suggestions(findings, finding, has_graph, overview=None)`; the server passes the `overview` tool's result.

## Models
- `orion ui` takes the chat model from `orion.agent.config` (`ORION_LLM_*`, `~/.config/orion/orion.toml`). When
  nothing chose a local folder and the default one is missing, `<--models>/orion-lm-base` is still used.
- `OpenAICompatModel.generate(on_token=...)` streams (`"stream": true` with `stream_options.include_usage`). A stream
  that closes before a finish reason or `[DONE]` raises. Without `on_token` the request is unchanged.
- `ORION_LLM_PREFILL=1` starts the local MLX model's reply with `{"action":"`. It is OFF by default: the
  before/after measurement with `scripts/agent_smoke.py` has not been run. `ORION_LLM_JSON_MODE=1` sends an
  endpoint `response_format: json_object`; off by default.

## Not run yet (held for the combined test pass)
- `scripts/ask_check.py` on a NodeGoat scan with the local model (`docs/notes/ask-check/questions.json` is a draft).
- The prefill measurement (five questions, seeds 0-2, before and after).
- One real `orion ask` transcript on NodeGoat.
