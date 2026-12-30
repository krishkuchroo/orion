# Foundation (plan 1): interface facts that differ from the plan text
Written by the foundation session, 2026-12-30, from its final whole-branch review. Branch `new-day-foundation`. Detailed gaps: `docs/notes/new-day-graph-gaps.md`; smoke runs: `docs/notes/agent-smoke-2026-12-30.md`; flowbench: `docs/notes/flowbench-2026-12-30.md`.

## All teams
- A run ends only on `{"action":"final",...}` as the WHOLE reply. Prose is a misstep (correction turn). With `final_keys=None` the final carries `"answer"`; `LoopResult.answer` is that text, `final` the object. Plan 2's sample test that ends on a prose reply will fail as written.
- A final before any tool has shown something is sent back once (a misstep); `loop.run(..., allow_final_without_lookup=True)` turns that off. After `max_steps` the next reply must be a final; if the run ends in `error` on prose, the prose is in `LoopResult.unstructured`, never in `answer`.
- `LoopResult` also has `usage` (token totals over every model call; calls reporting no usage are counted in `unknown_calls`, never estimated).
- `open_model` is in `orion.agent.models`, not `config`. `loop.run` never calls `reset_cache()`; for a repeatable seed call it before each run (see `scripts/agent_smoke.py`). `OpenAICompatModel` has neither `reset_cache` nor `unload`.
- `Budget.reply_tokens` reserves room; it does not cap the reply.
- Tool errors: test for the `error` key, not its text. A partial overlay adds a `warning` key. Bad-argument errors also carry `arguments` and `example`.
- The model is shown "false (no known guard)" and "unknown (could be guarded)" and may copy them into its final; tool results (and MCP) keep the bare values "true"/"false"/"unknown".
- Config: `[llm]` is read only from `$ORION_CONFIG` or `~/.config/orion/orion.toml` (never the current directory); the API key is environment-only. Default local model folder: `~/.cache/orion/models/orion-lm-base`. Sampling defaults: temperature 0.7, top_p 0.8, top_k 20 (`ORION_LLM_TEMPERATURE/TOP_P/TOP_K/SEED`).
- New prompt/data files under `orion/agent/` need a package-data entry in `pyproject.toml`.
- New MCP tools register only when the server starts with `ORION_MCP_AGENT_TOOLS=1` (set it in the MCP client's own env block; never export it in a shell that runs `--engine claude`).

## Graph / overlay
- New label `Route` (one per route registration; `http_method, route, guarded, file_path, line`), edges `(Guard)-[:GUARDS]->(Route)` and `(Route)-[:HANDLED_BY]->(CpgMethod)`. `guarded` is "true"/"false"/"unknown"; "true"/"false" only for recognised registration shapes, else "unknown".
- `n_entry_points`, `n_unguarded`, `n_guard_unknown` count EntryPoint nodes only. Routes are in `n_routes`, `n_routes_unguarded`, `n_routes_guard_unknown` (NodeGoat: 24 entry points all unknown; 21 routes = 12 true / 8 false / 1 unknown).
- `CpgMethod.alias` = the property name a `<lambda>N` handler is assigned to; `find_function` and short-name arguments match it.
- `run_cypher` (unlike `get_schema`) does show overlay properties and edges if a query returns whole nodes or untyped edges.
- After `orion reanalyze`, call roles and rolled-up counts are from the last full build, and `orion check`'s `counts_roll_up` fails until a rebuild.

## Chat
- `on_token` streams the model's JSON, so answer text sits inside the `"answer"` string; a streamer that hides action JSON shows nothing.
- The loop never trims the caller's `messages`.
- For citations join the `seen_text` of a session's runs. Never add user text or earlier answers. `findings` and `run_cypher` rows never ground a citation.

## Scan
- Work-item text in the user message is not in `seen_text`: a lead resting only on it is ungrounded, and a final without a lookup is sent back once. Have the model look the item up, or render the item with `protocol.render_result`, add it to the evidence and pass `allow_final_without_lookup=True`.

## PR review
- `entry_points` returns `kind: "route"` rows (one per registration; `function` can be null and can repeat) then `kind: "entry"` rows. Optional `kind` filter. `flow.entry` is a list. Check `truncated` even at limit 1000.
- `scans.mark_complete(**extra)` takes scalars only: an `incremental=stats` dict must be JSON text.

## UI
- An overlay failure is a `build/error` event on a build that otherwise succeeded. `Finding.run_id` is the run folder's basename (`<ts>`), while UI runs are named `ui-<ts>`.

## Measured, for expectations
- Base Qwen3.5-4B (local 4-bit conversion) on five NodeGoat questions x 3 seeds after hardening: 9 right / 4 partly / 2 wrong by hand; it answers in prose first in 14 of 15 runs and needs the correction; it still reads "unknown" as unguarded.
- Flowbench strict: 5/21 cases (only route cases pass). Guards: 0 wrong-true, 0 wrong-false.

## Shared machine rules for the four parallel sessions (added by the planning session)
One MacBook, 16 GB, four sessions at once. These rules keep them from starving each other.

- **Neo4j.** `orion-neo4j` cannot start right now (Docker's VM has 2 GB; that container needs 3 GB). Live tests use the scratch container the foundation left behind: `orion-nd-scratch-neo4j`, `bolt://localhost:7689`, 640 MB heap. Start it with `docker start orion-nd-scratch-neo4j` and run live commands with `NEO4J_URI=bolt://localhost:7689`. Do not create, remove or reconfigure any container or volume, and never touch `orion-neo4j` or its volume. If the scratch container will not start, stop and tell Krish. Say in every report that live results came from the scratch database.
- **One heavy job at a time, across all sessions.** A Joern build, a live Neo4j test run, a slow test run, and anything that loads a model are heavy. Before one, take the lock with `mkdir /Users/krishkuchroo/Documents/OrionLutherLeo/.nd-heavy.lock` (it fails if another session holds it) and write your session name into `owner` inside it; when done, `rm -r` it. If the lock is held, do token-free work and try again later. A lock older than 45 minutes whose owner is not running anything may be removed, saying so in your report. The token-free suite (`-m "not slow"`, about 20 s) needs no lock.
- **Never run the whole suite with slow tests included.** One old slow test starts real `claude -p` sessions on Krish's subscription with no guard. Always pass `-m "not slow"`, or name the slow test files you mean.
- **Model.** The weights of `models/orion-lm-base` and `models/orion-lm` are not on disk. The only local model is `~/.cache/orion/models/qwen3.5-4b-4bit-local` (a local 4-bit conversion of the cached `unsloth/Qwen3.5-4B`); use it with `ORION_LLM_PATH` and name it exactly that in reports. Download nothing: no `orion model pull`, no Hugging Face fetch. No API model either unless Krish configures one himself.
- **Measured numbers only.** A check that could not run is reported as not run. Draft answer sets (flowbench, guardbench, chat questions) stay marked `draft` until Krish reviews them, and are never edited after a run to improve a result.
- **Disk** is 95% full (about 24 GB free). Keep build outputs small and delete your own temp files.
