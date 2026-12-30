# Orion UI — design

Date: 2026-11-27. Status: **awaiting Krish's approval.** Branch `feat/ui` (cut from `main` at b8e2f92),
worktree `OrionLutherLeo/orion-ui`.

## 1. Intent

`orion ui` starts a local web app that takes a user from a repo to ranked findings and then lets them
question the Orion model about the scanned code. It is for two things: a demo video (1080p screen
recording) and real use on any repo. It must look like a shipped product, and everything on screen must
be real.

## 2. Goals, non-goals, anti-goals

Goals
- One command: `orion ui` (FastAPI inside the `orion` package, localhost only, opens the browser).
- Six screens' worth of flow: connect a repo, live scan, findings, attack-path graph, Interrogate chat,
  replay of a finished run.
- Interrogate is the headline: streaming, multi-turn, the model writes read-only Cypher through Orion's
  scope guard, each tool call is visible, answers cite clickable `file:line`.
- Works on any repo Orion can build; nothing keyed to a particular target.

Non-goals (this version)
- Auth, multi-user, remote hosting. Editing code. Triage state (assign, dismiss, comments).
- Exporting reports, CVE/dependency views (cartography backlog), light theme, mobile layout.
- Retraining or changing either model. Changing discovery or verification logic.

Anti-goals (a failure even if it works)
- Any number, finding, path or timing that did not come from a real run or a real query.
- Claude, Ollama or any network call in the chat path.
- A generic admin-dashboard look; a demo framed around NodeGoat or another toy app.
- Scan logic copied into the UI layer.

## 3. Constraints

- MacBook Pro M4, 16 GB. Joern, the scan model and the chat model are never resident together.
- Neo4j access from the UI server is read-only (`GraphDB.run_cypher` + `lm.tools.check_query`).
- Git: no AI attribution in commits or PRs.
- Models are git-ignored and live in `orion-train/models/`. The UI takes `--models DIR`
  (default `./models`); the builder symlinks `orion-ui/models` to `../orion-train/models`.

## 4. What the data really contains (verified 2026-11-27)

The original brief assumed fields that do not exist. The design follows the data.

| Brief asked for | What exists | Design |
|---|---|---|
| Severity | No such field anywhere | Not shown as a score. Ranking = `report.render` order (decision, sink centrality, index). Columns show verdict, confidence, and blast radius (sink centrality) when > 0. See §11 call 1. |
| CWE | Only on `engine=lm` leads (`Lead.cwe`) | Shown when present, otherwise blank. |
| file:line | Structured on `lm` leads; free text only on Claude leads (shapes A–D) | Claude leads: locations are extracted from `lead.text` / `evidence` / `reason` by regex and kept only if the file exists in the scan's `CpgFile` list or the repo. Labelled "locations mentioned". |
| Verifier reasoning | Only from the Claude engine. `engine=lm` yields INCONCLUSIVE "unverified (engine=lm)" | Reasoning panel shows the real `reason` / `evidence`; for lm findings it says no verifier ran. |
| Source→sink path | Only when the lead has `source_uid` + `sink_uid` (shape A, LM) | Attack-path graph from `CandidateFlow.path_uids`. Other leads get a "code context" graph (§7.4), labelled as such. |
| `examples/apex` replay | `report.log` has no timestamps; its source and graph are not on this machine | Log-only replay: event order, the real build timings in the log, findings text. Code, graph and chat show an honest "not available on this machine" state. |
| A full real run | kubernetes apiserver: timestamped `progress.jsonl`, graph in Neo4j (`b04d0891…`), source in `fixtures/kubernetes/staging/src/k8s.io/apiserver`, 8 verdicts (5 CONFIRM, 3 REJECT) | The headline replay and the demo repo. Packaged as `examples/apiserver/` (see §7.6). |

## 5. Spike result: which model drives Interrogate

Throwaway spike, 2026-11-27: the same 5 questions to each model over the apiserver scan, unconstrained
decoding, a draft chat prompt, tools = `lm.tools.run_cypher` / `read_code`, max 6 tool calls.

| | `orion-lm` (fine-tune) | `orion-lm-base` |
|---|---|---|
| Correct and grounded | 2 / 5 | 4 / 5 |
| "Every caller of X" | wrong edge (`FLOWS_TO`), answered "no callers" | 4 real call sites, cited `file:line` |
| "Reachable from an entry point?" | gave up | correct (`reachable_from_entry`) |
| Wall time per question | 9–79 s | 7–49 s |

Decision: **`orion-lm-base` drives Interrogate.** The fine-tune stays the scan engine.

Known weaknesses the chat loop must handle (both models):
- About one wasted turn per question on the `scan_id` scope rule. Addressed in the chat prompt (state
  that `$scan_id` is bound for it; one worked query example).
- The base model writes a sentence of prose and then a JSON action in the same reply. The loop accepts
  one action embedded in prose and shows the prose as the step's caption.
- Both failed "how does input reach this sink" by querying instead of reading the path they were given.
  Addressed by putting the finding's path in context with an instruction to explain it first.

Sampling: the spike used each model's own `generation_config` defaults, seed 0. Chat keeps those and
records them in the session file. Grading rule for the check: an answer is "correct and grounded" when
its factual claim matches what the tool results in that transcript show (or a direct graph query confirms
it) and it invents no location. The spike script, its 5 questions and both transcripts are committed
under `scripts/ui_chat_check.py` and `docs/notes/ui-chat-spike/` so the check is repeatable.

These fixes are untested. The build must re-run the 5 questions (kept as a script under
`scripts/ui_chat_check.py`) after the prompt is written; the numbers above are a five-question
spike, not an accuracy claim, and never appear in the UI.

## 6. Approaches considered

- **A. FastAPI + built React app shipped in the package — chosen by Krish.** React + Vite + TypeScript,
  built output committed under `orion/ui/static/`, so running needs only Python. SSE for scan events and
  chat tokens.
- B. FastAPI + no-build frontend. No Node at all, but chat, graph and code viewer sharing state would be
  hand-rolled and the polish bar is harder to reach.
- C. Separate Next.js app + API. Two processes and a Node runtime at run time; breaks one-command.

Engines on the scan screen: **both, labelled — chosen by Krish.** `lm` is the default (fully local);
`claude` is optional and is the only one that produces verified findings. Chat is always local.

## 7. Design

### 7.1 Processes and memory

```
browser ──HTTP/SSE──> orion ui (FastAPI, one process)
                        ├─ run store: .orion/runs/<scan_id>/<ts>/   (files)
                        ├─ GraphDB (read-only) ──bolt──> Neo4j :7688
                        ├─ chat model slot (orion-lm-base, lazy, single)
                        └─ child process: `orion scan … --json <run_dir>/verdicts.json`
```

- A scan is a **child `orion scan` process**. The server never runs scan logic; it starts the CLI, tails
  `progress.jsonl`, and reads `verdicts.json` at the end. Stop = SIGTERM to the process group, then
  SIGKILL after 5 s; the run is recorded as `stopped`.
- One scan at a time. Starting a scan unloads the chat model first; chat is disabled with a visible
  reason while a scan runs, and reloads on the next question.
- Chat model: loaded on first question (a visible "loading model" state with the real load time),
  one generation at a time behind a lock, `mx.clear_cache()` on unload.
- Startup health checks, each with a real status and a fix hint: Neo4j reachable, Joern present, model
  directories present, `claude` CLI present (only gates the Claude engine option).

### 7.2 Changes to existing Orion code (small, additive)

1. `orion/cli.py`: new `ui` subcommand (`--port`, `--models`, `--no-open`), lazy import.
2. `orion/cli.py::_run_scan`: accept `--run-dir` (use the given directory instead of creating one) so the
   server knows where the log is before the child starts; always write `verdicts.json` and a small
   `run.json` (scan_id, repo path, engine, language, started/finished, exit status) into the run dir.
3. `orion/lm/model.py`: `generate(..., on_token=None)` on `MlxModel` — a callback fed each decoded text
   piece inside `_decode`. No behavior change when unset. (The llama-cpp fallback gets the same
   parameter; streaming there is whole-reply if the backend can't stream.)
4. `pyproject.toml`: new extra `ui = ["fastapi", "uvicorn", "sse-starlette"]`.

5. `orion/verify.py` (and any other emitter found doing the same): every progress event carries `ts`,
   `phase` and `lead`. Today 37 of the apiserver run's 138 events (the verifier's tool queries) have only
   `{event, detail}`. Observability only; no decision logic changes.

Nothing else in discovery, verification, graph build, the prompter or the training formats changes.

### 7.3 Backend package `orion/ui/`

| Module | Job |
|---|---|
| `server.py` | FastAPI app, routes, static files, health |
| `runs.py` | List / load runs from `.orion/runs` and `examples/`; parse `progress.jsonl`; derive phase timings from event timestamps; parse node/edge counts from the real `timing` events |
| `scanproc.py` | Start / stop the child scan, tail the log, expose an async event stream |
| `repo.py` | Local path or git URL (clone to `.orion/repos/<name>`), language markers via `joern_adapter.detect_language_markers` / `resolve_language` |
| `findings.py` | Verdicts → finding view models: ranking identical to `report.render`, location extraction (§4) |
| `graphview.py` | Read-only queries → Cytoscape elements (§7.4) |
| `code.py` | Source window for a file, sandboxed to the run's repo through `lm.tools.read_code` rules |
| `chat.py` | The Interrogate loop (§7.5), per-scan history persisted to `<run_dir>/chat/<session>.jsonl` |
| `chat_prompt.txt` | Chat system prompt. Claude drafts, **Krish edits** (prompt of record is his) |

API (JSON unless noted)
- `GET /api/health`
- `POST /api/repo/inspect` {path | git_url} → languages, markers, file count, ambiguity warning
- `POST /api/scans` {repo, engine, language?} → run id; `POST /api/scans/{id}/stop`
- `GET /api/runs`; `GET /api/runs/{id}`; `GET /api/runs/{id}/events` (SSE; `?replay=1&speed=1|4|16|max`)
- `GET /api/runs/{id}/findings`; `GET /api/runs/{id}/findings/{n}`
- `GET /api/runs/{id}/graph?finding=n`; `GET /api/runs/{id}/graph/node/{uid}`
- `GET /api/runs/{id}/code?file=&line=&context=`
- `POST /api/runs/{id}/chat` {session, message, finding?} → SSE of `token`, `step`, `citation`, `done`, `error`
- `GET /api/runs/{id}/chat/{session}`; `GET /api/runs/{id}/chat/suggestions?finding=n`

### 7.4 Graph view

- **Attack path** (lead has `source_uid` and `sink_uid`): nodes from `CandidateFlow.path_uids` in order,
  roles source / hop / sink, plus each node's containing method and the `EntryPoint` that enters it when
  one exists. Same queries as `verify._fetch_evidence_subgraph` / `lm.slice.flow_slice`, reused not copied.
- **Candidate flows browser**: the Graph view also lists the scan's ranked `CandidateFlow`s (rank, sink
  category, source and sink location) and draws any of them as an attack path. This is how the attack-path
  graph is reachable and tested today: the apiserver scan has 300 real flows but none of its 8 findings is
  anchored to one. Flows are labelled "candidate flow — not a finding".
- **Code context** (no anchor): for each validated location, the `CpgCall`s on that line, their containing
  method, direct callers (`RESOLVES_TO`), and entry points. Header says "Code context — this finding has
  no precomputed source→sink path."
- Clicking a node opens the code viewer at its `file:line`; hovering shows the call's `code`. Node count is
  capped (60) with a visible "showing N of M".
- Cytoscape.js with a left-to-right layered layout (dagre).

### 7.5 Interrogate

- Loop: system prompt (chat prompt + `fmt.schema_card_text()`) → user turn (optional finding context:
  claim, verdict, reason, path nodes) → model. Each reply is either one tool action
  (`run_cypher` / `read_code`, the trained JSON shape, optionally after a sentence of prose) or a prose
  answer. Tool results go back as `fmt.tool_result_message` turns. Limits: 6 tool calls per question,
  15 rows per result, then a forced "answer now". History is append-only, capped by the model's
  `context_cap`; when a session nears the cap the oldest tool results are dropped from the prompt (kept
  in the transcript) and the UI says so.
- Every Cypher goes through `lm.tools.run_cypher` (scope guard, read-only, 10 s timeout). Source reads go
  through `lm.tools.read_code` (repo sandbox).
- Streaming: prose tokens stream as they decode. A reply that turns out to be a tool action is shown as a
  collapsible step: caption, the Cypher (highlighted), row count or error, wall time, expandable rows.
- Citations: `file:line` patterns in the answer are linked only if that file exists in the run's repo /
  graph. A cited location that never appeared in the question or a tool result is marked "not from a
  lookup" rather than hidden — the user sees when the model is guessing.
- "Ask about this" on a finding opens chat with that finding pinned as context.
- Starter questions are built from the run's real findings by template (e.g. "Why was lead 3 rejected?",
  "How does input reach `<file>:<line>`?", "What calls `<function>`?"). No findings → generic graph
  questions; no graph → chat is disabled with the reason.
- Token counts and timings shown per step are the measured `GenResult` values.

### 7.6 Replay

- Any run directory with `progress.jsonl` (+ optional `verdicts.json`, `run.json`) is replayable.
  Events are re-emitted with their recorded gaps at 1×, 4×, 16× or instantly. The UI shows a "REPLAY"
  marker and the original run date at all times.
- `examples/apiserver/`: the real 2026-09-20 `progress.jsonl` and the real verdicts, copied in
  (not regenerated). It resolves to scan `b04d0891…` and the kubernetes fixture when both are present;
  otherwise code/graph/chat show "not available on this machine".
- Old logs with events that lack `ts`: such an event is emitted right after the previous timestamped
  one (no invented gap), and the phase's duration is still the real first-to-last timestamp. Queries that
  carry no `lead` are listed as "verification queries (not attributed to a lead)", never guessed.
- Example artifacts are copied from the `orion` worktree, byte for byte: the run's `progress.jsonl`,
  `apiserver-verdicts.json` (the only verdicts for that run), and `examples/apex/*`. `fixtures/` is
  git-ignored; the builder symlinks `orion-ui/fixtures` to `../orion/fixtures`.
- Source drift check: the graph stores each call's `code`. When the code viewer opens a graph node whose
  stored `code` is not on that line of the checkout, it shows "source differs from the scanned commit".
- `examples/apex/`: importer for the timestamp-less `report.log` → events without `ts`. Replays at a
  fixed step interval, labelled "original timing not recorded"; only durations printed in the log are
  shown as timings.

### 7.7 Screens

One shell: a slim left rail (Scans, Findings, Graph, Interrogate), a top bar with the repo name, scan
status and ⌘K, and a right-hand Interrogate panel that can be docked beside any view or opened full width.

```
┌──┬───────────────────────────────────────────────────────┬────────────────────┐
│◎ │ apiserver · go · b04d089   ● complete 14m 02s    ⌘K   │ Interrogate        │
│▤ ├──────────────────────────┬────────────────────────────┤ ┌ lead 3 pinned ─┐ │
│⌥ │ Findings  5 ✓ 3 ✕        │ lead 3 · CONFIRM · LOW     │ You: why …       │
│✦ │ ▸ CONFIRM  egress_sel…   │ claim / reason / evidence  │ ▸ run_cypher 4r  │
│  │ ▸ CONFIRM  …             │ ┌ code  file.go:300 ─────┐ │ ▸ read_code      │
│  │ ▸ REJECT   …             │ │ 298 …                  │ │ Orion: … f.go:300│
│  │                          │ │ 300 ▌sink line         │ │                  │
│  │                          │ └────────────────────────┘ │ [ ask…        ⏎ ]│
│  │                          │ [Graph] [Cypher] [Ask]     │                    │
└──┴──────────────────────────┴────────────────────────────┴────────────────────┘
```

- Engine availability is real, per language: the builder checks which Joern frontends the `lm` engine
  actually completes on (its code index covers JS/TS/Python/Java only) and Connect disables `lm` with the
  reason for languages where it does not. E2E test 3 uses a JS/TS/Python repo.
- **Connect**: one input (path or git URL), detected languages with their marker files, the ambiguity
  warning when there are several, engine choice (`lm` default; `claude` labelled "uses the Claude CLI —
  adds an independent verifier"), recent runs and example replays below.
- **Live scan**: four phases (build → reachability/precompute → discovery → verification) as a timeline
  whose durations come from event timestamps; node/edge counts appear when the build reports them; a live
  event log; Stop. A phase with no events yet shows as waiting, never a percentage.
- **Findings**: ranked list + detail (claim, verdict + reasoning, evidence, "Cypher that grounded it" —
  the queries quoted in `lead.evidence` / `verdict.evidence` and the run's logged queries for that lead).
  Filters by verdict. ERROR verdicts are shown as verifier failures with the real error text.
- **Graph**, **Interrogate**: §7.4, §7.5. **Replay** is the scan screen driven from a file.
- Keyboard: ⌘K palette (jump to finding / file / ask a question), `j`/`k` in lists, `g f` / `g g` / `g i`
  to switch views, `Esc` closes panels.

Look: dark, dense, precise; a distinctive type pairing and one accent colour; monospace code with Shiki
highlighting; motion limited to state changes. The visual direction is set with the `frontend-design`
skill at build time and shown to Krish as a first screen before the rest is styled.

### 7.8 States that must be honest

No Neo4j; no model directory; scan failed (show the CLI's stderr tail); scan stopped; zero findings
("0 candidate leads" with the real flow count); graph missing for a replay; source missing; model output
that is neither an action nor an answer (shown raw, marked malformed); context overflow.

## 8. Testing and done

- Backend test-first with pytest, token-free: run parsing, phase timing derivation, replay pacing,
  location extraction, finding ranking parity with `report.render`, graph element building (stubbed DB),
  chat loop with a scripted `generate` (tool call, embedded action, malformed, budget, overflow),
  scan process start/stop with a fake CLI. Existing suites stay green.
- Frontend: Vitest for the stream reducers and citation parsing.
- End to end in a real browser (Playwright): (1) apiserver replay at 16× through to findings, a code-context graph, an attack path drawn
  from a real candidate flow, and code; (2) a live chat with the real `orion-lm-base` on the apiserver scan, including a tool step and a
  clicked citation; (3) a real live scan with `--engine lm` on a small real repo, with Stop exercised
  once; (4) apex log-only replay. Screenshots at 1920×1080.
- Done = all four pass, and the 5-question chat check has been re-run and reported as measured.

## 9. Left to the builder

File layout inside `orion/ui/static` and the frontend source dir (`ui/`), state library, exact SSE event
payloads, component breakdown, the chat prompt's first draft, the regex for locations, dagre settings,
the palette's fuzzy matching.

## 10. Risks

- Chat quality: a 4B model at 4/5 on a tiny spike will sometimes be wrong. The UI's defence is
  visibility (every query shown, ungrounded citations marked), not a claim of correctness.
- Latency: 7–49 s per question measured. Streaming and visible steps make it watchable; replay speed
  does not apply to chat.
- Memory: Neo4j (3 GB) + chat model (~2.2 GB on disk) fit; a live `lm` scan needs the chat model unloaded.

## 11. Calls made by Claude (check these)

1. **No severity score.** Nothing in Orion produces one; the list ranks exactly as the CLI report does and
   shows verdict, confidence and blast radius. Alternative if you want the column: a fixed, documented
   sink-class → severity table, shown only where a lead has a CWE or sink category.
2. Demo/replay repo is the kubernetes apiserver run; apex is a log-only replay. **Krish, 2026-11-27:** no
   second demo run for now; he will bring a test repo later. The attack-path graph is still built and
   verified now, against the apiserver scan's real candidate flows (§7.4), and lights up for findings as
   soon as a run has anchored leads (`engine=lm`, or Claude shape A).
3. Scans run as a child `orion scan` process; one at a time; chat model unloaded during a scan.
4. Chat uses its own loop next to the prompter (the prompter's contract is "end with final leads");
   the trained formats and system prompt are untouched.
5. Ungrounded citations are marked, not hidden.
6. Git URL clones go to `.orion/repos/` (git-ignored).
7. Verifier progress events gain `ts` / `phase` / `lead` (§7.2 item 5); old logs replay without invented gaps.
8. `lm` is offered only for languages it really completes on; a source-drift warning in the code viewer.
