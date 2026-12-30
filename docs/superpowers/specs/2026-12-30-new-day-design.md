# Orion "new day": an agent loop over a security-aware code graph

Date: 2026-12-30. Branch: `new-day` (cut from `main` at `b8e2f92`). Status: **reviewed against the code on 2026-12-30; Krish asked for the build plans.**

Decisions are marked **(Krish)** when he chose them and **(Claude's call)** when Claude filled a gap.
Claude's calls are open to correction.

## 1. Intent

Turn Orion into an open-source, finished product **(Krish)**: a code-security tool where an agent
works over two stores, the code graph and the vector index, to do three jobs:

1. **Chat**: a person asks about a scanned repo and gets a cited answer.
2. **Scan**: Orion investigates candidate vulnerabilities on its own and reports verified findings.
3. **PR review**: in CI, Orion reports what a pull request changed security-wise.

Why: Krish sees an agent that moves between structured relationships and code text, over a graph
that is easy to walk, as the strongest defensive setup. Today only the Claude engine works that way.
The local paths judge a fixed list or answer with two tools, and the graph is hard for a small model
to query correctly.

## 2. Goals, non-goals, anti-goals

**Goals**

- One agent harness, driven by any model, shared by chat, scan and PR review.
- A graph a 4B model can navigate: ready-made tools first, raw Cypher as a fallback **(Krish)**.
- A security overlay on the graph: roles, flows, findings, and zoom levels **(Krish)**.
- A graph that updates per changed file, so Orion fits CI/CD **(Krish)**.
- A new front end, built from scratch, findings first, light and easy to use **(Krish)**.
- Works for anyone: local Qwen by default, or any model or API the user points it at **(Krish)**.
- Apache-2.0 licence **(Krish)**.

**Non-goals (this work)**

- No model training. The harness drives base Qwen3.5-4B **(Krish)**. Train later only if measured
  failures call for it.
- No scored eval runs, no pre-registration tag, no change to the existing eval arms.
- No change to the Claude engine (`claude -p` fleet and verifier).
- No Windows support promise. macOS and Linux only **(Claude's call)**.
- Not importing the parked team merge in `orion-sync`.
- Real-CVE validation and retrieval scoring (Krish's test layers 3 and 4) come after this build.
  This work ships layers 1 and 2 and leaves the hooks for 3 and 4.

**Anti-goals: these make it a failure even if it runs**

- A rename or removal in the existing graph schema. C1 was trained with `orion/lm/schema_card.txt`
  in its prompt, and the FLOWS_TO checks (217 NodeGoat, 1075 PyGoat) must not move.
- Any change in what `orion scan --engine lm` or `--engine claude` is given. Concretely: no edit to
  Claude-path code or prompts, and these stay identical: the FLOWS_TO edges, the `CandidateFlow` set
  and `rank`, the `Chunk` nodes, and the output of the `get_schema` tool.
- Code leaving the machine without the user having chosen a remote model.
- An agent answer or finding that cites a location no tool result showed.
- A UI that is crowded, themed, or hides the findings. See the taste notes in section 9.

## 3. What exists today (the starting point)

- **Graph**: Neo4j Community in Docker. Nodes `CpgFile`, `CpgMethod`, `CpgCall`, `CpgParameter`,
  `CpgReturn`, `CpgModule`, `EntryPoint`, `Dependency`, `CandidateFlow`. Edges `CONTAINS_CALL`,
  `RESOLVES_TO`, `DEFINED_IN`, `FLOWS_TO`, `ENTERS_AT`. Every node and edge carries `scan_id`.
- **Vector store**: the same Neo4j. `Chunk {scan_id, file, span, text, embedding}` nodes with a
  native vector index (`orion/embed.py`). Chunks have **no edge** to functions.
- **Build**: `orion/graph_build.py`. Joern parses the whole repo, `orion/graph/stream_build.py`
  reads it per function, `taint_summary.py` stitches data flow, `reachability.py` and `pathfind.py`
  add reachability, centrality and up to 300 ranked `CandidateFlow` nodes, `persist.py` clears the
  scan and writes it.
- **Local model**: `orion/lm/model.py` (`MlxModel`, `LlamaCppModel`, one seam:
  `generate(messages) -> GenResult`), `orion/lm/tools.py` (`run_cypher` with a strict scope check,
  `read_code` with a repo sandbox), `orion/lm/prompter.py` (the judge loop).
- **Chat**: `orion/ui/chat.py` on branch `feat/ui` only. Tools are `run_cypher` and `read_code`,
  six tool calls at most. A five-question spike on 2026-11-27 had base Qwen at 4 of 5 correct and
  the fine-tune at 2 of 5 (`docs/superpowers/specs/2026-11-27-orion-ui-design.md` section 5 on
  `feat/ui`). That is a signal, not an accuracy claim.
- **Web app server**: `orion/ui/{server,runs,scanproc,findings,graphview,code,repo}.py` and their
  tests, on `feat/ui` only, never pushed.

Known weaknesses this design addresses (from the 2026-12-30 review):

| Weakness | Addressed by |
|---|---|
| Candidate path is a JSON string, not edges | Flow level, section 5.3 |
| Sources are encoded as FLOWS_TO self-loops | Role level, section 5.2 |
| Sinks matched by substring over the whole call text | Match kind recorded, section 5.2 |
| No sanitizers, no guards | Role level, section 5.2 |
| Function end line dropped | Section 5.1 |
| Chunks not linked to functions | Section 5.1 |
| Scan scope not enforced on every path | Section 6.4, for the new harness. The Claude path is left as it is. |
| Full rebuild on every commit | Section 8.3 |

## 4. Approaches

**How the model reaches the graph**

| Approach | Trade-off | Outcome |
|---|---|---|
| Raw Cypher only | Most flexible. A 4B model picks a wrong edge and gets a wrong answer with no error. | Rejected |
| Ready-made tools only | Cannot go wrong on the query. Cannot ask anything unplanned. | Rejected |
| **Ready-made tools plus Cypher fallback** | Slightly more to build. | **Chosen (Krish)** |

**How the graph changes**

| Approach | Trade-off | Outcome |
|---|---|---|
| Free redesign, retrain after | Best schema, invalidates C1 and the flow checks. | Rejected |
| **Add-only overlay** | Some awkward names stay. Nothing existing breaks. | **Chosen (Krish)** |

**How the work is built**

| Approach | Trade-off | Outcome |
|---|---|---|
| Three sessions at once | Fastest start, sessions overwrite each other's shared files. | Rejected |
| **Foundation first, then four in parallel** | One session of waiting. No collisions. | **Chosen (Krish)** |

**How the graph is updated**

| Approach | Trade-off | Outcome |
|---|---|---|
| Cache and re-stitch after a full parse | Safe, saves little parse time. | Fallback path |
| Diff report over two full builds | Simple, slow in CI. | Fallback path |
| **True per-file parse** | Fastest. Joern resolves calls and types across the repo, so one file alone can parse differently. | **Chosen (Krish)**, with the safety net in 8.3 **(Claude's call)** |

## 5. The overlay schema (foundation)

Four levels on top of the code graph, plus zoom levels. Everything here is new labels, new edges or
new properties. Nothing existing is renamed, removed or re-ranked.

**The overlay is its own stage (Claude's call, from the code review).** `tests/test_schema_contract.py`
requires the built batch to match the schema text in the Claude prompts exactly, and `persist` clears
only `NODE_KEY` labels. So the overlay never goes through the batch or `NODE_KEY`. It is computed in
memory from the build's own data and written after `persist` by a separate writer with its own label
list and its own clear, the way `orion/runtime/writeback.py` adds runtime facts. `GraphDB.schema()`
hides overlay labels and overlay property names, as it already hides `OrionScan`, so `get_schema`
returns exactly what it returns today. A scan built before this work has no overlay; tools say so and
name the rebuild command.

```
Level 3  Finding    a verdict on one flow or one entry point
Level 2  Flow       source -> steps -> sink, with any sanitizer or guard on the way
Level 1  Roles      each call tagged as source, sink, sanitizer; guards on entry points
Level 0  Code       file -> function -> call      (today's graph, plus three small additions)
```

### 5.1 Level 0 additions

- `CpgMethod.line_end`: Joern has it (`LINE_NUMBER_END`); Orion drops it today.
- `(CpgMethod)-[:HAS_PARAM]->(CpgParameter)`: parameters currently join to nothing.
- `(CpgMethod)-[:HAS_TEXT]->(Chunk)`: the hop from a graph node to its text, matched on file and
  start line. Written by a link step after both `persist` and `embed.index` finish, because they run
  concurrently.
- `Chunk` nodes themselves are not changed. Re-chunking by real span would change what the Claude
  agents' `semantic_search` returns, so it is deferred. The agent reads a whole function through
  `read_function`, which uses `line_end`.

### 5.2 Level 1: roles

Properties on `CpgCall` **(Claude's call: properties, not extra labels, so `persist` and the
Orion-LM query checker need no change)**:

| Property | Meaning |
|---|---|
| `is_source` | True where attacker input enters: exactly the calls with a FLOWS_TO self-loop today. The self-loop edges stay. |
| `sink_category` | The sink class (`code_exec`, `sql`, ...) for every sink call, not only the top 300. |
| `sink_match` | `name` when the hint matches the call's name, `text` when it only matches the full code. |
| `is_sanitizer` | True for known validators, escapers and parameterisers, from a per-profile list. |

Entry points and guards:

- `EntryPoint` gains `http_method` and `route` where the code makes them recoverable.
- New node `Guard {scan_id, uid, kind, name, file_path, line}` with
  `(Guard)-[:GUARDS]->(EntryPoint | Route)`.
- New node `Route {scan_id, uid, http_method, route, guarded, file_path, line}`, one per route
  registration a pack recognises, with `(Route)-[:HANDLED_BY]->(CpgMethod)` when the handler
  resolves. `guarded` comes from the registration's own middleware, decorators or annotations, so
  it is set even when the handler does not resolve. Added 2026-12-30 during the foundation build:
  in a plain Express app the route handlers are arrow functions, which the existing entry-point
  rule skips, so `EntryPoint` alone carried no guard facts there (NodeGoat: 24 entry points, none
  a route handler; 20 registrations, 12 guarded and 8 open). The entry-point rule and the
  `EntryPoint` set are not changed **(Claude's call)**.
- A handler resolves from the site's method reference when it is inline, or by property name when
  exactly one function is assigned to that name. Anything else gets no `HANDLED_BY`.
- A flow's `guarded` uses the routes of its source's function first and the entry-point rule
  otherwise. Several routes on one function: any open route makes it `"false"`, otherwise any
  unknown makes it `"unknown"`, otherwise `"true"`.
- Version one recognises route middleware (Express), decorators (Flask, Django) and annotations
  (Spring). Other stacks get no guards and are reported as "guards unknown", never as "unguarded"
  **(Claude's call)**.

All role knowledge lives in `orion/graph/profiles.py`, the existing single home for framework
knowledge, with two limits from the code review:

- **No new selectable profiles.** `select_profile` still returns only EXPRESS or GENERIC, because the
  recorded profile name decides whether a scan can be reused. Guards and sanitizers come from
  framework packs chosen by repo markers, held beside the profiles.
- **Roles use one wide sink vocabulary** (the profile's own hints, the extended `LM_SINK_HINTS`, and
  SQL for every stack), so a call is tagged as a sink even when the build's own profile would not
  have made a flow to it. Which flows exist is still decided by the build profile, unchanged.

### 5.3 Level 2: flows

`CandidateFlow` keeps every existing property, including `rank` and `path_uids`. Added:

- `(CandidateFlow)-[:STARTS_AT]->(CpgCall)`, `(CandidateFlow)-[:ENDS_AT]->(CpgCall)`,
  `(CandidateFlow)-[:STEP {i}]->(CpgCall)` for every call on the path.
- `sanitized` (a step is a sanitizer), `guarded` (`true`, `false` or `unknown`, from the entry point
  that reaches the source), `sink_match`, and `source_kind`: `tainted` when the flow starts at an
  `is_source` call, `entry` when it starts at a call that merely sits inside an entry-point function
  (today's path search starts from both).
- FLOWS_TO edges keep `arg_index` and gain `provenance` (`proven` within one function, `inferred`
  across functions). Orion computes this today and throws it away.

`rank` is not changed, so `--engine lm` sees the same top 50. A better ranking is a later, separate
decision that needs measurement first.

### 5.4 Level 3: findings

New node `Finding {scan_id, uid, run_id, engine, decision, title, reason, cwe, file, function,
line, created}` with `(Finding)-[:ABOUT]->(CandidateFlow)` and `(Finding)-[:AT]->(CpgCall)` where
they resolve. Written after a scan by its own writer, the way `orion/runtime/writeback.py` adds
runtime facts. `verdicts.json` in the run folder stays the record of truth; the graph copy makes
findings queryable. A finding keeps its own location properties so it survives a rebuild that
replaces the nodes it pointed at.

### 5.5 Zoom levels

- New nodes `Repo` and `Folder`, with `(Repo)-[:CONTAINS]->(Folder)` and
  `(Folder)-[:CONTAINS]->(Folder | CpgFile)`.
- Each of `Repo`, `Folder`, `CpgFile` and `CpgMethod` carries rolled-up counts: functions, entry
  points, unguarded entry points, routes, unguarded routes, sources, sinks by category, flows,
  findings. Entry-point counts count `EntryPoint` nodes only; routes are counted beside them
  (`n_routes`, `n_routes_unguarded`, `n_routes_guard_unknown`).
- Each carries a one-line `summary` built from those counts by a template. No model runs at build
  time **(Claude's call)**: the build stays deterministic and free, and CI needs no model to build.

### 5.6 Housekeeping

- New labels that carry `scan_id` are added to `scans.SCAN_LABELS`, so scan deletion and `orion gc`
  cover them.
- The Claude engine's prompts (`orion/strategies.py`, `orion/verify.py`) are not edited. The new
  properties are simply there if an agent queries them.
- `orion/lm/schema_card.txt` is not edited. The agent harness has its own schema card.

## 6. The agent harness (foundation)

New package `orion/agent/`. It generalises the two existing loops (`orion/lm/prompter.py`,
`orion/ui/chat.py`) without changing the prompter, which the `lm` engine and training still use.

### 6.1 Models

One seam, the existing one: `generate(messages) -> GenResult`. Three adapters:

- local MLX (the existing `MlxModel`), the default on Apple silicon **(Krish: local default)**;
- local llama.cpp (the existing `LlamaCppModel`);
- a new adapter for any OpenAI-compatible endpoint, which covers llama.cpp server, Ollama,
  LM Studio, vLLM and hosted APIs **(Claude's call on the interface; Krish chose pluggable
  everywhere)**.

Configuration is by environment or a config file: endpoint URL, model name, API key. Keys are read
from the environment only and never logged. This relaxes the earlier rule "no Claude or Ollama in
the model path" for users who opt in; the default install stays fully local.

### 6.2 Tools

About ten ready-made tools, each a tested query with a fixed, small result shape:

| Tool | Answers |
|---|---|
| `overview(path)` | The zoom-level summary and counts for the repo, a folder or a file |
| `find_function(name)` | Functions matching a name, with file and lines |
| `callers(function)` / `callees(function)` | Who calls it, what it calls |
| `entry_points(filter)` | Routes and entry points (`kind` is `route` or `entry`; a handler never appears twice), optionally only unguarded ones |
| `sinks(category)` | Sink calls of a class, name-matched by default |
| `flows(filter)` / `flow(id)` | Candidate flows, and one flow's full path with roles |
| `findings(filter)` | Findings already recorded for this scan |
| `search_code(text)` | Nearest code chunks by meaning, each linked to its function |
| `read_function(function)` / `read_code(file, start, end)` | Source text, sandboxed to the repo |
| `run_cypher(query)` | The fallback, through the existing strict checker in `orion/lm/tools.py` |

The same tools are also exposed through the existing MCP server (`orion/mcp_server.py`) as
additions, so any MCP-capable assistant can use Orion's graph **(Claude's call)**.

### 6.3 The loop

- The model's turn is one JSON action or a final answer, the protocol the prompter already uses.
  The local model's constrained decoding is locked to the prompter's three actions, so the harness
  decodes unconstrained and validates each reply itself, as the current chat loop does.
- The loop owns the context budget: it trims old tool results, keeps the task and the latest
  evidence, and forces a final answer before the model's limit.
- Every step is logged (tool, arguments, result size, tokens, seconds) to the run folder.
- A reply that is neither a valid action nor an answer gets an error turn; after a small number of
  these the loop stops and says so. It never invents a result.

### 6.4 Safety rules

- Ready-made tools bind `scan_id` themselves, so they cannot read another scan. In the harness the
  Cypher fallback always goes through the strict checker. The MCP server's existing `run_cypher`,
  which the Claude engine uses, is left as it is; the new tools added to MCP bind `scan_id`
  themselves.
- Repo text is untrusted. It reaches the model only as quoted tool results, and nothing in it is
  treated as an instruction.
- A remote endpoint means code snippets leave the machine. Orion states this once when a remote
  model is configured and shows the active model in the UI and CLI.
- Citations are checked: a file and line in a final answer must appear in that session's tool
  results, or it is marked ungrounded.

## 7. Quality checks (foundation)

Krish's test layers 1 and 2 ship with the overlay.

- **Layer 1, structure**: `orion check --scan-id` runs invariants: every flow step resolves to a
  call, consecutive steps have a FLOWS_TO edge, no edge joins two scans, every `HAS_TEXT` target
  exists, counts roll up correctly, and two builds of one commit match. It also reports the share
  of calls with no containing function.
- **Layer 2, flow micro-benchmarks**: small hand-written programs in JavaScript, Python and Java,
  each with a hand-written expected answer: direct flow, through a helper, through a callback,
  sanitized, constant input, guarded route, unguarded route. The suite reports a pass rate per
  pattern. Failures are recorded as known gaps, not hidden and not required to be zero.
- The build session drafts the programs and expected answers and marks them `draft`. They count as
  the benchmark only after Krish has reviewed them **(Claude's call; Krish wrote gold data himself
  on earlier tracks)**. The same holds for the chat question set in 8.1.
- The FLOWS_TO checks (217 and 1075) stay as they are.

## 8. The three jobs

Each job is built in its own session on top of the foundation. This section fixes what each must
deliver; the build plans give the steps.

### 8.1 Chat

- `orion ask "<question>" --scan-id <id>` and the server's chat endpoint both run the harness.
- All tools from 6.2 are available. Sessions are saved to the run folder and can be resumed.
- Answers show their steps and cite file and line. Ungrounded citations are marked.
- `orion/ui/chat.py`'s own loop is replaced by the harness; its session files and SSE events keep
  their shape so the server contract holds.

### 8.2 Scan

- A new engine, `orion scan --engine agent` **(Claude's call: new, beside `lm` and `claude`, so
  eval arms and C1 are untouched)**.
- It builds with the extended sink profile, the same graph the `lm` engine uses, so one build
  serves both.
- Work list: the top candidate flows, plus unguarded entry points, which gives access-control bugs
  a way in that the `lm` engine does not have.
- For each item the agent investigates with the tools under a step and token budget, then gives a
  lead with evidence.
- Each lead is then checked by a second pass with a fresh context that sees only the lead, not the
  first pass's reasoning. This keeps Orion's rule that the finder never grades its own work.
  Verdicts are CONFIRM, REJECT or INCONCLUSIVE; a failed call is ERROR, never a silent CONFIRM.
- Where the fine-tuned model is given, it judges the flows first, in its own pass, and its verdict
  travels with each work item as one more signal **(Claude's call, optional)**. It runs before the
  agent's model loads, so two models are never in memory together.
- Output is the existing contract (`Lead`, `Verdict`, `progress.jsonl`, `verdicts.json`), plus
  `Finding` nodes.

### 8.3 PR review and the incremental graph

- `orion review --base <ref> --head <ref>` compares two graphs and reports: new entry points, newly
  unguarded entry points, new flows, removed sanitizers or guards, new sinks.
- Cross-scan identity cannot use `uid`, which hashes `scan_id`. It uses file, diff-mapped line and
  call name. `train/fixmap.py` has such a matcher, but it imports from `train/` and `eval/`, which
  `orion/` must not. The matcher and the diff parsing are written again inside `orion/`;
  `train/fixmap.py` is left alone.
- Output: a readable report for the pull request, SARIF for code scanning, and an exit code a
  pipeline can gate on. With a model configured, the agent explains each change; without one, the
  report is the deterministic diff alone.
- A GitHub Action and a container image run it in CI, with Neo4j as a service.

Incremental build **(Krish chose true per-file parse)**:

- Parse only changed files, replace those functions' segments in a per-repo cache, re-link calls
  across files, re-summarise only changed functions, then re-run the global stitch and the
  precompute.
- **Each commit still gets its own full graph in Neo4j (Claude's call, from the code review).** A
  scan's identity is the repo path plus the commit, and every node id is derived from it, so there
  is no older graph to patch. The saving is in parsing and summarising, which is where the time
  goes. What carries over between runs is the cache, keyed by a stable repo identity and each
  file's content, never by path on disk.
- In CI the database starts empty. `orion review` builds the base graph from the cache and the head
  graph from the cache plus the changed files. The pipeline keeps the cache between runs.
- Safety net **(Claude's call)**:
  - **Parity check**: on the test repos, the incremental graph must equal a full rebuild.
  - **Automatic fallback**: Orion does a full rebuild when a change is one per-file parsing cannot
    see correctly (for example a changed import surface or a moved file), and on a schedule.
  - **Java starts on the fallback**, because its type resolution depends most on the whole repo.
  - If parity cannot be reached for a language, that language stays on "cache and re-stitch" and
    the report says so. Speed never wins over a correct graph.

## 9. The web app

**(Krish)** Built from scratch. Lightweight components and screens, the important items visible,
easy and intuitive. Findings first.

- **Reused**: everything committed on `feat/ui` except its front end: the server modules (run
  store, scan process control, findings views, graph view data, code windows, repo inspection), the
  changes they need in `orion/cli.py`, `orion/lm/model.py` and `orion/verify.py`, and their tests.
- The `orion-ui` worktree also holds uncommitted work. Its restyle of the old front end is left
  where it is. Its five server-side fixes (`orion/cli.py`, `orion/ui/runs.py`, `orion/ui/scanproc.py`
  and two test files) are real bug fixes and are copied across **(Claude's call)**. Nothing in that
  worktree is modified.
- **New**: every screen. Same stack as before (React, Vite, TypeScript) **(Claude's call)**.
- **Screens**: Findings (home: ranked list, verdict, where, one-line why), Finding detail (code,
  path, explanation, ask about it), Ask, Graph (zoom levels with counts), Review (PR results),
  Connect and scan, Settings (model).

```
+--------------------------------------------------------------+
| Orion   repo-name @ commit        model: local Qwen     Scan |
+-----------+--------------------------------------------------+
| Findings  |  12 findings   3 confirmed  2 unclear  7 rejected |
| Ask       |--------------------------------------------------|
| Graph     |  CONFIRMED  SQL injection   routes/user.js:42     |
| Review    |             input reaches db.query unsanitised    |
| Settings  |  CONFIRMED  Missing auth    api/admin.py:17       |
|           |  UNCLEAR    Path traversal  files/read.js:88      |
+-----------+--------------------------------------------------+
```

- **Taste, from Krish's earlier feedback**: plain product look, neutral greys with one accent,
  colour only for meaning, a soft sans at 15px or larger, generous spacing, a labelled sidebar,
  graph nodes as readable cards, no decorative art.
- **Process**: the UI session produces mockups of every screen first. Krish approves them before
  any screen is built. Two earlier UI rounds were rejected, so this gate is not optional.
- The server gains endpoints for zoom-level overviews, agent chat, review results and model
  settings. The API contract is written into the UI build plan so the UI session never edits agent
  code.

## 10. Finishing as a product

- `LICENSE` (Apache-2.0) and `NOTICE` are added on `new-day` at the start.
- **Open question for Krish**: parts of Orion are forked from sentryV2 and some commits are by
  teammates. Relicensing their work needs their agreement. Krish confirms this before the final
  merge to `main`.
- Install: one documented path for macOS and Linux (Python package, Docker Compose for Neo4j, a
  Joern install step), plus `orion doctor` to check the setup.
- The default local model is fetched by an explicit command, `orion model pull`, never silently.
  On Linux there is no bundled default: the user pulls a model for llama.cpp or sets an endpoint
  **(Claude's call)**. Publishing the fine-tuned model is out of scope.
- After the four jobs merge, the coordinating session does the closing work on `new-day`: the
  README rewrite, a full test run, the FLOWS_TO checks, and the licence confirmation below.
- The README is rewritten for a new user after the four jobs land.
- `pyproject.toml` lists the new packages, which the current `packages` list would otherwise miss.

## 11. How the work is built and merged

Krish asked for this to be written down and kept light: about 7 out of 10 on strictness.

**Order**

1. `new-day` gets this design, the five build plans, the licence and the reusable server code.
2. **Foundation** session: overlay schema, harness, tools, quality checks.
3. After the foundation merges, four sessions in parallel: **chat**, **scan**, **PR review**
   (with the incremental graph), **UI**.
4. One final pull request takes `new-day` into `main`.

**Branches and worktrees**

| Session | Branch | Mostly touches |
|---|---|---|
| Foundation | `new-day-foundation` | `orion/graph/`, `orion/agent/`, `orion/embed.py`, `tests/` |
| Chat | `new-day-chat` | `orion/agent/chat*`, `orion/ui/chat.py`, `orion/cli.py` (ask) |
| Scan | `new-day-scan` | `orion/agent/scan*`, `orion/cli.py` (engine) |
| PR review | `new-day-pr-review` | `orion/graph/` (incremental, diff), `orion/review/`, CI files |
| UI | `new-day-ui` | `ui/`, `orion/ui/server.py` |

Each session works in its own worktree. All sessions use model Fable 5.2 at medium effort
**(Krish)**.

**Rules**

- A session pushes its branch to `krish` and opens a pull request into `new-day`. Never push to
  `origin`.
- A pull request merges into `new-day` when the token-free test suite passes on that branch, run by
  the session. The session merges it itself, with a merge commit, never a squash **(Krish: auto
  into `new-day`)**.
- Only Krish merges `new-day` into `main`.
- No AI attribution in commits or pull requests, as the repo's `CLAUDE.md` already requires.
- Before merging, a session brings its branch up to date with `new-day`. If that produces a
  conflict it cannot resolve cleanly within its own files, it stops and asks.
- Three files are shared by several sessions: `orion/cli.py`, `orion/ui/server.py` and
  `pyproject.toml`. Sessions add to them in their own clearly separated blocks and do not reformat
  what is already there.
- A session that needs a change to the foundation's code makes the smallest change that works and
  says so in its pull request.
- Anything that would break an anti-goal in section 2 stops the session, whatever the plan says.

## 12. Left to the builders

- Exact property and tool names, as long as the meanings above hold and nothing existing is renamed.
- The sanitizer and guard lists per profile, starting from the stacks named in 5.2.
- How the harness trims context, and its step and token budgets.
- Whether the remote adapter uses the endpoint's native tool calling or Orion's JSON action text.
- The cache format for the incremental build.
- Component structure and state handling in the new front end.

## 13. Risks

| Risk | Handling |
|---|---|
| A 4B model navigates poorly even with tools | Tools carry the load; measure on a fixed question set; pluggable models are the escape hatch. |
| Per-file parse does not match a full rebuild | Parity check, automatic fallback, per-language opt-in (8.3). |
| Overlay roles are wrong on unfamiliar frameworks | `sink_match` and "guards unknown" keep uncertainty visible; layer 2 measures it. |
| Local memory on a 16 GB machine | One model loaded at a time; Joern and a model are never resident together, as today. |
| Remote models see private code | Explicit opt-in and a visible active-model indicator (6.4). |
| The UI is rejected a third time | Mockups approved before any screen is built (section 9). |
| Graph quality is still unmeasured on real CVEs | Layers 1 and 2 now; layers 3 and 4 are the first work after this build. |
