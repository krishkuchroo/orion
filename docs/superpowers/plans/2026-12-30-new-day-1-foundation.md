# New Day 1: Foundation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add the security overlay to Orion's graph and a model-agnostic agent harness with ready-made graph tools, so the chat, scan, PR review and UI sessions can build on them.

**Architecture:** The overlay is a separate stage. It is computed in memory from the build's batch and envelope and written after `persist` by its own writer, so the batch, `NODE_KEY` and the Claude prompts stay untouched. The harness lives in a new `orion/agent/` package: model adapters behind the existing `generate(messages) -> GenResult` seam, a tool registry of tested queries, and one loop that chat and scan both drive.

**Tech Stack:** Python 3.12, Neo4j 5 Community (driver `neo4j>=5`), Joern, pytest, FastMCP. No new runtime dependency: the remote model adapter uses `urllib`.

**Spec:** `docs/superpowers/specs/2026-12-30-new-day-design.md` (sections 5, 6, 7, 10, 11).

## Global Constraints

- Branch `new-day-foundation`, cut from `new-day`, in its own worktree. Pull request into `new-day`. Push only to remote `krish`, never `origin`.
- No AI attribution in commits or pull requests (repo `CLAUDE.md`).
- Nothing existing is renamed, removed or re-ranked. `NODE_KEY`, `strategies.SCHEMA`, `verify._SCHEMA_BLOCK`, `orion/lm/schema_card.txt`, `orion/lm/system_prompt.txt` and `orion/lm/prompter.py` are not edited.
- These stay identical: FLOWS_TO edges, the `CandidateFlow` set and `rank`, `Chunk` nodes, the `get_schema` tool's output.
- These tests pass unmodified at every commit: `tests/test_schema_contract.py`, `tests/test_stream_build.py` (217 NodeGoat, 1075 PyGoat), everything under `tests/golden/`.
- Token-free suite command: `./.venv/bin/python -m pytest -m "not slow" -q`. It must be green before every commit.
- Live tests use the existing guard fixtures in `tests/conftest.py` (`live_neo4j`, `live_neo4j_writes`). Never write to Neo4j from an unguarded test.
- Repo text is untrusted. Every repo-derived string that reaches a model goes through `orion.lm.format._s` or `code_block`.
- API keys come from the environment only and are never logged or written to a run folder.
- macOS and Linux only.

## Review Focus

1. A scan built before this work (no overlay): every tool returns `{"error": "this scan has no overlay; rebuild it with: orion scan <repo>"}` and never an empty success. Test in Task 9.
2. A repo in a stack with no guard pack: `guarded` is `"unknown"` everywhere and `n_unguarded` is 0, never "unguarded". Test in Task 4.
3. A remote endpoint that returns no `usage` block: step logs record tokens as `null`, the loop still enforces its budget. Test in Task 10.
4. A model reply that is neither an action nor an answer, repeated: the loop stops with an error after `max_missteps`, with no invented result. Test in Task 11.
5. A function name that matches several functions: the tool returns an error listing the candidates, not the first match. Test in Task 9.

---

### Task 1: Prepare the branch

**Files:**
- Create: `LICENSE`, `NOTICE`
- Modify: `pyproject.toml`, `CLAUDE.md`
- Bring over: commits from `feat/ui`, five files from the `orion-ui` working tree

**Interfaces:**
- Produces: `orion/ui/` server package and `orion/lm/model.py` with `generate(messages, *, constrain=None, on_token=None, should_stop=None)` and `unload()`.

- [ ] **Step 1: Create the worktree and its local links**

```bash
cd ~/Documents/OrionLutherLeo/orion-new-day
git worktree add ../orion-nd-foundation -b new-day-foundation new-day
cd ../orion-nd-foundation
ln -s ../orion/.venv .venv && ln -s ../orion/fixtures fixtures
printf '.venv\nfixtures\n' >> "$(git rev-parse --git-common-dir)/info/exclude"
```

- [ ] **Step 2: Bring over the committed server code, oldest first, skipping the front-end commit `1f193d9`**

```bash
git cherry-pick a111c74 2a29f49 7c20701 35b1901 60b5280 f7ea9bc 6adc750 e670de0 91358f8 c917932 dd011d1
git ls-files ui orion/ui/static | wc -l      # expected: 0
```

The skipped commit `1f193d9` also changed four things outside the front end. Take those, and nothing else, from it:

```bash
git checkout 1f193d9 -- orion/ui/chat.py orion/ui/chat_prompt.txt tests/test_ui_chat.py examples/apiserver/chat
git commit -m "feat(ui): chat loop changes that shipped with the old front end"
git ls-files ui orion/ui/static | wc -l      # still 0
```

- [ ] **Step 3: Copy the five uncommitted server fixes from the `orion-ui` working tree** (read only there; do not modify that worktree)

```bash
for f in orion/cli.py orion/ui/runs.py orion/ui/scanproc.py tests/test_ui_runs.py tests/test_ui_scanproc.py; do
  cp ../orion-ui/$f $f; done
git commit -am "fix(ui): record a run at start and its end time; log lm steps; unknown phase is None"
```

- [ ] **Step 4: Add the licence.** `LICENSE` is the unmodified Apache-2.0 text from `https://www.apache.org/licenses/LICENSE-2.0.txt`. `NOTICE` has two lines: `Orion` and `Copyright 2026 the Orion authors`. Set `license = "Apache-2.0"` in `pyproject.toml`.

- [ ] **Step 5: Extend `[tool.setuptools] packages`** to `["orion", "orion.graph", "orion.lm", "orion.runtime", "orion.ui", "orion.agent"]` and keep the `ui` extra that the cherry-pick added.

- [ ] **Step 6: Add a `## New day (2026-12-30)` section at the top of `CLAUDE.md`** that names the spec and plans paths and states the Global Constraints above in five bullets.

- [ ] **Step 7: Run the suite and commit**

Run: `./.venv/bin/python -m pytest -m "not slow" -q`
Expected: all pass, none newly skipped compared with `main`.

### Task 2: Role vocabulary

**Files:**
- Modify: `orion/graph/profiles.py` (append only)
- Test: `tests/test_role_vocab.py`

**Interfaces:**
- Produces:
  - `SQL_SINK_HINTS: tuple[str, ...]`
  - `@dataclass(frozen=True) class GuardPack: name: str; kind: str; route_names: tuple[str, ...]; guard_names: tuple[str, ...]` where `kind` is `"middleware" | "decorator" | "annotation"`
  - `@dataclass(frozen=True) class RoleVocab: sink_hints: dict[str, tuple[str, ...]]; sanitizer_hints: tuple[str, ...]; packs: tuple[GuardPack, ...]`
  - `detect_packs(repo_path) -> tuple[GuardPack, ...]`
  - `role_vocab(profile: Profile, repo_path) -> RoleVocab`

- [ ] **Step 1: Write the failing tests**

```python
def test_role_vocab_is_wider_than_the_profile(tmp_path):
    v = profiles.role_vocab(profiles.EXPRESS, tmp_path)
    assert {"code_exec", "nosql", "sql", "path", "ssrf", "deserialize"} <= set(v.sink_hints)
    assert v.sink_hints["code_exec"] == profiles.EXPRESS.sink_hints["code_exec"]   # profile wins a clash

def test_profiles_themselves_are_untouched(tmp_path):
    assert set(profiles.EXPRESS.sink_hints) == {"code_exec", "nosql", "redirect", "render", "log"}
    assert profiles.select_profile(tmp_path).name == "generic"

def test_packs_follow_repo_markers(tmp_path):
    assert profiles.detect_packs(tmp_path) == ()
    (tmp_path / "package.json").write_text('{"dependencies": {"express": "4"}}')
    assert [p.name for p in profiles.detect_packs(tmp_path)] == ["express"]
```

Add one test each for Flask (`flask` in `requirements*.txt`), Django (`django`) and Spring (`spring` in `pom.xml`), asserting pack `kind` is `decorator`, `decorator`, `annotation`.

- [ ] **Step 2: Run to see them fail.** `./.venv/bin/python -m pytest tests/test_role_vocab.py -q` → FAIL, `role_vocab` missing.

- [ ] **Step 3: Implement.** `sink_hints` is `{**LM_SINK_HINTS, "sql": SQL_SINK_HINTS, **GENERIC.sink_hints, **profile.sink_hints}`. Pack contents:

| Pack | `route_names` | `guard_names` |
|---|---|---|
| express | `get post put delete patch all use` | `auth login admin permission jwt token session passport` |
| flask | `route get post put delete` | `login_required roles_required permission_required jwt_required auth` |
| django | `path re_path url` | `login_required permission_required user_passes_test staff_member_required` |
| spring | `GetMapping PostMapping PutMapping DeleteMapping PatchMapping RequestMapping` | `PreAuthorize Secured RolesAllowed` |

`sanitizer_hints` starts as `("escape", "sanitize", "encodeURIComponent", "parseInt", "Number(", "validator.", "bleach.clean", "html.escape", "quote(", "PreparedStatement", "parameterize")`.

- [ ] **Step 4: Run to pass, then commit** as `feat(graph): role vocabulary and guard packs beside the profiles`.

### Task 3: Envelope extras

The overlay needs three facts the envelope does not carry: function end lines, which calls pass a function as an argument, and method annotations. Both build paths must produce them identically.

**Files:**
- Modify: `orion/graph/joern_adapter.py` (`_NODE_PROPS`, `project_graphson`, new uid helpers), `orion/graph/stream_build.py` (pass 1 accumulators, `_write_tables`, `_read_tables`), `orion/graph/joern_scripts/emit_segments.sc` only if a property is omitted at its default
- Test: `tests/test_envelope_extras.py`, existing `tests/test_stream_build.py`

**Interfaces:**
- Produces:
  - Envelope METHOD nodes carry `props["LINE_NUMBER_END"]` (int or absent).
  - `envelope["callback_sites"]: list[dict]`, each `{"call": <joern id>, "method_refs": [full_name, ...], "arg_names": [str, ...]}` for every real call with at least one `METHOD_REF` argument, in argument order.
  - `envelope["method_annotations"]: dict[str, list[str]]`, method `FULL_NAME` to annotation names, sorted.
  - `joern_adapter.call_uid(scan_id: str, props: dict) -> str` and `joern_adapter.param_uid(scan_id: str, props: dict) -> str`, the exact uid rules `normalize` uses today. `normalize` calls them.

- [ ] **Step 1: Write the failing tests** over a small hand-built GraphSON dict (follow the fixture style in `tests/test_taint_summary.py`):

```python
def test_envelope_carries_extras_and_batch_does_not():
    env = joern_adapter.project_graphson(GRAPHSON)
    m = next(n for n in env["nodes"] if n["label"] == "METHOD" and n["props"]["FULL_NAME"] == "a.js::handler")
    assert m["props"]["LINE_NUMBER_END"] == 9
    assert env["callback_sites"] == [{"call": 30, "method_refs": ["a.js::handler"], "arg_names": ["isAuth"]}]
    assert env["method_annotations"] == {}
    batch = joern_adapter.normalize(env, "s" * 40)
    method = next(p for label, p in batch.nodes if label == "CpgMethod" and p["full_name"] == "a.js::handler")
    assert "line_end" not in method and "LINE_NUMBER_END" not in method

def test_uid_helpers_match_normalize():
    env = joern_adapter.project_graphson(GRAPHSON)
    batch = joern_adapter.normalize(env, "s" * 40)
    call = next(n for n in env["nodes"] if n["label"] == "CALL")
    assert joern_adapter.call_uid("s" * 40, call["props"]) in {p["uid"] for l, p in batch.nodes if l == "CpgCall"}
```

- [ ] **Step 2: Run to see them fail.**

- [ ] **Step 3: Implement** in `project_graphson`, then mirror it in `stream_build.build_envelope` pass 1. The stream accumulators must also be saved and reloaded by `_write_tables` / `_read_tables`, or a resumed build loses them.

- [ ] **Step 4: Extend the parity test.** In `tests/test_stream_build.py` add `test_stream_extras_parity` (slow, NodeGoat): the stream envelope's `callback_sites` and `method_annotations` equal the legacy envelope's, and METHOD `LINE_NUMBER_END` values agree for every `FULL_NAME`.

- [ ] **Step 5: Run and commit**

Run: `./.venv/bin/python -m pytest tests/test_envelope_extras.py tests/test_schema_contract.py -q` and, with fixtures present, `./.venv/bin/python -m pytest tests/test_stream_build.py -q -m slow`
Expected: PASS, with FLOWS_TO still 217 and 1075.

### Task 4: Overlay plan, levels 0 and 1

**Files:**
- Create: `orion/graph/overlay.py`
- Test: `tests/test_overlay_roles.py`

**Interfaces:**
- Consumes: `profiles.role_vocab`, `joern_adapter.call_uid`, `joern_adapter.param_uid`, envelope extras.
- Produces:

```python
@dataclass
class OverlayPlan:
    scan_id: str
    method_props: list[dict]     # {"full_name", "line_end", ...counts and "summary" added in Task 6}
    call_props: list[dict]       # {"uid", "is_source", "sink_category", "sink_match", "is_sanitizer"}
    file_props: list[dict]       # {"uid", ...counts, "summary"}
    entry_props: list[dict]      # {"uid", "http_method", "route", "guarded"}
    flow_props: list[dict]       # filled in Task 5
    flows_to_props: list[dict]   # {"src", "dst", "arg_index", "provenance"}
    nodes: list[tuple[str, dict]]                          # Guard, Repo, Folder
    edges: list[tuple[str, str, dict, str, dict, dict]]    # same tuple shape as schema.Batch.edges

def classify_sink(name: str, code: str, hints: dict[str, tuple[str, ...]]) -> tuple[str, str] | None
def build_plan(batch: Batch, envelope: dict, profile: Profile, repo_path: str) -> OverlayPlan
```

Rules the tests pin:

- `classify_sink` returns `(category, "name")` when a hint's last dotted segment, minus a trailing `(`, equals the call's `name` ignoring case. Otherwise `(category, "text")` when `pathfind._classify_sink` would match. Highest severity wins (`pathfind._SINK_SEVERITY`); on a tie `name` beats `text`.
- `is_source` is true exactly for calls with a FLOWS_TO self-loop in the batch.
- `is_sanitizer` is true when a sanitizer hint matches the call name by the `name` rule.
- `HAS_PARAM` edges go from `CpgMethod {full_name}` to `CpgParameter {uid}`, using `param_uid`.
- `flows_to_props` copies `provenance` from every envelope FLOWS_TO edge, keyed by the two call uids and `arg_index`.
- Guards: for each `callback_sites` entry whose call name is in an active pack's `route_names`, the last function argument is the handler. Its `EntryPoint` gets `route` (first string literal in the call's code) and `http_method`. Each earlier argument whose name contains a `guard_names` word becomes a `Guard {uid, kind, name, file_path, line}` with a `GUARDS` edge to that `EntryPoint`. For annotation packs, use `method_annotations` the same way.
- `EntryPoint.guarded` is the string `"true"`, `"false"` or `"unknown"`. It is `"unknown"` for every entry point when no pack is active, and for an entry point no route call was matched to.
- `Guard.uid` is `schema.synthesize_uid(scan_id, "GUARD", file_path, line, 0, name)`.

- [ ] **Step 1: Write the failing tests.** One test per rule above, each on a hand-built batch and envelope. Include:

```python
def test_name_match_beats_text_match():
    hints = {"code_exec": ("exec",), "log": ("log",)}
    assert overlay.classify_sink("exec", "child.exec(cmd)", hints) == ("code_exec", "name")
    assert overlay.classify_sink("execute", "db.execute(q)", hints) == ("code_exec", "text")
    assert overlay.classify_sink("login", "login(user)", hints) == ("log", "text")
    assert overlay.classify_sink("render", "res.render(v)", hints) is None

def test_no_pack_means_guards_unknown(tmp_path):
    plan = overlay.build_plan(BATCH, ENVELOPE, profiles.GENERIC, str(tmp_path))
    assert {e["guarded"] for e in plan.entry_props} == {"unknown"}
    assert not [n for n in plan.nodes if n[0] == "Guard"]
```

- [ ] **Step 2: Run to see them fail.**
- [ ] **Step 3: Implement `orion/graph/overlay.py`.** Pure functions, no Neo4j import. It never mutates `batch`.
- [ ] **Step 4: Run to pass, then commit** as `feat(graph): overlay plan for roles, guards and parameters`.

### Task 5: Overlay plan, flow level

**Files:**
- Modify: `orion/graph/overlay.py`
- Test: `tests/test_overlay_flows.py`

**Interfaces:**
- Produces: `flow_level(flows: list[dict], call_props: dict[str, dict], entry_of: dict[str, dict]) -> tuple[list[dict], list[tuple]]` returning `(flow_props, edges)`. `flows` are `{"uid", "source_uid", "sink_uid", "path_uids": [..]}`. `build_plan` calls it with data from the batch; Task 7 calls it with data read from the graph.

Rules: for each flow emit `STARTS_AT` (to `source_uid`), `ENDS_AT` (to `sink_uid`) and one `STEP {i}` per path uid, `i` from 0. `sanitized` is true when any step except the last has `is_sanitizer`. `source_kind` is `"tainted"` when the source call has `is_source`, else `"entry"`. `sink_match` is the sink call's. `guarded` is the `guarded` value of the entry point whose function contains the source call, or `"unknown"` when there is none.

- [ ] **Step 1: Write the failing tests**, including a flow whose source is not an `is_source` call (`source_kind == "entry"`), a flow through a sanitizer, and a flow with a path uid missing from `call_props` (it gets no `STEP` edge for that uid and the function does not raise).
- [ ] **Step 2: Run to see them fail.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run to pass, then commit** as `feat(graph): overlay flow level`.

### Task 6: Overlay plan, zoom levels

**Files:**
- Modify: `orion/graph/overlay.py`
- Test: `tests/test_overlay_zoom.py`

**Interfaces:**
- Produces: `Repo {scan_id, uid, name}`, `Folder {scan_id, uid, path}` nodes and `CONTAINS` edges in `plan.nodes` / `plan.edges`; count properties on `Repo`, `Folder`, `CpgFile` (via `file_props`) and `CpgMethod` (via `method_props`):
  `n_functions`, `n_entry_points`, `n_unguarded`, `n_guard_unknown`, `n_sources`, `n_sinks`, `n_flows`, `sink_counts` (JSON string, category to count, name-matched sinks only), `summary`.
- `SUMMARY_TEMPLATE = "{n_functions} functions, {n_entry_points} entry points ({n_unguarded} unguarded, {n_guard_unknown} unknown), {n_sinks} sinks, {n_flows} flows"`

Rules: `Repo.name` is the basename of `repo_path`. Folders come from the directory parts of every `CpgFile.file_path`. A folder's counts are the sum of its children. `n_sinks` counts name-matched sinks only. A flow is counted at the file of its sink. Finding counts are not stored; the `overview` tool adds them at query time.

- [ ] **Step 1: Write the failing tests**, including `test_counts_roll_up` (repo count equals the sum over files), `test_summary_uses_the_template`, and `test_plan_is_deterministic`: two `build_plan` calls on the same inputs give equal plans, and every list in the plan is sorted by a key that does not depend on set or dict order.
- [ ] **Step 2: Run to see them fail.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run to pass, then commit** as `feat(graph): overlay zoom levels with rolled-up counts`.

### Task 7: Overlay writer and build wiring

**Files:**
- Create: `orion/graph/overlay_store.py`
- Modify: `orion/graph/scans.py` (`SCAN_LABELS`), `orion/graphdb.py` (`schema()` filter), `orion/graph_build.py` (`build`), `orion/graph/reanalyze.py`, `orion/cli.py` (`--scan-id` path)
- Test: `tests/test_overlay_store.py`, `tests/test_overlay_wiring.py`, existing `tests/test_scan_delete.py`

**Interfaces:**
- Produces:

```python
OVERLAY_LABELS: tuple[str, ...] = ("Guard", "Repo", "Folder", "Finding")
OVERLAY_KEYS: dict[str, tuple[str, ...]]          # each ("scan_id", "uid")
OVERLAY_PROPS: dict[str, tuple[str, ...]]         # base label -> overlay property names
OVERLAY_RELS: tuple[str, ...] = ("HAS_PARAM", "HAS_TEXT", "GUARDS", "STARTS_AT", "ENDS_AT", "STEP", "CONTAINS", "ABOUT", "AT")
def clear(scan_id: str, *, keep_findings: bool = True) -> dict
def write(plan: OverlayPlan) -> dict              # {"counts": {...expected/written...}, "mismatches": [...]}
def link_text(scan_id: str) -> int                # HAS_TEXT edges created
def refresh_flows(scan_id: str) -> dict           # recompute flow level from the graph
def status(scan_id: str) -> str                   # "complete" | "missing" | "error: ..."
```

- `graph_build.build(..., overlay: bool = True)`. After `persist` returns and the `on_batch` thread is joined, it builds the plan, writes it, links text, and passes `overlay=<status>` to `scans.mark_complete`. Any failure is a `build`/`error` event and a recorded status, never a failed build (same contract as `_precompute`).

- [ ] **Step 1: Write the failing token-free tests**

```python
def test_schema_hides_the_overlay(monkeypatch):
    # GraphDB.schema() over fake db.schema rows that include overlay labels and properties
    out = fake_graphdb_schema(rows_with_overlay)
    labels = {tuple(r["nodeLabels"]) for r in out["node_properties"]}
    assert not labels & {("Guard",), ("Repo",), ("Folder",), ("Finding",)}
    assert not [r for r in out["node_properties"] if r["propertyName"] in overlay_store.OVERLAY_PROPS["CpgCall"]]
    assert not [r for r in out["relationship_properties"] if r["relType"].strip(":`") in overlay_store.OVERLAY_RELS]

def test_scan_labels_cover_the_overlay():
    assert set(overlay_store.OVERLAY_LABELS) <= set(scans.SCAN_LABELS)

def test_overlay_failure_does_not_fail_the_build(monkeypatch):
    # build() with overlay_store.write raising: returns the scan_id, emits one build/error event,
    # and mark_complete is called with overlay starting "error:"
```

- [ ] **Step 2: Write the live test** (`live_neo4j_writes`): build NodeGoat, then assert `overlay_store.status(scan_id) == "complete"`, `persist.flows_count(scan_id) == 217`, at least one `STEP` edge exists, running `write(plan)` twice leaves the same counts, and `persist.persist(batch)` again followed by `write(plan)` restores the same counts.
- [ ] **Step 3: Run to see them fail.**
- [ ] **Step 4: Implement.** The writer uses its own driver and chunked `UNWIND` writes like `persist._run_jobs`, counts what Neo4j wrote, and reports mismatches. Property writes are `MATCH ... SET n += row.props`. `clear` deletes overlay labels and overlay relationships for the scan and removes overlay properties from base nodes, in batches. `clear` keeps `Finding` nodes unless told otherwise.
- [ ] **Step 5: Wire `orion reanalyze`** to call `overlay_store.refresh_flows(scan_id)` after it rewrites the candidate flows, and wire the `--scan-id` path in `orion/cli.py` to call `link_text` after `_index_semantic()`.
- [ ] **Step 6: Run the suite and the tripwires, then commit** as `feat(graph): write the overlay after persist; hide it from get_schema`.

### Task 8: Findings in the graph and `orion check`

**Files:**
- Create: `orion/graph/findings_store.py`, `orion/check.py`
- Modify: `orion/cli.py` (write findings after verdicts; `check` subcommand)
- Test: `tests/test_findings_store.py`, `tests/test_check.py`

**Interfaces:**
- Produces:
  - `findings_store.rows(scan_id: str, run_id: str, engine: str, verdicts: list[Verdict]) -> list[dict]` (pure) and `findings_store.write(scan_id, run_id, engine, verdicts) -> int`.
  - A `Finding` has `scan_id, uid, run_id, engine, n, decision, title, reason, cwe, file, function, line, created`. `uid = sha1(f"{scan_id}|Finding|{run_id}|{lead.index}")`. `title` is the first 120 characters of `lead.text`. `ABOUT` links to the `CandidateFlow` with the lead's `source_uid` and `sink_uid`, `AT` to the sink call, each only when it exists.
  - `check.run_checks(db, scan_id: str) -> list[Check]` with `@dataclass class Check: name: str; ok: bool; count: int; detail: str`.
  - CLI: `orion check --scan-id ID [--json]`, exit code 1 when any check fails.

Checks, by `name`: `overlay_present`, `flow_steps_resolve`, `flow_steps_connected` (consecutive steps have a FLOWS_TO edge), `no_cross_scan_edges`, `has_text_targets_exist`, `param_edges_resolve`, `counts_roll_up`. One metric that never fails: `calls_without_function` (count and share of `CpgCall` with no incoming `CONTAINS_CALL`).

- [ ] **Step 1: Write the failing tests.** `rows()` on two verdicts gives two rows with distinct uids and the pinned `title` length. `run_checks` over a fake `db` whose `run_cypher` returns scripted rows: a missing step makes `flow_steps_resolve.ok` false with `count == 1`. `orion check` on a scan with no overlay prints the rebuild command and exits 1.
- [ ] **Step 2: Run to see them fail.**
- [ ] **Step 3: Implement.** In `orion/cli.py`, call `findings_store.write` after `write_verdicts_json` for every engine, wrapped so a failure is a `report`/`error` event and the scan still exits 0. `run_id` is the run folder's basename.
- [ ] **Step 4: Run to pass, then commit** as `feat: findings in the graph and orion check`.

### Task 9: Agent tools

**Files:**
- Create: `orion/agent/__init__.py`, `orion/agent/tools.py`
- Test: `tests/test_agent_tools.py`, `tests/test_agent_tools_live.py`

**Interfaces:**
- Consumes: `orion.lm.tools.run_cypher`, `orion.lm.tools.read_code`, `orion.embed.search`, `overlay_store.status`.
- Produces:

```python
@dataclass
class ToolContext: db: Any; scan_id: str; repo_path: str; search: Callable = embed.search
@dataclass(frozen=True)
class ToolSpec: name: str; description: str; params: dict; fn: Callable[[ToolContext, dict], dict]
REGISTRY: dict[str, ToolSpec]
ALL: tuple[str, ...]     # every tool name, in the order below
def call(ctx: ToolContext, name: str, args: dict) -> dict     # never raises; {"error": str} on failure
```

Every list result is `{"rows": [...], "row_count": int, "truncated": bool}`.

| Tool | Arguments | Row or result fields |
|---|---|---|
| `overview` | `path: str = ""` | `{"path", "kind": "repo|folder|file", "summary", "counts": {...}, "findings": int, "children": [{"path", "kind", "summary"}]}` (30 children at most) |
| `find_function` | `name: str`, `limit: int = 10` | `function` (full name), `name`, `file`, `line`, `line_end`, `is_entry` |
| `callers` | `function: str`, `limit: int = 15` | `file`, `line`, `code`, `in_function` |
| `callees` | `function: str`, `limit: int = 15` | `name`, `function`, `file`, `line`, `external` |
| `entry_points` | `guarded: str = "any"`, `limit: int = 30` | `function`, `file`, `line`, `route`, `http_method`, `guarded`, `guards` |
| `sinks` | `category: str \| None`, `match: str = "name"`, `limit: int = 30` | `uid`, `category`, `match`, `file`, `line`, `code`, `reachable` |
| `flows` | `category`, `sanitized`, `guarded` (all optional), `limit: int = 20` | `flow_id` (`"F<rank>"`), `rank`, `category`, `source_kind`, `sanitized`, `guarded`, `sink_match`, `source_uid`, `sink_uid`, `source: {file, line}`, `sink: {file, line, code}` |
| `flow` | `flow_id: str` | the `flows` fields plus `steps: [{"i", "uid", "role", "file", "function", "line", "code"}]`, `entry`, `guards` |
| `findings` | `decision: str \| None`, `limit: int = 20` | `n`, `decision`, `title`, `file`, `line`, `cwe`, `engine`, `run_id` |
| `search_code` | `text: str`, `k: int = 5` | `file`, `start`, `end`, `function`, `score`, `text` (600 characters at most) |
| `read_function` | `function: str` | `{"file", "start", "end", "lines", "truncated"}` (200 lines at most) |
| `read_code` | `file`, `start`, `end` | as `orion.lm.tools.read_code` |
| `run_cypher` | `query: str` | as `orion.lm.tools.run_cypher`, limit 15 |

A `function` argument is a full name, or a short name that matches exactly one function. Step `role` is `source`, `step`, `sanitizer` or `sink`. Every `limit` is clamped to 1 through 1000; plan 4 (PR review) passes 1000 to read whole lists.

- [ ] **Step 1: Write the failing token-free tests** over a fake `db` that records each query and returns scripted rows:

```python
def test_every_query_is_scoped():
    for name in tools.ALL:
        tools.call(ctx(fake), name, ARGS[name])
    assert fake.queries and all("{scan_id:$scan_id}" in q for q in fake.queries)

def test_ambiguous_function_lists_candidates():
    out = tools.call(ctx(two_functions_named_save), "callers", {"function": "save"})
    assert "error" in out and "a.js::save" in out["error"] and "b.js::save" in out["error"]

def test_missing_overlay_is_an_error_not_an_empty_list():
    out = tools.call(ctx(db_without_overlay), "flows", {})
    assert out == {"error": "this scan has no overlay; rebuild it with: orion scan <repo>"}

def test_bad_arguments_never_raise():
    assert "error" in tools.call(ctx(fake), "flow", {"flow_id": 7})
    assert "error" in tools.call(ctx(fake), "nope", {})
```

- [ ] **Step 2: Write the live test** (`live_neo4j`, NodeGoat built in Task 7): each tool returns a non-error result, `flow` of `flows`' first row has a `sink` step, and `search_code` rows carry a `function`.
- [ ] **Step 3: Run to see them fail.**
- [ ] **Step 4: Implement.** Each ready-made tool is one or two fixed Cypher strings; values go in as checked literals the way `orion/lm/slice.py::_lit` does, because `GraphDB.run_cypher` binds only `scan_id`. `read_code` and `run_cypher` delegate to `orion.lm.tools` unchanged.
- [ ] **Step 5: Run to pass, then commit** as `feat(agent): ready-made graph tools`.

### Task 10: Model adapters and configuration

**Files:**
- Create: `orion/agent/config.py`, `orion/agent/models.py`
- Modify: `orion/cli.py` (`model pull`, `doctor` subcommands)
- Test: `tests/test_agent_models.py`, `tests/test_agent_config.py`

**Interfaces:**
- Produces:

```python
@dataclass(frozen=True)
class ModelConfig: provider: str; path: str | None; base_url: str | None; model: str | None; api_key: str | None; context_cap: int
def load_config(env: Mapping = os.environ, file: str | None = None) -> ModelConfig
def is_remote(cfg: ModelConfig) -> bool
def open_model(cfg: ModelConfig)         # returns an object with .generate, .context_cap, .name, .remote
class OpenAICompatModel:
    def __init__(self, base_url: str, model: str, api_key: str | None = None, *, context_cap: int = 8000,
                 max_tokens: int = 700, temperature: float = 0.0, timeout: float = 120.0, opener=urllib.request.urlopen)
    def generate(self, messages: list[dict], *, constrain=None, on_token=None, should_stop=None) -> GenResult
DEFAULT_LOCAL_REPO: str      # the Hugging Face repo id `orion model pull` fetches
```

- Environment: `ORION_LLM_PROVIDER` (`local` default, or `openai`), `ORION_LLM_PATH` (default `models/orion-lm-base`), `ORION_LLM_BASE_URL`, `ORION_LLM_MODEL`, `ORION_LLM_API_KEY`, `ORION_LLM_CONTEXT`. An optional `orion.toml` `[llm]` table supplies the same values except the key; the environment wins.
- `is_remote` is true when `base_url`'s host is not `localhost`, `127.0.0.1`, `::1` or a `*.localhost` name.
- `GenResult` token fields are `-1` when the endpoint returns no `usage`; callers log `-1` as `null`.

- [ ] **Step 1: Write the failing tests** with a fake `opener`:

```python
def test_openai_adapter_posts_chat_completions_and_reads_usage():
    m = models.OpenAICompatModel("http://localhost:8080/v1", "qwen", opener=fake_opener(REPLY_WITH_USAGE))
    r = m.generate([{"role": "user", "content": "hi"}])
    assert (r.text, r.prompt_tokens, r.completion_tokens) == ("hello", 12, 3)
    assert fake_opener.last_url.endswith("/v1/chat/completions")

def test_missing_usage_is_minus_one_not_a_guess():
    r = models.OpenAICompatModel("http://x/v1", "m", opener=fake_opener(REPLY_NO_USAGE)).generate(MSGS)
    assert (r.prompt_tokens, r.completion_tokens, r.cached_tokens) == (-1, -1, 0)

def test_api_key_is_never_in_repr_or_errors():
    m = models.OpenAICompatModel("http://x/v1", "m", api_key="sk-secret", opener=failing_opener)
    with pytest.raises(Exception) as e: m.generate(MSGS)
    assert "sk-secret" not in repr(m) and "sk-secret" not in str(e.value)

def test_config_file_cannot_carry_a_key(tmp_path): ...
def test_is_remote(): assert not config.is_remote(cfg("http://127.0.0.1:1234/v1")); assert config.is_remote(cfg("https://api.example.com/v1"))
```

- [ ] **Step 2: Run to see them fail.**
- [ ] **Step 3: Implement.** `open_model` returns `orion.lm.model.load(path)` for `local`. For `DEFAULT_LOCAL_REPO`, confirm the repo id exists on Hugging Face before pinning it; if no published 4-bit MLX build of Qwen3.5-4B can be confirmed, stop and report instead of guessing. `orion model pull` downloads it into `ORION_LLM_PATH` with `huggingface_hub`; it is the only command that touches the network. `orion doctor` checks Python, Docker, Neo4j reachability, `JOERN_HOME`, the model configuration and whether the model is remote, and prints one line per check.
- [ ] **Step 4: Run to pass, then commit** as `feat(agent): local and OpenAI-compatible models, orion model pull, orion doctor`.

### Task 11: The loop

**Files:**
- Create: `orion/agent/protocol.py`, `orion/agent/loop.py`, `orion/agent/citations.py`, `orion/agent/schema_card.txt`, `orion/agent/prompts.py`
- Test: `tests/test_agent_loop.py`, `tests/test_agent_protocol.py`, `tests/test_agent_citations.py`

**Interfaces:**
- Consumes: `tools.call`, `tools.REGISTRY`, `orion.lm.format` (`_s`, `code_block`, `tool_result_message` style), `orion.lm.model.ContextOverflow`.
- Produces:

```python
def parse_reply(text: str, tool_names: tuple[str, ...]) -> tuple[str, Any]
    # ("action", {"action": name, ...}) | ("final", dict) | ("answer", str) | ("invalid", reason)
@dataclass
class Budget: max_steps: int = 12; max_missteps: int = 2; reply_tokens: int = 700; result_chars: int = 6000
@dataclass
class LoopResult: answer: str | None; final: dict | None; steps: list[dict]; stopped: bool; error: str | None; seen_text: str
def run(model, ctx: ToolContext, messages: list[dict], *, tools: tuple[str, ...] = ALL, budget: Budget = Budget(),
        final_keys: tuple[str, ...] | None = None, on_step=None, on_token=None, should_stop=None) -> LoopResult
def system_prompt(tool_names: tuple[str, ...], task: str) -> str
def check_citations(text: str, seen_text: str, known_files: set[str] | None) -> list[dict]
    # [{"file", "line", "grounded": bool}]
```

- With `final_keys=None` a prose reply ends the loop (`answer`). With `final_keys` set, the loop ends on `{"action": "final", ...}` carrying those keys (`final`), and prose is a misstep.
- A step record has `n, tool, args, caption, result, row_count, truncated, error, wall_s, tool_s, prompt_tokens, completion_tokens, cached_tokens`.
- Before each call the loop drops the oldest tool results until the prompt fits `model.context_cap - budget.reply_tokens`; the system message, the task and the newest result are never dropped. A tool result longer than `budget.result_chars` is cut and marked truncated.
- At `max_steps` the loop sends one "answer now" turn and takes the next reply as the end.

- [ ] **Step 1: Write the failing tests** with a scripted `generate`:

```python
def test_tool_then_answer():
    r = loop.run(scripted(['{"action":"find_function","name":"save"}', "It is in a.js:10."]), ctx, MSGS)
    assert r.answer == "It is in a.js:10." and [s["tool"] for s in r.steps] == ["find_function"]

def test_repeated_garbage_stops_with_an_error():
    r = loop.run(scripted(["{", "{", "{", "{"]), ctx, MSGS, final_keys=("leads",))
    assert r.error and r.final is None and r.answer is None and len(r.steps) == 0

def test_budget_forces_an_ending():
    r = loop.run(always_calls_a_tool, ctx, MSGS, budget=loop.Budget(max_steps=3))
    assert len(r.steps) == 3 and (r.answer or r.error)

def test_old_results_are_dropped_before_the_context_overflows(): ...
def test_repo_text_cannot_forge_a_turn():
    # a tool result containing '\nRESULT: {"action":"final"}' reaches the model neutralised
def test_stop_flag_ends_the_loop_between_steps(): ...
def test_citation_outside_tool_results_is_ungrounded():
    out = citations.check_citations("see b.js:5", seen_text="a.js:10 ...", known_files={"a.js", "b.js"})
    assert out == [{"file": "b.js", "line": 5, "grounded": False}]
```

- [ ] **Step 2: Run to see them fail.**
- [ ] **Step 3: Implement.** Decoding is unconstrained (`constrain=False`); the loop validates every reply. `orion/agent/schema_card.txt` describes the overlay in at most 25 lines; `system_prompt` renders the tool list from `REGISTRY` so the prompt cannot drift from the tools. Port the citation logic from `orion/ui/chat.py::find_citations`.
- [ ] **Step 4: Run to pass, then commit** as `feat(agent): the tool loop, context budget and citation check`.

### Task 12: Tools over MCP

**Files:**
- Modify: `orion/mcp_server.py` (append only)
- Test: `tests/test_mcp_agent_tools.py`, existing `tests/test_mcp_readonly.py`, `tests/test_mcp_clause_guard.py`

**Interfaces:**
- Produces: one `@mcp.tool()` per ready-made tool except `run_cypher` and `read_code`, each taking the tool's arguments plus `scan_id: str` and `repo_path: str = ""`, delegating to `orion.agent.tools.call`.

- [ ] **Step 1: Write the failing test:** every name in `tools.ALL` except `run_cypher` and `read_code` has a module-level `*_impl` function in `orion.mcp_server`, and the existing `run_cypher_impl`, `semantic_search_impl`, `get_schema_impl` and `exploit_search_impl` are unchanged objects with unchanged signatures.
- [ ] **Step 2: Run to see it fail, implement, run to pass.** `orion/claude_cli.py::_ALLOWED_BASE` is not edited, so the Claude fleet still gets exactly its two tools.
- [ ] **Step 3: Commit** as `feat(mcp): expose the ready-made tools`.

### Task 13: Flow micro-benchmark

**Files:**
- Create: `bench/flowbench/run.py`, `bench/flowbench/README.md`, `bench/flowbench/cases/<lang>/<pattern>/` with source files and `expected.json`
- Test: `tests/test_flowbench_format.py`

**Interfaces:**
- Produces: `python -m bench.flowbench.run [--lang js|python|java] [--json OUT]`, which builds each case with `graph_build.build`, compares the graph with `expected.json`, and prints a pass rate per pattern. Exit code 0 always; this is a measurement.
- `expected.json`: `{"status": "draft", "pattern": str, "sources": [{"file", "line"}], "sinks": [{"file", "line", "category"}], "flows": [{"source_line", "sink_line", "expect": "flow" | "no_flow"}], "entry_points": [{"function", "guarded": "true" | "false" | "unknown"}]}`.

Patterns, one case per language (JavaScript, Python, Java): `direct`, `through_helper`, `through_callback`, `sanitized`, `constant_input`, `guarded_route`, `unguarded_route`. That is 21 cases, each under 40 lines of source.

- [ ] **Step 1: Write the failing format test:** every case directory has an `expected.json` that matches the schema, `status` is `"draft"`, every referenced file and line exists, and all seven patterns exist for all three languages.
- [ ] **Step 2: Write the cases and the runner.** Expected answers come from reading the case source by hand, never from Orion's output.
- [ ] **Step 3: Run the benchmark once** with Neo4j and Joern up and save the report to `docs/notes/flowbench-2026-12-30.md`: the per-pattern pass rate and every failure listed as a known gap. Do not change a case to make it pass.
- [ ] **Step 4: Commit** as `bench: flow micro-benchmark, 21 draft cases`.

### Task 14: Finish and merge

- [ ] **Step 1: Run everything**

```bash
./.venv/bin/python -m pytest -m "not slow" -q
./.venv/bin/python -m pytest tests/test_stream_build.py tests/test_schema_contract.py -q -m slow
ORION_LIVE_NEO4J=1 ./.venv/bin/python -m pytest tests/test_overlay_store.py tests/test_agent_tools_live.py tests/test_scan_delete.py -q
./.venv/bin/python -m orion.cli check --scan-id <NodeGoat scan id>
```

Expected: all pass; FLOWS_TO 217 and 1075; `orion check` exits 0.

- [ ] **Step 2: Show real output.** In the pull request body, paste the output of `overview`, `flows` and `flow F0` on NodeGoat, the `orion check` table, and the flowbench pass rates.
- [ ] **Step 3: Bring the branch up to date and merge**

```bash
git fetch krish && git merge krish/new-day
git push krish new-day-foundation
gh pr create --repo krishkuchroo/orion --base new-day --head new-day-foundation --title "New day 1: overlay and agent harness" --body-file <body>
gh pr merge --repo krishkuchroo/orion --merge
```

Merge only when Step 1 is green. Use a merge commit, never a squash.
