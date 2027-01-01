# New Day 3: Agent Scan Engine Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add `orion scan --engine agent`: an agent investigates each candidate flow and each unguarded entry point with the graph tools, and a second pass with a fresh context checks every lead before it is reported.

**Architecture:** A new package `orion/agent/scan/` holds a work list builder, an investigator and a verifier, all driving `orion.agent.loop.run`. The engine returns the existing `Verdict` contract, so the report, `verdicts.json`, the run folder and the findings writer work unchanged. The `lm` and `claude` engines are not touched.

**Tech Stack:** Python 3.12, pytest. No new dependency.

**Spec:** `docs/superpowers/specs/2026-12-30-new-day-design.md` (section 8.2). Depends on plan 1 (foundation) being merged into `new-day`.

## Read first: what the foundation actually built

`docs/notes/new-day-foundation-facts.md` lists where the merged foundation (pull request 9) differs from what this plan assumed, and the machine rules all four sessions share. **Where this plan and that note disagree, the note wins.** Measured results are in `docs/notes/agent-smoke-2026-12-30.md`, `docs/notes/flowbench-2026-12-30.md` and `docs/notes/new-day-graph-gaps.md`. Changes that matter most to this plan:

- Work-item text placed in the user message is not in `seen_text`. Either have the model look the item up, or render the item with `protocol.render_result`, add it to the evidence and pass `allow_final_without_lookup=True`. Pick one and test that a lead resting only on unshown text is dropped.
- `entry_points` returns `kind: "route"` rows and `kind: "entry"` rows; Task 2 already covers both.
- The two top-ranked NodeGoat flows have `sink_match: "text"`: the "sink" is a whole function body whose text contains a sink word. `rank` itself must not change. Before fixing the work-list order, count name-matched and text-matched flows in the first 50 on NodeGoat and PyGoat and report it; then choose between plain rank order and name-matched first, and write down the numbers behind the choice.
- Expect the base 4B model to reply in prose first and to read "unknown" as "unguarded". Set `INVESTIGATE_BUDGET` and `VERIFY_BUDGET` missteps from what you measure, not from the plan's guess, and never let a correction turn count as evidence. The verifier must check a claimed "unguarded" against the tool's value.
- Flowbench passes 5 of 21 strict. The agent engine inherits the graph's candidate flows, so its recall is bounded by them; report what the engine finds, do not tune toward a target.

## Global Constraints

- Branch `new-day-scan`, cut from `new-day` after the foundation merge, in its own worktree. Pull request into `new-day`. Push only to `krish`.
- No AI attribution in commits or pull requests.
- Owns: `orion/agent/scan/`, the `agent` engine block of `orion/cli.py`, `tests/test_agent_scan_*.py`. In shared files (`orion/cli.py`, `orion/contracts.py`, `orion/graph/scans.py`, `orion/ui/scanproc.py`, `orion/ui/repo.py`) add a clearly separated block and do not reformat existing code.
- `orion scan` with `--engine claude` or `--engine lm` behaves exactly as before: same arguments, same output, same exit codes. `tests/test_cli_engine.py` and `tests/test_lm_engine.py` pass unmodified.
- Does not edit `eval/`, `train/`, `orion/lm/`, `orion/discover.py`, `orion/verify.py`, `orion/agent/loop.py` or `orion/agent/tools.py`.
- A failed model call is never a lead and never a CONFIRM. It is an `error` event, and in the verify pass an `ERROR` verdict.
- A lead whose file and line did not appear in that item's tool results is dropped, with a `warn` event.
- Joern and a model are never in memory together, and two models are never in memory together.
- No accuracy claim is made anywhere. Reports state counts.
- Token-free suite: `./.venv/bin/python -m pytest -m "not slow" -q`, green before every commit.

## Review Focus

1. A lead naming a file that is not in the repo, or a line no tool showed: dropped, counted in a `warn` event, never reported. Test in Task 3.
2. The verify pass returns nonsense or runs out of steps: the verdict is `ERROR` or `INCONCLUSIVE`, never `CONFIRM`. Test in Task 4.
3. A repo with no candidate flows and no unguarded entry points: zero verdicts, exit code 0, the report says zero leads. Test in Task 5.
4. The overlay failed to build: the engine refuses before loading a model and names the reason, exit code 1. Test in Task 6.
5. The same bug reached through a flow item and an entry-point item: reported once. Test in Task 5.

---

### Task 1: Branch, shape and profile wiring

**Files:**
- Modify: `orion/contracts.py`, `orion/graph/scans.py`
- Test: `tests/test_agent_scan_wiring.py`, existing `tests/test_scan_record.py`, `tests/test_scan_id_profile.py`

**Interfaces:**
- Produces: `contracts.Shape` gains `"AG"`. `scans.expected_profile("agent", repo)` returns the same `+lm` profile name as `"lm"`. `scans._rebuild_hint("agent", repo)` ends with `orion scan <repo> --engine agent`.

- [ ] **Step 1: Create the worktree**

```bash
cd ~/Documents/OrionLutherLeo/orion-new-day && git fetch krish && git merge --ff-only krish/new-day
git worktree add ../orion-nd-scan -b new-day-scan new-day
cd ../orion-nd-scan && ln -s ../orion/.venv .venv && ln -s ../orion/fixtures fixtures
```

- [ ] **Step 2: Write the failing tests**

```python
def test_agent_uses_the_lm_profile(tmp_path):
    assert scans.expected_profile("agent", str(tmp_path)) == scans.expected_profile("lm", str(tmp_path))
    assert scans.expected_profile("claude", str(tmp_path)) == "generic"

def test_rebuild_hint_names_the_agent_engine():
    assert scans._rebuild_hint("agent", "r").endswith("orion scan r --engine agent")

def test_lead_accepts_the_agent_shape():
    assert contracts.Lead(0, "AG", "t", "e", "LOW").shape == "AG"
```

- [ ] **Step 3: Run to see them fail, implement, run to pass, commit** as `feat(scan): agent shape and profile rule`.

### Task 2: The work list

**Files:**
- Create: `orion/agent/scan/__init__.py`, `orion/agent/scan/worklist.py`
- Test: `tests/test_agent_scan_worklist.py`

**Interfaces:**
- Consumes: `tools.call(ctx, "flows", ...)`, `tools.call(ctx, "flow", ...)`, `tools.call(ctx, "entry_points", ...)`.
- Produces:

```python
@dataclass
class WorkItem:
    kind: str            # "flow" | "entry"
    id: str              # "F<rank>" for a flow, "E<n>" for an entry-point or route row
    title: str
    payload: dict        # the `flow` tool's result, or the `entry_points` row (`kind` "route" or "entry")
    lm_signal: str | None = None     # "flagged" | "not_flagged" | None
def build(ctx: ToolContext, *, max_flows: int = 50, max_entries: int = 20,
          lm_signals: dict[str, str] | None = None) -> list[WorkItem]
def render(item: WorkItem) -> str     # the task text shown to the model, repo text neutralised
```

Rules: flows come first in `rank` order, then `entry_points` rows whose `guarded` is `"false"`, in file and line order. The tool returns both kinds of row (`kind: "route"` for a route registration, `kind: "entry"` for an entry point no route handles), and both are work items; a route's title is its `http_method` and `route`, and a route row whose `function` is null is still a work item (the investigator starts from its file and line). Rows whose `guarded` is `"unknown"` are not work items. A tool error raises `WorkListError` with the tool's message.

- [ ] **Step 1: Write the failing tests** over a fake `ToolContext`: order and caps hold; an `"unknown"` row is skipped; a `kind: "route"` row with `function: None` becomes an item titled by its method and route; `lm_signals={"F3": "flagged"}` lands on item `F3`; `render` puts every code line inside `<<<CODE>>>` markers; a missing overlay raises `WorkListError` carrying the rebuild command.
- [ ] **Step 2: Run to see them fail, implement, run to pass, commit** as `feat(scan): work list of flows and unguarded entry points`.

### Task 3: The investigator

**Files:**
- Create: `orion/agent/scan/investigate.py`, `orion/agent/scan/investigate_prompt.txt`
- Test: `tests/test_agent_scan_investigate.py`

**Interfaces:**
- Consumes: `loop.run(..., final_keys=("leads",))`, `citations.check_citations`, `worklist.render`.
- Produces:

```python
INVESTIGATE_BUDGET = Budget(max_steps=8, max_missteps=2, reply_tokens=500, result_chars=5000)
def investigate(model, ctx: ToolContext, item: WorkItem, *, known_files: set[str], budget: Budget = INVESTIGATE_BUDGET,
                on_step=None, should_stop=None) -> tuple[list[Lead], dict]
    # (leads, stats) where stats = {"steps": int, "dropped": int, "error": str | None}
```

- The model's final action is `{"action": "final", "leads": [{"file", "function", "line", "cwe", "confidence", "claim", "evidence"}]}`. An empty list means the item is safe.
- Each kept lead becomes `Lead(index=0, shape="AG", text=claim, evidence=evidence, confidence=..., file=..., function=..., line=..., cwe=..., source_uid=..., sink_uid=..., path=...)`. For a flow item `source_uid`, `sink_uid` and `path` come from the flow; for an entry item they are `None`.
- A lead is dropped when its `file` is not in `known_files`, when `line` is not an integer, or when `file:line` does not appear in the item's tool results (`LoopResult.seen_text`). Unknown `confidence` becomes `"LOW"`.

- [ ] **Step 1: Write the failing tests** with a scripted model:

```python
def test_a_grounded_lead_is_kept_with_its_flow_endpoints():
    leads, stats = investigate(scripted([READ_ROUTE, FINAL_WITH_LEAD_AT_ROUTE_42]), ctx, FLOW_ITEM, known_files=FILES)
    assert len(leads) == 1 and leads[0].shape == "AG" and leads[0].line == 42
    assert (leads[0].source_uid, leads[0].sink_uid) == (FLOW_ITEM.payload["source_uid"], FLOW_ITEM.payload["sink_uid"])

def test_a_lead_at_a_line_no_tool_showed_is_dropped():
    leads, stats = investigate(scripted([FINAL_WITH_LEAD_AT_OTHER_FILE]), ctx, FLOW_ITEM, known_files=FILES)
    assert leads == [] and stats["dropped"] == 1

def test_a_broken_model_gives_no_leads_and_an_error():
    leads, stats = investigate(scripted(["{", "{", "{"]), ctx, FLOW_ITEM, known_files=FILES)
    assert leads == [] and stats["error"]

def test_an_empty_final_means_safe():
    assert investigate(scripted(['{"action":"final","leads":[]}']), ctx, FLOW_ITEM, known_files=FILES)[0] == []
```

- [ ] **Step 2: Run to see them fail.**
- [ ] **Step 3: Implement.** The prompt says: most items are safe; report only a flaw the code shows and an attacker can reach; check for validation, escaping, parameterisation and permission checks on the way; when `lm_signal` is present it is a hint from another model, not evidence; read the code before deciding.
- [ ] **Step 4: Run to pass, then commit** as `feat(scan): investigator pass`.

### Task 4: The verifier

**Files:**
- Create: `orion/agent/scan/verify.py`, `orion/agent/scan/verify_prompt.txt`
- Test: `tests/test_agent_scan_verify.py`

**Interfaces:**
- Produces:

```python
VERIFY_BUDGET = Budget(max_steps=6, max_missteps=2, reply_tokens=400, result_chars=5000)
def lead_message(lead: Lead) -> str
def verify(model, ctx: ToolContext, lead: Lead, *, budget: Budget = VERIFY_BUDGET,
           on_step=None, should_stop=None) -> Verdict
```

- The verifier starts from a new message list. `lead_message` contains only the lead's `text`, `file`, `function`, `line`, `cwe`, `confidence` and `evidence`, labelled as an unverified claim from a separate analyst. Nothing from the investigator's steps is passed.
- The final action is `{"action": "final", "decision": "CONFIRM" | "REJECT" | "INCONCLUSIVE", "reason": str, "evidence": str}`.
- A loop error, a missing or unknown `decision`, or a stop gives `Verdict(lead, "ERROR", reason)`. Running out of steps without a final gives `INCONCLUSIVE`.
- A `CONFIRM` whose `evidence` cites no `file:line` that the verifier's own tool results showed is downgraded to `INCONCLUSIVE`, with the reason saying why.

- [ ] **Step 1: Write the failing tests**

```python
def test_the_verifier_sees_only_the_lead():
    verify(spy_model, ctx, LEAD)
    first_user = spy_model.calls[0][-1]["content"]
    assert LEAD.text in first_user and "investigator" not in first_user and INVESTIGATOR_STEP_TEXT not in first_user

def test_garbage_is_an_error_never_a_confirm():
    assert verify(scripted(["{", "{", "{"]), ctx, LEAD).decision == "ERROR"

def test_unknown_decision_is_an_error():
    assert verify(scripted(['{"action":"final","decision":"YES","reason":"r","evidence":"e"}']), ctx, LEAD).decision == "ERROR"

def test_a_confirm_without_its_own_evidence_is_downgraded():
    v = verify(scripted(['{"action":"final","decision":"CONFIRM","reason":"r","evidence":"trust me"}']), ctx, LEAD)
    assert v.decision == "INCONCLUSIVE"

def test_a_confirm_with_its_own_reading_stands():
    v = verify(scripted([READ_ROUTE, CONFIRM_CITING_ROUTE_42]), ctx, LEAD)
    assert v.decision == "CONFIRM" and "42" in v.evidence
```

- [ ] **Step 2: Run to see them fail, implement, run to pass, commit** as `feat(scan): verifier pass with a fresh context`.

The pull request states the limit plainly: the two passes share one model, so the check is independent in context, not in model.

### Task 5: The engine

**Files:**
- Create: `orion/agent/scan/engine.py`
- Test: `tests/test_agent_scan_engine.py`

**Interfaces:**
- Consumes: `worklist.build`, `investigate.investigate`, `verify.verify`, `overlay_store.status`, `contracts`.
- Produces:

```python
class EngineRefused(RuntimeError): ...
def dedup(leads: list[Lead]) -> list[Lead]
def run(scan_id: str, repo_path: str, on_event: OnEvent, *, model, db=None, max_flows: int = 50, max_entries: int = 20,
        lm_signals: dict[str, str] | None = None, on_step=None, stop=None) -> list[Verdict]
```

- `dedup` keeps the first of any leads sharing `(source_uid, sink_uid)` when both are set, then the first sharing `(file, line, cwe)`, then the first sharing `(shape, text[:80])`, and renumbers `index` from 0.
- Events use the existing dict shape (`ts, phase, shape, lead, turn, event, detail`) with `shape="AG"`: `discover` phase `start`, `tool`, `query`, `lead`, `warn`, `error`, `done`; `verify` phase `start`, `tool`, `verdict`, `error`, `done`. `turn` is the item number.
- `on_step(step)` receives every loop step with two added keys: `pass` (`"investigate"` or `"verify"`) and `item`.
- `run` raises `EngineRefused` when `overlay_store.status(scan_id) != "complete"`. A failure inside one item is an `error` event and that item gives no leads; the other items still run. `stop` is checked before each item and each verification; when set, the remaining work is skipped and the verdicts made so far are returned.

- [ ] **Step 1: Write the failing tests** with the three stages patched:

```python
def test_flow_and_entry_reaching_one_bug_report_it_once():
    assert len(engine.dedup([LEAD_FROM_FLOW, SAME_PLACE_FROM_ENTRY])) == 1

def test_empty_work_list_gives_zero_verdicts_and_a_done_event():
    verdicts = engine.run(SID, REPO, events.append, model=m, db=fake_empty)
    assert verdicts == [] and events[-1]["event"] == "done"

def test_one_failing_item_does_not_stop_the_others(): ...
def test_stop_returns_what_was_done(): ...
def test_refuses_without_an_overlay():
    with pytest.raises(engine.EngineRefused, match="overlay"): engine.run(SID, REPO, print, model=m, db=db_no_overlay)
def test_every_step_reaches_on_step_with_its_pass(): ...
```

- [ ] **Step 2: Run to see them fail, implement, run to pass, commit** as `feat(scan): agent engine`.

### Task 6: Command line

**Files:**
- Modify: `orion/cli.py` (own block in `_scan_pipeline` and `_build_parser`)
- Test: `tests/test_cli_agent_engine.py`, existing `tests/test_cli_engine.py`

**Interfaces:**
- `orion scan REPO --engine agent [--judge-model PATH] [--max-flows N] [--max-entries N]`.
- `--engine agent` needs the repo path even with `--scan-id` (exit 2 otherwise, same wording pattern as the `lm` rule). It builds with `profiles.with_lm_sinks(...)`, the same graph the `lm` engine uses.
- The model comes from `orion.agent.config.load_config()` and `open_model`. With a remote model, a `discover`/`warn` event carries the remote notice before the first item.
- With `--judge-model`, the existing `discover_lm` runs first; flows it produced a lead for are `"flagged"`, the other worked flows `"not_flagged"`. That model is unloaded before the agent's model is opened. Its leads are not reported.
- Every loop step is appended to `<run_dir>/steps.jsonl`. `verdicts.json`, the printed report and `findings_store.write` work as for the other engines.
- `EngineRefused` prints its message to stderr and exits 1.

- [ ] **Step 1: Write the failing tests** with the build, the engine and the model loader patched:

```python
def test_engine_choice_accepts_agent():
    assert cli._build_parser().parse_args(["scan", "r", "--engine", "agent"]).engine == "agent"

def test_agent_without_repo_exits_2(capsys):
    assert cli.main(["scan", "--scan-id", "x", "--engine", "agent", "--quiet"]) == 2

def test_agent_builds_with_the_lm_profile(monkeypatch, tmp_path):
    cli.main(["scan", str(repo), "--engine", "agent", "--quiet"])
    assert build_calls[0]["profile"].name.endswith("+lm")

def test_agent_writes_verdicts_and_steps(tmp_path):
    cli.main(["scan", str(repo), "--engine", "agent", "--run-dir", str(run), "--quiet"])
    assert (run / "verdicts.json").exists() and (run / "steps.jsonl").exists()

def test_judge_model_is_unloaded_before_the_agent_model_opens(): ...
def test_refused_engine_exits_1_with_the_reason(capsys): ...
```

- [ ] **Step 2: Run to see them fail.**
- [ ] **Step 3: Implement.** Replace the boolean `lm_engine` profile test with "engine is `lm` or `agent`" where the build profile is chosen, and leave every `lm`-only branch as it is.
- [ ] **Step 4: Run to pass, including `tests/test_cli_engine.py` unmodified, then commit** as `feat(cli): orion scan --engine agent`.

### Task 7: The server offers the engine

**Files:**
- Modify: `orion/ui/scanproc.py` (`ENGINES`), `orion/ui/repo.py` (`inspect`), own blocks
- Test: `tests/test_ui_scanproc.py`, `tests/test_ui_repo.py`

**Interfaces:**
- `scanproc.ENGINES == ("lm", "claude", "agent")`. For `agent` the child command gets no `--model`.
- `repo.inspect(...)["engines"]["agent"]` is `{"available": bool, "reason": str | None}`: available when the model configuration resolves (the local path exists, or an endpoint is set) and the repo's language is one Joern can build.

- [ ] **Step 1: Write the failing tests, implement, run to pass, commit** as `feat(ui): the server can start an agent scan`.

### Task 8: A real run

- [ ] **Step 1: Run on NodeGoat with the local model**

```bash
docker start orion-neo4j
./.venv/bin/python -m orion.cli scan fixtures/NodeGoat --engine agent --max-flows 10 --max-entries 5 --json /tmp/agent-nodegoat.json
```

Expected: exit code 0; every verdict's `decision` is one of the four values; every reported lead has a `file` that exists in the fixture.

- [ ] **Step 2: Record what happened** in `docs/notes/agent-scan-2026-12-30.md`: items worked, leads, dropped leads, verdict counts, total steps, tokens and seconds from `steps.jsonl`. State the numbers as they are and draw no accuracy conclusion.
- [ ] **Step 3: Commit** as `docs: first agent scan run`.

### Task 9: Finish and merge

- [ ] **Step 1: Run** `./.venv/bin/python -m pytest -m "not slow" -q`. Expected: all pass.
- [ ] **Step 2: Bring the branch up to date and merge**

```bash
git fetch krish && git merge krish/new-day
./.venv/bin/python -m pytest -m "not slow" -q
git push krish new-day-scan
gh pr create --repo krishkuchroo/orion --base new-day --head new-day-scan --title "New day 3: agent scan engine" --body-file <body>
gh pr merge --repo krishkuchroo/orion --merge
```

The pull request body includes the printed report from Task 8 and the note from Task 8 Step 2. If the merge from `new-day` conflicts outside this plan's own files and the fix is not obvious, stop and ask.
