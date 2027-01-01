# New Day 4: PR Review and Incremental Graph Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add `orion review --base REF --head REF`, which reports what a change did to a repo's security picture, and make graph builds parse only changed files so the review is fast enough for CI.

**Architecture:** Review builds a graph for each commit, matches calls across the two by file, diff-mapped line and name, and reports the differences in the overlay: entry points, guards, sanitizers, sinks and flows. The incremental build keeps a per-repo cache of per-file function segments, parses only files whose content changed, re-links calls across files by function name, and hands the assembled segments to the existing two-pass stream consumer. Each commit still gets its own full graph in Neo4j.

**Tech Stack:** Python 3.12, git, Joern, Neo4j 5, Docker, GitHub Actions, SARIF 2.1.0, pytest.

**Spec:** `docs/superpowers/specs/2026-12-30-new-day-design.md` (section 8.3). Depends on plan 1 (foundation) being merged into `new-day`.

## Read first: what the foundation actually built

`docs/notes/new-day-foundation-facts.md` lists where the merged foundation (pull request 9) differs from what this plan assumed, and the machine rules all four sessions share. **Where this plan and that note disagree, the note wins.** Measured results are in `docs/notes/agent-smoke-2026-12-30.md`, `docs/notes/flowbench-2026-12-30.md` and `docs/notes/new-day-graph-gaps.md`. Changes that matter most to this plan:

- `entry_points` rows: `kind: "route"` (one per registration; `function` can be null and the same function can repeat) then `kind: "entry"`. `flow.entry` is a list. Check `truncated` even at limit 1000.
- `scans.mark_complete(**extra)` takes scalars only: store incremental stats as JSON text.
- `guarded` is "true"/"false" only for recognised registration shapes; everything else is "unknown". A route going from "true" to "unknown" is not a removed guard: report `removed_guard` and `unguarded_entry_point` only on a definite "false" or a guard name that is gone, and add a test for the "true" to "unknown" case reporting nothing.
- After `orion reanalyze`, call roles and counts are from the last full build. The review must compare two full builds (or two incremental builds that passed the parity check), never a reanalyzed scan.

## Global Constraints

- Branch `new-day-pr-review`, cut from `new-day` after the foundation merge, in its own worktree. Pull request into `new-day`. Push only to `krish`.
- No AI attribution in commits or pull requests.
- Owns: `orion/review/`, `orion/graph/diffmap.py`, `orion/graph/cache.py`, `orion/graph/incremental.py`, `Dockerfile`, `action.yml`, `docs/ci/`. In shared files (`orion/cli.py`, `orion/graph_build.py`, `pyproject.toml`) add a clearly separated block and do not reformat existing code.
- `orion/` must not import `train/` or `eval/`. `train/fixmap.py` and `train/diffs.py` are not edited.
- `orion scan` without `--incremental` behaves exactly as before. `tests/test_stream_build.py` (217 and 1075) and `tests/test_schema_contract.py` pass unmodified.
- A correct graph beats a fast one. Per-file parsing is used for a language only while the parity test in Task 7 passes for it; otherwise that language does a full parse and the report says so.
- A scan's identity stays the repo path plus the commit. The cache is keyed by a stable repo identity and file content, never by a path on disk.
- `guarded == "unknown"` never produces an "unguarded" change.
- The review works with no model configured. A model only adds explanations.
- Token-free suite: `./.venv/bin/python -m pytest -m "not slow" -q`, green before every commit.

## Review Focus

1. Base and head are the same commit: zero changes, exit code 0. Test in Task 8.
2. A file is renamed with no content change: no "new flow" or "new entry point" for it. Test in Task 3.
3. The head commit does not build (Joern fails): exit code 1 with the reason; no report that could be read as "clean". Test in Task 8.
4. A shallow CI clone that lacks the base commit: a clear error that names `fetch-depth: 0`, exit code 2. Test in Task 8.
5. A truncated or corrupt cache entry: treated as a miss and re-parsed, never a crash and never a partial graph. Test in Task 5.

---

### Task 1: Branch and diff mapping

**Files:**
- Create: `orion/graph/diffmap.py`
- Test: `tests/test_diffmap.py`

**Interfaces:**
- Produces:

```python
def git_diff_u0(repo_dir: str, a: str, b: str, *, run=None) -> str
def parse_u0(diff_text: str) -> list[dict]
    # {"file", "old_file", "old_start", "old_end", "new_start", "new_end"}, 1-based inclusive, as train/diffs.py
def map_line(hunks: list[dict], old_file: str, old_line: int) -> tuple[str | None, int | None]
    # where a base line is in head: (new_file, new_line); (None, None) when the line or the file was deleted
```

- [ ] **Step 1: Create the worktree**

```bash
cd ~/Documents/OrionLutherLeo/orion-new-day && git fetch krish && git merge --ff-only krish/new-day
git worktree add ../orion-nd-review -b new-day-pr-review new-day
cd ../orion-nd-review && ln -s ../orion/.venv .venv && ln -s ../orion/fixtures fixtures
```

- [ ] **Step 2: Write the failing tests**

```python
def test_parse_matches_the_training_parser_on_the_same_diff():
    from train import diffs                      # tests may import train; orion may not
    assert diffmap.parse_u0(SAMPLE_DIFF) == diffs.parse_u0(SAMPLE_DIFF)

def test_map_line_shifts_past_an_insertion():
    hunks = diffmap.parse_u0(ADD_3_LINES_AFTER_LINE_10_IN_A_JS)
    assert diffmap.map_line(hunks, "a.js", 5) == ("a.js", 5)
    assert diffmap.map_line(hunks, "a.js", 20) == ("a.js", 23)

def test_map_line_follows_a_rename():
    assert diffmap.map_line(diffmap.parse_u0(RENAME_A_TO_B), "a.js", 7) == ("b.js", 7)

def test_map_line_of_a_deleted_line_is_none():
    assert diffmap.map_line(diffmap.parse_u0(DELETE_LINE_7), "a.js", 7) == (None, None)

def test_orion_does_not_import_train_or_eval():
    # import orion.graph.diffmap in a subprocess, then assert no module named train* or eval* is loaded
```

- [ ] **Step 3: Run to see them fail, implement, run to pass, commit** as `feat(graph): diff parsing and line mapping inside orion`.

### Task 2: Matching calls across two scans

**Files:**
- Create: `orion/review/__init__.py`, `orion/review/identity.py`
- Test: `tests/test_review_identity.py`

**Interfaces:**
- Produces:

```python
def call_rows(db, scan_id: str) -> list[dict]        # {"uid", "file", "line", "column", "name", "code"}
def match_calls(base: list[dict], head: list[dict], hunks: list[dict]) -> dict[str, str]    # base uid -> head uid
def function_key(row: dict) -> tuple[str, str]       # (file after rename mapping, function name)
```

Rule: a base call matches the head call at `map_line(file, line)` with the same `name`. When several head calls share that file, line and name, prefer equal `code`, then equal `column`. A base call with no head call is unmatched. Each head call is matched at most once.

- [ ] **Step 1: Write the failing tests:** an unchanged call matches; a call below an insertion matches at its shifted line; a call in a renamed file matches; a deleted call is unmatched; two calls on one line with the same name pair up by `code`.
- [ ] **Step 2: Run to see them fail, implement, run to pass, commit** as `feat(review): match calls across two scans`.

### Task 3: Comparing two graphs

**Files:**
- Create: `orion/review/diff.py`
- Test: `tests/test_review_diff.py`

**Interfaces:**
- Consumes: `identity.match_calls`, `orion.agent.tools.call` for `entry_points`, `sinks`, `flows`, `flow`.
- Produces:

```python
KINDS = ("unguarded_entry_point", "removed_guard", "removed_sanitizer", "new_flow", "new_entry_point", "new_sink")
@dataclass
class Change:
    kind: str; severity: str; file: str; line: int; title: str; detail: str
    head: dict | None; base: dict | None; explanation: str | None = None
@dataclass
class ReviewDiff: changes: list[Change]; counts: dict[str, int]
def compare(db, base_scan: str, head_scan: str, hunks: list[dict], repo_path: str) -> ReviewDiff
```

Rules:

| Kind | Reported when | Severity |
|---|---|---|
| `unguarded_entry_point` | a head `entry_points` row has `guarded == "false"` and it is new, or its base counterpart had `"true"` | high |
| `removed_guard` | a name in a matched base row's `guards` is missing from the head row's `guards` | high |
| `removed_sanitizer` | a matched flow was `sanitized` in base and is not in head | high |
| `new_flow` | a head flow whose source and sink calls have no matched base flow | high when the sink category's severity in `pathfind._SINK_SEVERITY` is 4 or 5, medium for 3, low below |
| `new_entry_point` | a head `entry_points` row with no base counterpart, when not already reported as unguarded | low |
| `new_sink` | a head name-matched sink call with no base counterpart, when not the sink of a reported `new_flow` | low |

The `entry_points` tool returns two kinds of row, and the three entry-point kinds above cover both. A `kind: "route"` row (one per route registration; `function` may be null) is matched between base and head by `(http_method, route)`, never by line. A `kind: "entry"` row is matched by its function through `identity`, as before. A change's `title` names the route (`GET /dashboard`) for a route row and the function for an entry row. Add tests: a route that loses `isLoggedIn` between base and head reports one `removed_guard` and one `unguarded_entry_point` for that route; a route whose registration only moved lines reports nothing.

Entry points are matched by `function_key`. Changes are ordered by severity, then file, then line.

- [ ] **Step 1: Write the failing tests** over two fake scans, one per kind, plus:

```python
def test_identical_scans_have_no_changes():
    assert diff.compare(fake, "b", "h", [], REPO).changes == []

def test_a_pure_rename_reports_nothing():
    assert diff.compare(fake_renamed, "b", "h", diffmap.parse_u0(RENAME_A_TO_B), REPO).changes == []

def test_unknown_guard_state_is_never_unguarded():
    kinds = {c.kind for c in diff.compare(fake_unknown_guards, "b", "h", [], REPO).changes}
    assert "unguarded_entry_point" not in kinds and "removed_guard" not in kinds

def test_a_new_flow_is_not_also_a_new_sink(): ...
```

- [ ] **Step 2: Run to see them fail, implement, run to pass, commit** as `feat(review): compare two graphs`.

### Task 4: Report formats

**Files:**
- Create: `orion/review/render.py`
- Test: `tests/test_review_render.py`

**Interfaces:**
- Produces: `to_json(diff, meta) -> dict`, `to_markdown(diff, meta) -> str`, `to_sarif(diff, meta) -> dict`.
- `review.json`, the contract plan 5 (UI) reads:

```json
{"id": "20261230T101500Z-1a2b3c4", "repo": "name",
 "base": {"ref": "main", "commit": "…", "scan_id": "…"}, "head": {"ref": "feature", "commit": "…", "scan_id": "…"},
 "created": "ISO-8601", "model": {"name": "…", "remote": false},
 "build": {"mode": "per_file", "files_parsed": 3, "files_cached": 120, "seconds": 12.4, "fallback_reason": null},
 "counts": {"new_flow": 1, "unguarded_entry_point": 0},
 "changes": [{"n": 1, "kind": "new_flow", "severity": "high", "file": "routes/x.js", "line": 42,
              "title": "…", "detail": "…", "explanation": null, "flow": {"flow_id": "F3", "steps": []}}]}
```

`model` is `null` when no model ran. `build.mode` is `"per_file"` or `"full"`. `flow` is the head `flow` tool result for flow changes, else `null`.

- SARIF: version `2.1.0`, `tool.driver.name` `"Orion"`, one rule per kind with id `orion/<kind with dashes>`, `level` `error` / `warning` / `note` for high / medium / low, one location per result with a repo-relative `uri` and `startLine`.
- Markdown: a one-line summary, a table of changes (severity, kind, location, title), then one short section per high change. With zero changes it says so in one line.

- [ ] **Step 1: Write the failing tests:** the JSON has every key above; the SARIF dict has `version == "2.1.0"`, a rule for each kind present and a `uri` with no leading slash; the Markdown for zero changes is the single line `Orion found no security-relevant changes between <base> and <head>.`
- [ ] **Step 2: Run to see them fail, implement, run to pass, commit** as `feat(review): JSON, Markdown and SARIF reports`.

### Task 5: Segment cache, assembly and re-linking

**Files:**
- Create: `orion/graph/cache.py`, `orion/graph/incremental.py`
- Test: `tests/test_segment_cache.py`, `tests/test_incremental_assemble.py`

**Interfaces:**
- Produces:

```python
CACHE_VERSION = 1
def repo_id(repo: str) -> str
    # $ORION_REPO_ID, else the root commit sha (`git rev-list --max-parents=0 HEAD`), else sha1 of the absolute path
class SegmentCache:
    def __init__(self, root: str | None = None)      # default $ORION_CACHE_DIR or ~/.cache/orion/segments
    def key(self, repo_id: str, frontend: str, joern_version: str, rel_path: str, content_sha256: str) -> str
    def get(self, key: str) -> dict | None           # None on a miss or an unreadable entry
    def put(self, key: str, entry: dict) -> None     # atomic: temp file then os.replace
def split_by_file(segments_path: str) -> dict[str, dict]
    # rel_path -> {"file": <preamble FILE vertex>, "segments": [...], "callee_names": {call_id: full_name}}
def assemble(per_file: dict[str, dict], out_path: str) -> dict       # writes segments.jsonl; returns stats
```

Rules:

- `split_by_file` groups a full `segments.jsonl` by each segment's `source_file.file_id`. `callee_names` records, for every `call_edges` pair, the callee METHOD's `FULL_NAME`, so a link can be rebuilt later by name.
- `assemble` gives every node a new id that is stable per file: the high bits are a 32-bit hash of `rel_path`, the low bits the node's order within the file. It rewrites every id in a segment (`method_id`, `vertices`, `edges`, `callsites`, `call_edges`, `cross_rd`, `closure_targets`, `source_file.file_id`) and in the preamble. Two files hashing to the same 32 bits raise `IdCollision`.
- Re-linking happens inside `assemble`: a `call_edges` pair whose callee is an external stub, or whose callee is not in the assembled set, is pointed at the first-party METHOD with the same `FULL_NAME` when exactly one exists; otherwise it is left as it was or dropped if its target no longer exists.
- Files are written in sorted path order, so the output is deterministic.

- [ ] **Step 1: Write the failing tests** on small synthetic segment records:

```python
def test_split_then_assemble_keeps_every_relation():
    per_file = incremental.split_by_file(FULL_SEGMENTS)
    incremental.assemble(per_file, out)
    assert relation_multiset(out) == relation_multiset(FULL_SEGMENTS)     # compared by names, not ids

def test_a_call_into_a_reparsed_file_is_relinked_by_name():
    per_file = incremental.split_by_file(FULL_SEGMENTS)
    per_file["b.js"] = REPARSED_B_WITH_NEW_IDS
    incremental.assemble(per_file, out)
    assert callee_full_name(out, call_in="a.js::main") == "b.js::helper"

def test_a_corrupt_cache_entry_is_a_miss(tmp_path):
    c = cache.SegmentCache(str(tmp_path)); k = c.key("r", "jssrc", "4.0", "a.js", "0" * 64)
    c.put(k, ENTRY); corrupt(tmp_path, k)
    assert c.get(k) is None

def test_key_changes_with_content_path_frontend_and_joern_version(): ...
def test_assembly_is_deterministic(): ...
def test_colliding_path_hashes_raise(monkeypatch): ...
```

- [ ] **Step 2: Run to see them fail, implement, run to pass, commit** as `feat(graph): per-file segment cache with name-based re-linking`.

### Task 6: Per-file parsing and build wiring

**Files:**
- Modify: `orion/graph/incremental.py`, `orion/graph_build.py` (own block in `build`), `orion/cli.py` (`--incremental` flag)
- Test: `tests/test_incremental_plan.py`, `tests/test_incremental_wiring.py`

**Interfaces:**
- Produces:

```python
PER_FILE_FRONTENDS: frozenset[str] = frozenset({"jssrc", "pythonsrc"})
MAX_CHANGED_SHARE = 0.30
RESOLUTION_FILES = ("package.json", "tsconfig.json", "requirements.txt", "pyproject.toml", "setup.py", "pom.xml", "build.gradle")
@dataclass
class FilePlan: cached: list[str]; to_parse: list[str]; fallback_reason: str | None
def plan_files(repo: str, frontend: str, cache: SegmentCache) -> FilePlan
def build_segments(repo: str, frontend: str, cache: SegmentCache, work: str) -> tuple[str, dict]
    # (path to segments.jsonl, {"mode": "per_file" | "full", "files_parsed", "files_cached", "seconds", "fallback_reason"})
```

- `graph_build.build(..., incremental: bool = False)`. With `stream=True` and `incremental=True` it calls `build_segments`, then `stream_build.build_envelope("", work, profile, queue_size=..., resume=True)`, which reads an existing `segments.jsonl` without running the producer. The stats go into a `build`/`timing` event and into `scans.mark_complete(..., incremental=stats)`.
- `orion scan --incremental` passes the flag. The default is off.

Rules for `plan_files`, checked in this order, each setting `fallback_reason`:

1. frontend not in `PER_FILE_FRONTENDS`: `"per-file parsing is not enabled for <frontend>"`;
2. no cached entry for any source file: `"no cache yet"`;
3. a file in `RESOLUTION_FILES` changed since the cached build: `"<file> changed"`;
4. more than `MAX_CHANGED_SHARE` of source files need parsing: `"too many files changed"`;
5. the repo's build counter reaches `$ORION_INCREMENTAL_FULL_EVERY` (default 20): `"scheduled full rebuild"`.

With a fallback, `build_segments` does a full parse (`joern_adapter.ensure_cpg`, then `stream_build.run_producer`), stores every file's entry in the cache with `split_by_file`, and returns `mode="full"`. Without one, it copies only `to_parse` files into a mirror directory at the same relative paths, parses that mirror, stores the new entries, and assembles cached plus new entries.

- [ ] **Step 1: Write the failing tests** with Joern calls patched: one test per fallback rule asserting the exact reason; a deleted file is simply absent from the plan; `build(..., incremental=True)` calls `build_envelope` with `resume=True` and never calls the producer on the whole repo when the plan has no fallback; `orion scan` without the flag never touches the cache.
- [ ] **Step 2: Run to see them fail, implement, run to pass, commit** as `feat(graph): parse only changed files behind --incremental`.

### Task 7: Parity, per language

**Files:**
- Create: `tests/test_incremental_parity.py`, `docs/notes/incremental-parity-2026-12-30.md`

- [ ] **Step 1: Write the parity test** (slow; needs Joern and the fixtures). For NodeGoat (`jssrc`) and PyGoat (`pythonsrc`), each copied to a temp directory without its `cpg.bin`:

```python
@pytest.mark.slow
@pytest.mark.parametrize("touch", [ONE_ROUTE_FILE, ONE_DATA_FILE, FIVE_FILES])
def test_incremental_graph_equals_full_build(repo, touch):
    full = snapshot_of(build_batch(repo, incremental=False))
    warm_cache(repo)                              # one full incremental build fills the cache
    for f in touch: append_blank_line(repo / f)   # content changes, meaning does not
    inc = snapshot_of(build_batch(repo, incremental=True))
    assert stats.mode == "per_file"
    d = graph_snapshot.diff(shift_lines(full, touch), inc)
    assert not d["missing"] and not d["added"], graph_snapshot.format_diff(d)
```

Use `tests/graph_snapshot.py` for the comparison. Also assert the FLOWS_TO count is 217 for NodeGoat and 1075 for PyGoat on the incremental build with nothing touched.

- [ ] **Step 2: Run it.** `./.venv/bin/python -m pytest tests/test_incremental_parity.py -q -m slow`
- [ ] **Step 3: Act on the result, per language.** If a language passes, it stays in `PER_FILE_FRONTENDS`. If it fails and the cause is a fixable re-linking gap, fix it and rerun. If it fails because Joern's whole-repo type or call resolution cannot be reproduced per file, remove that frontend from `PER_FILE_FRONTENDS` and mark its parity test `xfail` with the reason. Do not weaken the comparison to make it pass.
- [ ] **Step 4: Write the note:** which languages are on per-file parsing, the measured seconds for a full build and for a one-file change on each fixture, and every difference found. Commit as `test(graph): incremental parity, with the per-language outcome`.

### Task 8: The review command

**Files:**
- Create: `orion/review/run.py`
- Modify: `orion/cli.py` (new `review` subparser and `_run_review`, own block)
- Test: `tests/test_review_run.py`, `tests/test_cli_review.py`, `tests/test_review_live.py`

**Interfaces:**
- `orion review --base REF --head REF [--repo PATH] [--out DIR] [--sarif FILE] [--md FILE] [--fail-on KIND[,KIND...]] [--no-model] [--no-incremental] [--keep-scans]`
- `run.review(repo: str, base: str, head: str, *, on_event, out_dir: str, model=None, incremental: bool = True, keep_scans: bool = False) -> dict` returns the `review.json` dict and writes `review.json`, `report.md` and `review.sarif` into `out_dir` (default `.orion/reviews/<id>/`).
- It resolves both refs to commits, adds two detached temporary worktrees, builds each with the extended sink profile, compares, renders, removes the worktrees, and deletes both scans unless `--keep-scans`.
- Exit codes: 0 done and no gating change; 3 a change whose kind is in `--fail-on` exists; 1 a build or tool failure; 2 usage error. `--fail-on` defaults to empty, so a plain run only reports.

- [ ] **Step 1: Write the failing token-free tests** with `build` and `compare` patched:

```python
def test_same_commit_reports_nothing_and_exits_0(git_repo):
    assert cli.main(["review", "--repo", str(git_repo), "--base", "HEAD", "--head", "HEAD"]) == 0

def test_fail_on_turns_a_change_into_exit_3(git_repo): ...

def test_a_missing_base_commit_names_fetch_depth(shallow_repo, capsys):
    assert cli.main(["review", "--repo", str(shallow_repo), "--base", "deadbeef", "--head", "HEAD"]) == 2
    assert "fetch-depth: 0" in capsys.readouterr().err

def test_a_failed_head_build_exits_1_and_writes_no_report(git_repo, tmp_path):
    assert cli.main([..., "--out", str(tmp_path)]) == 1 and not (tmp_path / "report.md").exists()

def test_temp_worktrees_are_removed_even_on_failure(git_repo): ...
```

- [ ] **Step 2: Write the live test** (slow; Joern and `live_neo4j_writes`): a temp git repo with a small Express app; commit 2 adds a route with no middleware that passes `req.query.cmd` to `child_process.exec`. `orion review --base HEAD~1 --head HEAD` reports one `new_flow` with severity `high` at the new file and line, and one entry-point change for the new route.
- [ ] **Step 3: Run to see them fail, implement, run to pass, commit** as `feat(cli): orion review`.

### Task 9: Explanations from a model

**Files:**
- Create: `orion/review/explain.py`, `orion/review/explain_prompt.txt`
- Modify: `orion/review/run.py`
- Test: `tests/test_review_explain.py`

**Interfaces:**
- `explain(model, ctx: ToolContext, change: Change, *, budget: Budget = Budget(max_steps=5, reply_tokens=300)) -> str | None`. It runs `loop.run` against the head scan and returns the answer, or `None` on any failure.
- `run.review` explains at most the ten most severe changes, and only when a model is configured and `--no-model` was not given. With a remote model it emits the remote notice first.

- [ ] **Step 1: Write the failing tests:** an explanation lands in `change.explanation`; a failing model leaves `None` and the review still exits 0; with no model the `model` field of `review.json` is `null` and no model is opened; an eleventh change gets no explanation.
- [ ] **Step 2: Run to see them fail, implement, run to pass, commit** as `feat(review): optional model explanations`.

### Task 10: Running in CI

**Files:**
- Create: `Dockerfile`, `action.yml`, `docs/ci/github-actions.yml`, `docs/ci/README.md`

**Interfaces:**
- The image holds Python 3.12, a Java runtime, the Joern version the local `~/joern/joern-cli` reports (pin that exact version), and Orion installed with the `semantic` extra. Its entry point is `orion`.
- `action.yml` is a composite action with inputs `base`, `head`, `fail-on`, `llm-base-url`, `llm-model`; the API key is read from the `ORION_LLM_API_KEY` environment variable the workflow sets from a secret.
- `docs/ci/github-actions.yml` is an example workflow, kept outside `.github/workflows/` so it does not run on this repo: `fetch-depth: 0`, a Neo4j 5 service container, `actions/cache` on `~/.cache/orion` keyed by the base commit, the review step, SARIF upload, and the report posted as a pull request comment.

- [ ] **Step 1: Build and run the image locally**

```bash
docker build -t orion:new-day .
docker run --rm --network host -v "$PWD/fixtures/NodeGoat:/repo" orion:new-day review --repo /repo --base HEAD~1 --head HEAD --no-model
```

Expected: exit code 0 and a `report.md` under `/repo/.orion/reviews/`.

- [ ] **Step 2: Write `docs/ci/README.md`:** how to add the workflow, what each input does, what the cache saves, and that a remote model sends code to that endpoint. State plainly whether the workflow has been run on GitHub; if it has not, say it is untested there.
- [ ] **Step 3: Commit** as `ci: container image, action and example workflow for orion review`.

### Task 11: Finish and merge

- [ ] **Step 1: Run everything**

```bash
./.venv/bin/python -m pytest -m "not slow" -q
./.venv/bin/python -m pytest tests/test_stream_build.py tests/test_schema_contract.py tests/test_incremental_parity.py -q -m slow
```

Expected: all pass or carry the documented `xfail` from Task 7; FLOWS_TO 217 and 1075.

- [ ] **Step 2: Show real output.** In the pull request body, paste the `report.md` from the live test repo, the timing table from Task 7's note, and which languages run per-file.
- [ ] **Step 3: Bring the branch up to date and merge**

```bash
git fetch krish && git merge krish/new-day
./.venv/bin/python -m pytest -m "not slow" -q
git push krish new-day-pr-review
gh pr create --repo krishkuchroo/orion --base new-day --head new-day-pr-review --title "New day 4: PR review and incremental graph" --body-file <body>
gh pr merge --repo krishkuchroo/orion --merge
```

If the merge from `new-day` conflicts outside this plan's own files and the fix is not obvious, stop and ask.
