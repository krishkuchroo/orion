# What the graph gets wrong (2026-12-30)

Gaps found while the security overlay and its benchmarks were built. Nothing here is fixed. "Decided by" was checked by
reading the code; anything that was not is marked "not confirmed".

**"Fix changes" matters because FLOWS_TO edges and the CandidateFlow set are frozen for now:**

- **overlay only**: call roles, routes, guards or counts change; FLOWS_TO and the CandidateFlow set do not
- **flows**: FLOWS_TO or the CandidateFlow set changes

**2026-12-31:** the taint layer (`orion/graph/taintflow.py`, `docs/notes/taint-layer-2026-12-31.md`) answers gaps
1 to 8 for the agent's tools, beside the frozen flows: the flow benchmark went from 5 to 20 of 21. FLOWS_TO and
CandidateFlow are unchanged, so every gap below still stands for the lm and Claude engines.

| # | gap | fix changes |
|---|---|---|
| 1 | A source is marked at the call that takes the input | open question |
| 2 | Every call in an entry function starts a flow | flows |
| 3 | Java `this` counts as untrusted | flows |
| 4 | Nearly every candidate flow is one step | flows |
| 5 | Express: no SQL in candidate flows | flows |
| 6 | Flask: `request` is not a source; views without parameters are not entry points | flows |
| 7 | Python: `db.execute` is `code_exec` | role: overlay only; flow category: flows |
| 8 | Python: `subprocess.run(shell=True)` is no sink | role: overlay only; candidate flow: flows |
| 9 | Every assignment is a `prototype_pollution` text match | overlay only, for default scans |
| 10 | Spring `@PreAuthorize`, `@Secured` read "unknown" | overlay only |
| 11 | Spring security on the class or in the configuration is not seen | overlay only |
| 12 | Express `app.use(auth)` is not seen | overlay only |
| 13 | Harmless wrappers read "unknown"; guards with plain names read "false" | overlay only |
| 14 | Express handlers without a name are not entry points | flows |
| 15 | `callers` is empty for handlers assigned to a property | flows, if done in the base graph |
| 16 | Roles and counts are stale after `orion reanalyze` | overlay only |
| 17 | `n_functions` counts functions Joern invented | overlay only |

## Sources and flows

### 1. A source is marked at the first call that takes the input, not at the line that reads it
- **Shows in:** flowbench. In 12 of the 15 flow cases the marked sources are on other lines than the one that reads the
  input (the other 3 have none: gap 6). `js/direct` reads `req.query.category` on line 8; the graph
  marks `db.query(sql)` on line 10.
- **Decided by:** `collapse_flows` in `orion/graph/joern_adapter.py`, and `build_summary` and `stitch` in
  `orion/graph/taint_summary.py`, which a normal scan uses. They follow the input to the first real call that takes it
  and record a FLOWS_TO edge from that call to itself. Field access is an operator, not a real call.
  `_call_props` in `orion/graph/overlay.py` sets `is_source` from those edges.
- **Open question for Krish:** which of the two should move?
  - **Move the cases.** `expected.json` would name the first call that takes the input. Nothing in the graph changes.
    The benchmark then no longer checks that the graph knows where input is read.
  - **Move the graph.** The line that reads the input would be marked. `is_source` on `req.query.x` could be overlay
    only, but a flow that starts there changes the CandidateFlow set. A Spring parameter is not a call and has no line
    in the graph, so it needs more than a role.

### 2. Every call inside an entry function starts a flow
- **Shows in:** flowbench `java/constant_input`: a flow into `queryForList(TOP_PRODUCTS)`, which no input reaches. In
  `java/sanitized` the flow starts at the SQL call itself, so `parseInt` is not on it and `sanitized` is false. In
  `python/through_callback` the inner function `find` is taken for an entry function, and its calls become flows.
- **Decided by:** `_sources` in `orion/graph/pathfind.py`. It adds every call an entry function contains, whatever its
  arguments are.
- **Tried:** without this rule and without gap 3, the false flow is gone and `java/sanitized` gets the two-step flow
  from `parseInt`. Removing gap 3 alone changes neither.
- **Fix changes:** flows.

### 3. Java: `this` counts as untrusted input
- **Shows in:** flowbench `java/constant_input`: `this.jdbc.queryForList(TOP_PRODUCTS)` is marked `is_source`.
- **Decided by:** `collapse_flows` (`joern_adapter.py`) and `build_summary` (`taint_summary.py`). Every parameter of an
  entry function is a source, and Joern lists `this` as parameter 0. Only the generic profile does this, so not Express.
  Whether Python's `self` does the same: not confirmed.
- **Fix changes:** flows (FLOWS_TO). The `is_source` role alone could skip the receiver in the overlay.

### 4. Nearly every candidate flow is one step
- **Shows in:** NodeGoat has 117 steps in 116 flows, PyGoat 98 in 98. `sanitized` is true for 1 and 0 of them.
- **Decided by:** `pathfind` in `orion/graph/pathfind.py`. It takes the shortest path from any source, and a sink that is
  a source itself (gaps 1 and 2) is a path of one step.
- **So:** `flow_level` in `overlay.py` looks for a sanitizer in the steps before the sink, and one step has none:
  `sanitized` is then always false. `flow_steps_connected` in `orion/check.py` compares steps that follow each other,
  so it has almost nothing to check.
- **Fix changes:** flows.

### 5. Express: candidate flows have no SQL category
- **Shows in:** flowbench `js/direct` and `js/sanitized`: the call is marked as an SQL sink, and no flow ends there.
- **Decided by:** the `EXPRESS` profile in `orion/graph/profiles.py` has no `sql` in `sink_hints`, and `pathfind` reads
  only the profile. The sink roles use the wider `role_vocab`, which has it.
- **Fix changes:** flows (new ones).

### 6. Flask: `request` is not a source, and views without parameters are not entry points
- **Shows in:** flowbench `python/direct`, `sanitized` and `constant_input`: no source at all. The FLOWS_TO edges from
  `request.args.get` and `quote` to the sink are there; nothing marks their start as input.
- **Decided by:** `select_profile` in `profiles.py` gives Flask the `GENERIC` profile, which has no request names.
  `_entry_method_ids_from` in `joern_adapter.py` skips functions without parameters. In guardbench the views that take
  a `name` are entry points and `index()` is not.
- **Fix changes:** flows.

## Sinks

### 7. Python: `db.execute(sql)` is `code_exec`, not `sql`
- **Shows in:** flowbench `python/direct`, `through_callback`, `constant_input`.
- **Decided by:** `_classify_sink` in `pathfind.py` finds the hint "exec" inside "execute", and the more severe kind wins.
  `classify_sink` in `overlay.py` keeps that answer over its own match by name, as a "text" match. The `sinks` tool
  leaves text matches out unless asked.
- **Fix changes:** overlay only for the role on the call. The category and rank of a candidate flow come from
  `_classify_sink`, so changing that changes flows.

### 8. Python: `subprocess.run(..., shell=True)` is not a sink
- **Shows in:** flowbench `python/through_helper`.
- **Decided by:** the `code_exec` hints of `GENERIC` in `profiles.py`: eval, exec, system, spawn.
- **Fix changes:** overlay only if the hint goes in `role_vocab`; flows if it goes in the profile.

### 9. Every assignment is a `prototype_pollution` text match
- **Shows in:** every flowbench case, such as `const app = express()`. Seen only with `match: any` or `text`.
- **Decided by:** the hint "assign" in `LM_SINK_HINTS` (`profiles.py`) is found in the name `<operator>.assignment` by
  `_classify_sink` (`pathfind.py`).
- **Fix changes:** overlay only for default scans, whose profiles do not have these hints. A scan with the LM sinks uses
  them for candidate flows too, so there a changed hint changes flows.

## Routes and guards

### 10. Spring: `@PreAuthorize` and `@Secured` always read "unknown" (fixed 2026-12-31)
- **Fixed:** the envelope carries the annotation's text (`method_annotation_text`) and
  `overlay._annotation_standing` reads it: a role or authentication check is a guard, `permitAll()` is open, an
  expression in neither set of words stays "unknown". `@PermitAll` is open too.
- **Shows in:** flowbench `java/guarded_route`; guardbench spring. `@RolesAllowed` does give "true".
- **Decided by:** `_UNREAD_ANNOTATIONS` and `_Routes._annotated` in `overlay.py`. The argument decides
  (`permitAll()` lets everyone in), and `_method_annotations` in `joern_adapter.py` passes on names only.
- **Fix changes:** overlay only. The envelope would have to carry the text, and `normalize` ignores that part of it.

### 11. Spring: security on the class or in the security configuration is not seen
- **Shows in:** guardbench README, known limits. Such routes read "false" although they are protected.
- **Decided by:** `_method_annotations` in `joern_adapter.py` reads a method's own annotations only, and nothing reads the
  configuration.
- **Fix changes:** overlay only.

### 12. Express: `app.use(auth)` for a whole router is not seen
- **Shows in:** guardbench README, known limits. The routes behind it read "false" although they are protected.
- **Decided by:** `_Routes._middleware_call` in `overlay.py`. A `use` without a path is not a route, and is dropped; one
  with a path (`app.use("/api", requireAuth)`) is dropped too, and neither is applied to other routes.
- **Fix changes:** overlay only.

### 13. Harmless wrappers read "unknown", and guards with plain names read "false"
- **Shows in:** `asyncHandler(ctl.show)` is "unknown"; a middleware called `load` that does check the caller is "false"
  (Task 6b report).
- **Decided by:** `_RECOGNISED`, `_shape` and `_standing` in `overlay.py`, with the word lists in `profiles.py`. A guard
  is known by its name; the body of the function is not read.
- **Fix changes:** overlay only.

## Functions and counts

### 14. Express handlers without a name of their own are not entry points
- **Shows in:** NodeGoat. Its handlers are written `this.show = (req, res) => {...}`, and Joern calls them `<lambda>N`. Its
  24 entry points are constructors and helpers, none of the 19 route handlers.
- **Decided by:** `_entry_method_ids_from` in `joern_adapter.py` skips every name that starts with "<".
- **Worked around:** `Route` nodes hold the guard facts, and `alias` holds the property's name (`overlay.py`). 35 of
  NodeGoat's 91 lambdas have an alias.
- **Fix changes:** flows. New entry points add starts for candidate flows (gap 2).

### 15. `callers` is empty for handlers assigned to a property
- **Shows in:** NodeGoat: `callers("validateLogin")` is empty, although `routes/session.js` calls
  `userDAO.validateLogin(...)`.
- **Decided by:** `_callers` in `orion/agent/tools.py` reads RESOLVES_TO. `normalize` in `joern_adapter.py` makes those from
  Joern's own call edges (`emit_segments.sc`), and there is none for this call. Why Joern does not resolve it: not
  confirmed.
- **Fix changes:** flows if the call edges are added to the base graph: they also decide which functions are entry points
  and how FLOWS_TO crosses functions. A separate overlay edge would change neither.

### 16. After `orion reanalyze`, call roles and rolled-up counts are stale
- **Shows in:** Task 7 and 8 reports. When the flows changed, the `counts_roll_up` check fails on `n_flows` until the scan
  is rebuilt with `orion scan`.
- **Decided by:** `refresh_flows` in `orion/graph/overlay_store.py` redoes the flow level only.
- **Fix changes:** overlay only.

### 17. `n_functions` counts functions Joern invented
- **Shows in:** 25 of NodeGoat's 140 and 278 of PyGoat's 459, such as `:program` and `<metaClassAdapter>`.
- **Decided by:** `_tally` in `overlay.py` counts every `CpgMethod` that is not external. `_TRUTH` in `orion/check.py` counts
  the same way, so both would have to change.
- **Fix changes:** overlay only.

## Where the numbers come from

Flowbench: `docs/notes/flowbench-2026-12-30.md` and `bench/flowbench/measured.json`. NodeGoat and PyGoat counts were
measured by the earlier tasks of this build and not measured again for this note.
