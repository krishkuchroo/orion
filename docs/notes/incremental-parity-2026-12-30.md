# Incremental build parity, 2026-12-30

Plan 4, Task 7. Question: does a per-file (incremental) build give the same graph as a whole-repo build?

## Result (run 2026-12-30): no language passes, per-file parsing is off

`tests/test_incremental_parity.py` (8 cases, slow, Joern 4.0.569) was run three times with the same result
each time. With per-file parsing forced on for the fixture's language:

| Case | NodeGoat (`jssrc`) | PyGoat (`pythonsrc`) |
|---|---|---|
| untouched repo, built twice from the cache | pass (217 FLOWS_TO) | pass (1075 FLOWS_TO) |
| one route file touched | **fail** (`app/routes/index.js`) | pass (`introduction/urls.py`) |
| one data file touched | pass (`app/data/user-dao.js`) | pass (`introduction/models.py`) |
| five files touched | pass | **fail** (includes `introduction/apis.py`) |

So `incremental.PER_FILE_FRONTENDS` is now empty: `orion scan --incremental` and `orion review` parse the
whole repo on every build (`fallback_reason`: "per-file parsing is not enabled for <frontend>") and write no
cache. Their output is the output of a normal build. The two failing cases are marked `xfail` (strict) with
the reason; the comparison was not changed. The test switches per-file parsing on for itself, so it keeps
measuring. Final run: 6 passed, 2 xfailed in 153 s.

### Why it fails

Joern resolves calls and types across the whole repo. A changed file parsed alone in the mirror folder gets
different callee names, and no first-party function has those names, so the link cannot be made by name.

- **`jssrc`, `app/routes/index.js`.** With the repo in view, `new SessionHandler(db)` points at
  `app/routes/session.js::program:SessionHandler`. Alone, it points at an external stub named `session`
  (same for the six other handlers: 7 extra stub methods). The `app.get(...)` / `app.use(...)` calls also
  lose their resolved types (`express:Router:<returnValue>:get` and others), because `app` is a parameter
  whose type comes from `server.js`. 33 call links differ, RESOLVES_TO is 2021 instead of 2047. FLOWS_TO
  is the same, but the call graph is not, so 81 CandidateFlows get a different rank.
- **`pythonsrc`, `introduction/apis.py`.** `from introduction.playground.ssrf import main` then
  `main.ssrf_lab(x)`. With the repo in view the callee is `introduction/playground/ssrf/main.py:<module>.ssrf_lab`.
  Alone, Joern guesses `introduction/playground/ssrf.py:<module>.main.ssrf_lab`. The call is not linked, 2
  FLOWS_TO into `playground/ssrf/main.py` line 7 are lost, and 32 CandidateFlow ranks move.

The cases that pass do so because the files they touch make no call that is resolved through another file.
That is luck of the case, not proof for the language.

This is not a gap in the re-linking. Re-linking by name is right when the names are right; here the names
themselves depend on what else Joern can see. Guessing the whole-repo name from the lone-file name would be
a per-language heuristic with no way to prove it complete, so it was not done.

### Timings (one run each, this machine, other heavy jobs stopped)

Parse plus the graph steps up to `pathfind`, no Neo4j. "One file changed" is with per-file parsing forced
on, which is NOT what Orion does today.

| Fixture | Full build (s) | One file changed, per-file forced on (s) | Nothing changed, from cache (s) | Parity |
|---|---|---|---|---|
| NodeGoat (`jssrc`, 50 source files) | 7.2 | 6.0 (`app/data/user-dao.js`) | 0.3 | fails |
| PyGoat (`pythonsrc`, 80 source files) | 8.1 | 6.8 (`introduction/models.py`) | 1.6 | fails |

On repos this small, starting Joern costs most of the time, so parsing one file saves about a second. The
saving on a large repo was not measured.

### What would make it work (not built)

Parse the changed files together with every file whose names they depend on, or keep Joern's whole-repo
type information between builds. Neither is a small change, and either needs this test to pass with no
xfail before a language goes back into `PER_FILE_FRONTENDS`.

## Earlier check without Joern (before the test was run)

One thing could be checked without running Joern: that splitting a whole-repo `segments.jsonl` by file and
assembling it again loses nothing. This was run by hand on segment files that earlier stream builds had left
in the temp folder (one of 281 function segments, one of 843), then both the original and the assembled file
were put through the unchanged stream consumer (`stream_build.build_envelope`):

| Segments file | Files | Segments | Relations by name | FLOWS_TO original | FLOWS_TO assembled | Nodes / edges |
|---|---|---|---|---|---|---|
| 281 segments, `jssrc` (NodeGoat profile) | 25 | 281 (141 file-less stubs) | identical | 217 | 217 | 3570 / 4456 both |
| 843 segments, `pythonsrc` (PyGoat profile) | 81 (one is Joern's `N/A`) | 843 (384 stubs) | identical | 1075 | 1075 | 10933 / 21339 both |

`entry_methods` were equal in both. No call link and no stub was dropped.

What this does and does not show:

- It shows that the id rewriting, the per-file split, the stub handling and the name-based re-linking keep
  a whole-repo parse intact, and that the consumer accepts an assembled file.
- It does **not** show parity for a changed file. In a real incremental build the changed file is parsed
  alone in a mirror folder, and Joern may resolve its calls differently without the rest of the repo. Only
  the slow test answers that.
- The two segment files were leftovers whose origin was not recorded. Their counts match the pinned fixtures
  (217 and 1075), but treat the table as a check of the code, not as a measurement of the fixtures.

## Risks named before the run

- A call from a changed file into an unchanged file is named differently when parsed alone: **confirmed**,
  this is the failure above, for both languages.
- A call from an unchanged file into a changed file whose function was renamed or removed is dropped, where
  a whole-repo parse might point it at an external stub: not tested (the test only appends a blank line).
- Files Joern ignores (for NodeGoat: `Gruntfile.js`, the test folders) are remembered as empty entries, so
  they are not parsed again.
- A moved file is treated as a deleted file plus a new file, not as a reason for a full rebuild.

## Looked at again on 2026-12-31: it stays off

Asked to make the per-file build accurate. Not done, and no code changed, because no version of it can be shown to
equal a whole-repo build:

- A lone file gets different callee names because Joern's resolution is whole-program (above). Parsing the changed
  file together with its neighbours would help only if every file that can change a name is in view: what it
  imports, what imports it (`app` in `routes/index.js` gets its type from `server.js`), and theirs in turn. For an
  application that is nearly the whole repo, so little parsing is saved; a smaller neighbourhood is a guess.
- There is no cheap check, after a partial parse, that the names are the whole-repo names: only the whole parse
  says so.

What is accurate and already works: a repo with no changed file is rebuilt from the cache (0.3 s and 1.6 s above).
Where the time of a full build goes on a large repo (parse, data flow, the Python consumer, the database write) has
not been measured; that measurement should come before any more work here, because only the parse can be made
per-file.
