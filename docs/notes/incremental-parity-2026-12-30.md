# Incremental build parity, 2026-12-30

Plan 4, Task 7. Question: does a per-file (incremental) build give the same graph as a whole-repo build?

## Status: the parity test is written and has NOT been run

`tests/test_incremental_parity.py` (8 cases, slow, needs Joern) was not run in the build session. Joern
builds were held for the combined test pass (four sessions on one 16 GB machine). So:

- **No language has passed parity yet.** `incremental.PER_FILE_FRONTENDS` is still `{"jssrc", "pythonsrc"}`
  as the plan wrote it, which means per-file parsing is switched on without proof. This is the first thing
  for the combined test pass to settle.
- **No timings were measured.** The table the plan asks for (seconds for a full build and for a one-file
  change, per fixture) is empty.

| Fixture | Full build (s) | One-file change (s) | Parity |
|---|---|---|---|
| NodeGoat (`jssrc`) | not measured | not measured | not run |
| PyGoat (`pythonsrc`) | not measured | not measured | not run |

Run it, holding the heavy-job lock:

    ./.venv/bin/python -m pytest tests/test_incremental_parity.py -q -m slow

Then, per language (plan 4, Task 7, step 3): if it passes, it stays in `PER_FILE_FRONTENDS`. If it fails for
a re-linking gap that can be fixed, fix it and rerun. If it fails because Joern resolves calls or types across
the whole repo in a way one file alone cannot reproduce, remove that frontend from `PER_FILE_FRONTENDS` and
mark its cases `xfail` with the reason. Do not weaken the comparison.

## What was checked instead (no Joern)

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

## Known risks for the slow test to confirm or clear

- A call from an unchanged file into a changed file is re-linked by the callee's `FULL_NAME`. If the changed
  file's function was renamed or removed, the link is dropped; a whole-repo parse might instead point the call
  at an external stub.
- A call from a changed file into an unchanged file: parsed alone, Joern may name the callee differently
  (for example `<unknownFullName>`) than it does with the whole repo in view. Then no first-party function
  has that name and the call is not linked. This is the most likely cause of a parity failure.
- Files Joern ignores (for NodeGoat: `Gruntfile.js`, the test folders) are remembered as empty entries, so
  they are not parsed again.
- A moved file is treated as a deleted file plus a new file, not as a reason for a full rebuild.
