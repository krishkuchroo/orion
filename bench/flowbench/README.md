# Flow benchmark

**Draft.** The cases and their expected answers are a draft until Krish reviews them.

21 small hand-written programs: seven patterns, each in JavaScript (Express), Python (Flask) and Java (a Spring
controller). Each `expected.json` says what a person sees in the source. The answers never come from Orion's output:
if Orion disagrees, change Orion, not the answer.

```
./.venv/bin/python -m bench.flowbench.run             # needs Joern and Neo4j; one build per case, no model
./.venv/bin/python -m bench.flowbench.run --lang js --json out.json
```

Each case is built as its own scan, `flowbench-<lang>-<pattern>`, and that scan is deleted afterwards.

| Pattern | The case | Expected |
|---|---|---|
| direct | request input reaches a sink in the same function | flow |
| through_helper | through a helper function | flow |
| through_callback | through a callback or closure | flow |
| sanitized | through a known sanitizer | flow, marked sanitized |
| constant_input | a constant reaches the sink; the input goes elsewhere | no flow |
| guarded_route | a guard runs before the handler | guarded "true" |
| unguarded_route | nothing does | guarded "false" |

## How the answers are written

- A **source** is the line where the program reads the request (`req.query.x`, `request.args`), or, in Spring, the
  line that declares the handler's parameter.
- `first_call_line` (on a source) and `source_first_call_line` (on a flow) give the line of the first call that takes
  the input, read from the source by hand like every other answer. Orion marks calls, so this is where its source can
  be. Krish's rule (2026-12-30): a source or a flow start at either line counts.
- A **sink** is the line of the dangerous call. Its category is one of Orion's.
- Lists hold what the case is about, not everything in it. Extra sources and sinks in the graph are not counted.
- `note` says why. `sanitized` on a flow is optional: whether a known sanitizer is on the path.

## How it is scored

A case passes when every source, sink, flow and guard in it is right. `sanitized` is reported on its own.

**Measured on 2026-12-30: 5 of 21 cases pass strictly, 9 of 21 with either start.** Strict means the source is the
line that reads the input. Either start, Krish's rule since 2026-12-30, also accepts the first call that takes the
input; `measured.json` pins both (`passed`, `passed_either_start`).

Orion marks calls, so its source is the first call that takes the input, not the line that reads it. That is a
failure here, and hides the others. A second table, added after the first results had been seen, ignores the line of the
source: 12 of 21. A pass there says only that the graph has some source and some flow into the sink. Two of the 12 are
worth nothing: Java `sanitized` is not earned (its flow starts at the SQL call itself), and JavaScript `constant_input`
could not fail its flow check (Express has no SQL in candidate flows).

| Verdict | Meaning |
|---|---|
| right_first_call | the source, or the start of the flow, is at the first call that takes the input. Fails the strict score, passes "either start" |
| other_source_line | the graph has a source, or a flow into the right sink, but on another line. Fails |
| false_flow | a flow into a sink that no input reaches |
| wrong_true | an open route is called guarded. The worst outcome |
| wrong_false | a guarded route is called open |
| unknown | the source has an answer and Orion says "unknown". Fails, but is not a wrong answer |
| handler_not_found | no route or entry point has that handler |
| not_built | the build failed, so every check in the case fails |

## The pinned outcome

`measured.json` holds what the 2026-12-30 run gave for every expectation, failures included. It is a measurement, not a
goal. `tests/test_flowbench_measured.py` (slow; needs Joern, Neo4j and `ORION_LIVE_NEO4J=1`) runs the cases again and
fails when any of them moves, up or down. When the change is meant, pin the new outcome:

```
./.venv/bin/python -m bench.flowbench.run --write-measured
```

What is behind the failures: `docs/notes/new-day-graph-gaps.md`.

`tests/test_flowbench_format.py` checks the format and the scoring without Joern or Neo4j.
