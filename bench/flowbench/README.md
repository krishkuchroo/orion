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

**Measured on 2026-12-31: 21 of 21 cases pass strictly.** A scan with the taint layer (`graph/taintflow.py`) is
read through it: a source is a node with `reads_input`, a call or a parameter, and the flows are TaintFlows. The
last failure, Java `guarded_route`, passes since the argument of `@PreAuthorize` is read (it was 20 of 21 earlier
the same day).

Before the taint layer, on 2026-12-30, the same cases read through `is_source` and CandidateFlow gave 5 of 21
strictly and 9 of 21 with either start (the first call that takes the input also counts, Krish's rule since
2026-12-30); ignoring the line of the source, 12 of 21. A scan without the layer, such as a `--no-stream` build, is
still read that way, and `measured.json` pins both `passed` and `passed_either_start`.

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

`measured.json` holds what the 2026-12-31 run gave for every expectation, failures included. It is a measurement, not a
goal. `tests/test_flowbench_measured.py` (slow; needs Joern, Neo4j and `ORION_LIVE_NEO4J=1`) runs the cases again and
fails when any of them moves, up or down. When the change is meant, pin the new outcome:

```
./.venv/bin/python -m bench.flowbench.run --write-measured
```

What is behind the failures: `docs/notes/new-day-graph-gaps.md`.

`tests/test_flowbench_format.py` checks the format and the scoring without Joern or Neo4j.
