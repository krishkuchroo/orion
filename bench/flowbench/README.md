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
- A **sink** is the line of the dangerous call. Its category is one of Orion's.
- Lists hold what the case is about, not everything in it. Extra sources and sinks in the graph are not counted.
- `note` says why. `sanitized` on a flow is optional: whether a known sanitizer is on the path.

## How it is scored

A case passes when every source, sink, flow and guard in it is right. `sanitized` is reported on its own.

Orion marks calls, so its source is the first call that takes the input, not the line that reads it. That is a
failure here, and hides the others, so a second table ignores the line of the source. A pass there says only that
the graph has some source and some flow into the sink. It does not say that the flow starts at the right value.

| Verdict | Meaning |
|---|---|
| other_source_line | the graph has a source, or a flow into the right sink, but on another line. Fails |
| false_flow | a flow into a sink that no input reaches |
| wrong_true | an open route is called guarded. The worst outcome |
| wrong_false | a guarded route is called open |
| unknown | the source has an answer and Orion says "unknown". Fails, but is not a wrong answer |
| handler_not_found | no route or entry point has that handler |
| not_built | the build failed, so every check in the case fails |

`tests/test_flowbench_format.py` checks the format and the scoring without Joern or Neo4j.
