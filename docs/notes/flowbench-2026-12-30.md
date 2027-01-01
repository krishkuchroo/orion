# Flow benchmark, first run (2026-12-30)

**Draft.** The 21 cases and their expected answers are a draft until Krish reviews them. They were written from the
source before the first run, and none was changed afterwards.

**5 of 21 cases pass.** All five are route cases. No flow case passes. No guard answer is wrong in either direction:
wrong-true 0, wrong-false 0, one "unknown" where the source has an answer.

- Command: `NEO4J_URI=bolt://localhost:7689 ORION_JOERN_HEAP_GB=2 ./.venv/bin/python -m bench.flowbench.run --json OUT`
- Orion at commit `834bd6b`, plus the benchmark itself
- What passes means, and each verdict: `bench/flowbench/README.md`

## Pass rate

| pattern | passes | JavaScript | Python | Java | after the fact: source line ignored |
|---|---|---|---|---|---|
| direct | 0/3 | fail | fail | fail | 1/3 (Java) |
| through_helper | 0/3 | fail | fail | fail | 2/3 (JavaScript, Java) |
| through_callback | 0/3 | fail | fail | fail | 2/3 (JavaScript, Java) |
| sanitized | 0/3 | fail | fail | fail | 1/3 (Java, not earned: gap 2) |
| constant_input | 0/3 | fail | fail | fail | 1/3 (JavaScript, says little: gap 3) |
| guarded_route | 2/3 | pass | pass | fail | 2/3 |
| unguarded_route | 3/3 | pass | pass | pass | 3/3 |
| **all** | **5/21** | **2/7** | **2/7** | **1/7** | **12/21** |

**The strict 5/21 is the result.** The last column was added after the fact, when the first results had been seen. Every
flow case fails on its source, mostly because it is marked on another line (gap 1), and that hides the rest. The column
accepts a source or a flow start on any line, which gives 12/21. Two of those passes are worth nothing:

- **Java `sanitized`** is not earned. The flow it accepts starts at the SQL call itself, not at the request (gap 2).
- **JavaScript `constant_input`** could not fail its flow check. Express has no SQL in candidate flows (gap 3).

## Per language, one check per expectation

| check | JavaScript | Python | Java |
|---|---|---|---|
| sources (5 each) | 5 on another line | 2 on another line, 3 missing | 5 on another line |
| sinks (5 each) | 5 right | 1 right, 4 wrong category | 5 right |
| flows (5 each) | 1 right, 2 from another line, 2 missing | 1 right, 1 from another line, 3 missing | 4 from another line, 1 false |
| `sanitized` (1 each, not in the pass rate) | not measured, no flow | not measured, no flow | wrong: false |
| guards (2 each) | 2 right | 2 right | 1 right, 1 unknown |

The two "right" flows are both `no_flow` answers, and Orion had no way to get them wrong (gaps 3 and 4). **So no
expected flow was found as written, and `sanitized` was never right.**

## Known gaps

`docs/notes/new-day-graph-gaps.md` has the code behind each one, under its own numbers.

1. **A source is marked at the first call that takes the input, not at the line that reads it.** In 12 of 15 flow cases
   the graph's sources are all on another line. This may be a difference in meaning and not a fault: Krish decides
   whether the cases or the graph should move.
2. **Every call in an entry function starts a flow, whatever its arguments are.** This gives the false flow in Java's
   `constant_input`, and the flow in `sanitized` that skips `parseInt` and is marked not sanitized. In Python's
   `through_callback`, `find` is taken for an entry function and the same happens. Java's `this` also counts as untrusted
   input, which marks calls such as `this.jdbc.…` as sources.
   *Corrected: this note first blamed `this` for the two Java flows. Without `this` they stay the same.*
3. **Express: SQL is not a kind of candidate flow.** The `sinks` tool knows SQL, but candidate flows use the Express
   profile's own list, which has no SQL. Fails `direct` and `sanitized`; `constant_input` cannot fail on it.
4. **Flask: `request` is not a source, and views without parameters are not entry functions.** In `direct` and `sanitized` the graph
   has the right FLOWS_TO edge (10 to 13, 11 to 12), but nothing marks its start as input. The flow
   check of `constant_input` cannot fail.
5. **Python: `db.execute(sql)` is called `code_exec`, not `sql`.** "exec" is part of "execute", and the more severe
   kind wins. It is then only a text match, so the `sinks` tool leaves it out unless asked for `match: any`.
6. **Python: `subprocess.run(…, shell=True)` is not a known sink.**
7. **Any assignment is a `prototype_pollution` text match**, because "assign" is in the operator's name. Not scored
   here; it is what line 9 of the Python helper case was given instead of `code_exec`.
8. **Spring: `@PreAuthorize("hasRole('ADMIN')")` reads "unknown".** Known before this run.

## Every failure

| case | check | expected | the graph has |
|---|---|---|---|
| js direct | source | line 8 | line 10 |
| | flow | 8 to 10 | none into line 10 |
| js through_helper | source | line 12 | lines 8, 13 |
| | flow | 12 to 8 | 8 to 8 |
| js through_callback | source | line 8 | lines 10, 12 |
| | flow | 8 to 12 | 12 to 12 |
| js sanitized | source | line 8 | line 9 |
| | flow | 8 to 9 | none into line 9 |
| | sanitized | true | not measured |
| js constant_input | source | line 9 | line 12 |
| python direct | source | line 10 | none |
| | sink | sql, line 13 | code_exec (text match) |
| | flow | 10 to 13 | none into line 13 |
| python through_helper | source | line 15 | line 9 |
| | sink | code_exec, line 9 | prototype_pollution (text match) |
| | flow | 15 to 9 | none into line 9 |
| python through_callback | source | line 18 | line 21 |
| | sink | sql, line 21 | code_exec (text match) |
| | flow | 18 to 21 | 21 to 21 |
| python sanitized | source | line 11 | none |
| | flow | 11 to 12 | none into line 12 |
| | sanitized | true | not measured |
| python constant_input | source | line 11 | none |
| | sink | sql, line 13 | code_exec (text match) |
| java direct | source | line 19 | line 21 |
| | flow | 19 to 21 | 21 to 21 |
| java through_helper | source | line 13 | lines 14, 19 |
| | flow | 13 to 19 | 19 to 19 |
| java through_callback | source | line 20 | line 23 |
| | flow | 20 to 23 | 23 to 23 |
| java sanitized | source | line 19 | lines 20, 21 |
| | flow | 19 to 21 | 21 to 21 |
| | sanitized | true | false |
| java constant_input | source | line 22 | lines 23, 24 |
| | flow | no flow 22 to 23 | 23 to 23 |
| java guarded_route | guard | `listUsers` "true" | "unknown" |

## How it was run

Twice. In the first run a mistake in the runner stopped the six route cases before their guards were read. The runner
was fixed, and all 21 cases were run again. The 15 flow cases gave the same facts both times. Joern parsed every case.

The outcome is pinned in `bench/flowbench/measured.json`, and a slow test compares a new run with it. The first such run,
later the same day at commit `d54aa1d`, matched in all 21 cases and all 54 expectations.

One case per pattern and language is too few for a rate that means much: read the gaps, not the percentages.
