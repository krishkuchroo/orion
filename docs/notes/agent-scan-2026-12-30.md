# First agent scan run, 2026-12-30

Plan 3, Task 8. One run of `orion scan --engine agent` on NodeGoat with the local model. The numbers are stated as
they came out. No accuracy conclusion is drawn: nobody has checked the verdicts against the known NodeGoat flaws.

## How it was run

- Code: `new-day` with the chat, scan and PR review branches merged locally (pull requests 10, 11, 12), before they
  were merged on GitHub.
- Model: Qwen3.5-4B, 4-bit, converted locally (`~/.cache/orion/models/qwen3.5-4b-4bit-local`), in-process (MLX).
- Database: the scratch Neo4j on `bolt://localhost:7689`. Machine: MacBook Pro M4, 16 GB.
- Command:
  `python -m orion.cli scan fixtures/NodeGoat --engine agent --max-flows 10 --max-entries 5 --json <file> --run-dir <dir>`
- One run, default sampling and seed, nothing retried.

## What happened

| Measure | Value |
|---|---|
| Exit code | 0 |
| Run status | complete |
| Whole run, build included | 1168.66 s (19 min 29 s) |
| Peak memory footprint of the process | 7,410,601,296 bytes |
| Items worked | 15 of 15 (10 flows, 5 entry points), 0 failed |
| Leads | 11 (0 duplicates, 0 dropped) |
| Verdicts | 6 CONFIRM, 4 REJECT, 1 INCONCLUSIVE |
| Tool steps | 64 (34 investigate, 30 verify), 3 with an error |
| Prompt tokens | 221,395 |
| Completion tokens | 3,477 |
| Model and tool time in the steps | 672.6 s, of which tools 3.7 s |

Tools used: `read_code` 26, `read_function` 17, `search_code` 9, `find_function` 7, `overview` 2, `sinks` 2,
`entry_points` 1.

Plan checks: every `decision` is one of the four values, and every lead's `file` exists in the fixture.

## The verdicts, unchecked

| Decision | File | Claim, shortened |
|---|---|---|
| INCONCLUSIVE | `app/routes/contributions.js` | `eval()` on `req.body.preTax`, `afterTax`, `roth` |
| CONFIRM | `app/routes/contributions.js` | `eval()` on `req.body.afterTax` |
| CONFIRM | `app/routes/contributions.js` | `eval()` on request body input |
| REJECT | `app/data/research-dao.js` | `symbol` used as a property key, prototype pollution |
| REJECT | `app/data/research-dao.js` | `symbol` assigned to a prototype symbol |
| CONFIRM | `app/routes/error.js` | error object given to the view without sanitizing |
| REJECT | `artifacts/db-reset.js` | `tryDropCollection(name)` reachable from input |
| REJECT | `app/data/allocations-dao.js` | `.alloc` on untrusted input |
| CONFIRM | `app/routes/session.js` | `environmentalScripts` rendered without sanitizing |
| CONFIRM | `app/routes/index.js` | login takes request body input without validation |
| CONFIRM | `app/data/user-dao.js` | password stored in plain text |

Seen in the output, not judged: the three `contributions.js` leads describe the same `eval()` and were not merged as
duplicates; several claims name "prototype pollution" for code that is about something else.

The raw files are in `docs/notes/agent-scan-2026-12-30/`: `verdicts.json` and `steps.jsonl`.
