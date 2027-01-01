# Evaluation metrics (2026-12-31)

What to measure for the new Orion, layer by layer, so that a miss can be placed: the graph, the tools, or the model.
"Built" means a script computes it today. Nothing here is a result.

## Layer 1: the graph (no model)

| Metric | Definition | Built |
|---|---|---|
| Build rate | pairs whose two commits build / pairs tried | `bench.cvegraph` |
| Fix-site coverage | pairs with a call on the lines the fix changed / built | `bench.cvegraph` |
| Flow through fix | pairs with a flow through such a call / built. The ceiling for any model | `bench.cvegraph` |
| Fix sensitivity | pairs where that flow has no counterpart on the fixed commit / built | `bench.cvegraph` |
| Reading load | flows per scan, median | `bench.cvegraph` |
| Rank of the right flow | best rank of a flow through the fix, median; share in the top 10 | `bench.cvegraph` |
| Signal share | flows through a fix / all flows | `bench.cvegraph` |
| Pattern cases | flowbench cases that pass strictly / 21 | `bench.flowbench` |
| Guard answers | wrong-true and wrong-false guard verdicts (wrong-true is the worst) | `bench.guardbench` |

## Layer 2: the agent's work (model in the loop)

| Metric | Definition | Built |
|---|---|---|
| Caught | CVEs with a CONFIRM finding at the fix site (same file, and function or line within 10) / CVEs run | matching rule in `eval/match.py`; no agent arm yet |
| Caught, given the graph could | caught / pairs where layer 1 has a flow through the fix. Separates model misses from graph misses | not built |
| False alarms | CONFIRM findings on the fixed commit at the fix site, and CONFIRM findings on the OWASP safe cases | not built |
| Grounded citations | findings whose every cited file and line was shown by a tool result / findings | checked per answer in `orion/agent`; not summed |
| Steps and tokens | tool calls, prompt and completion tokens, minutes, per repo and per caught CVE | recorded per run; not summed |
| Tool errors | tool calls that returned an error / tool calls | recorded per run; not summed |
| Context kept small | median and largest prompt, in tokens, over the steps of a run | not built |
| Traversal precision | of the functions and flows the agent opened, the share on the path of a confirmed finding | not built |
| Verdict agreement | agent verdict against a person's label, on a labelled sample | not built; needs labels |

## Layer 3: the jobs

| Job | Metric | Definition | Built |
|---|---|---|---|
| Chat | Correct | answers a person marks right / questions | `scripts/ask_check.py` runs the questions; nobody has graded them |
| Chat | Grounded | answers whose citations were all shown by a tool / answers with a citation | `scripts/ask_check.py` |
| Chat | Ended in error | questions with no answer / questions | `scripts/ask_check.py` |
| PR review | Fix seen | fix commits reported as "flaw removed" / fix commits | not built |
| PR review | Flaw seen | reversed fix commits reported as "flaw introduced" / reversed fix commits | not built |
| PR review | Quiet on noise | unrelated commits reported with no security change / unrelated commits | not built |

## Rules

- Tune on dev pairs only. The test set (`eval/dataset/manifest.json`) is run once, at the end.
- A number is measured or it is missing. A run that crashes is a crash, not a zero.
- One thing changes per comparison: same pairs, same budget, another engine or model.
- Report layer 2 next to layer 1 for the same pairs, so "caught 6 of 20" can be read as "6 of the 12 the graph
  could show".
