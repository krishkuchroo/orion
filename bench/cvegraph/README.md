# CVE graph check

Does the graph hold a flow through the code a real security fix changed? No model runs: this measures the graph
alone, so a miss here is a miss no model can make up for.

```
./.venv/bin/python -m bench.cvegraph.run --pairs PAIRS.json --splits SPLITS.json --ids-file IDS.txt --out OUT.jsonl
./.venv/bin/python -m bench.cvegraph.run --out OUT.jsonl --summary        # the tables again, nothing built
```

Needs Joern and Neo4j (`NEO4J_URI`). `PAIRS.json` and `SPLITS.json` are `train/data/pairs.json` and `splits.json`
of a checkout that has them (they are not in git). For each pair it clones a bare mirror, builds the commit before
the fix and the fix commit, reads both graphs, appends one JSON line and deletes both scans. A pair the machine
failed on (Neo4j down, no Joern) is `not_checked` and is tried again on the next run.

**Dev split only.** The default `--split dev` refuses any other pair. Changing the graph because of what this
shows is tuning; the test set (`eval/dataset/manifest.json`) is for one run at the end.

## What is measured

Per pair, for each flow layer (`candidate` = CandidateFlow, `taint` = TaintFlow):

| Field | Meaning |
|---|---|
| `site_calls` | calls the graph has on the lines the fix changed, on the vulnerable commit |
| `flows` | flows in the whole vulnerable scan: what an agent has to read through |
| `through_fix` | flows that pass through one of those calls |
| `gone_on_patched` | of those, the ones with no counterpart on the fix commit (same source and sink by file, diff-mapped line and call name) |
| `best_rank` | the best rank of a flow through the fix; 0 is the top of the list |

The summary turns them into five numbers per layer:

| Metric | Question it answers |
|---|---|
| flow through fix | In how many repos can the graph show the bug at all? (the ceiling for any model) |
| gone on patched | In how many does the graph tell the vulnerable commit from the fixed one? |
| flows/scan (median) | How much does an agent have to read? |
| best rank (median), top 10 | Is the right flow near the top of the list? |
| share of flows through a fix | Of everything listed, how much is about the bug? |

A flow through the fix is evidence that the graph can show the bug. It is not a label: nobody has checked that
the flow is the bug.

## Measured on 2026-12-31

Two batches of dev pairs, the smallest repos first, chosen before any result was seen. Batch 1 (24 pairs) was used
to find and fix gaps. Batch 2 (36 pairs, other repos) was measured once, after the last change. Rows:
`results/2026-12-31-batch*.jsonl`; the ids: `results/2026-12-31-batch*-ids.txt`.

| | Batch 1, tuned on (24 built) | | Batch 2, unseen (35 built, 1 not checked) | |
|---|---|---|---|---|
| | CandidateFlow | TaintFlow | CandidateFlow | TaintFlow |
| flow through fix | 14 (58%) | 15 (62%) | 17 (49%) | 14 (40%) |
| gone on patched | 6 (25%) | 8 (33%) | 3 (9%) | 6 (17%) |
| flows per scan, median | 47.5 | 5.5 | 124 | 7 |
| best rank, median | 4 | 0 | 8 | 0 |
| best rank in the top 10 | 9 | 14 | 10 | 12 |
| flows in all scans | 2088 | 781 | 5048 | 1038 |
| of them through a fix | 126 (6.0%) | 123 (15.7%) | 105 (2.1%) | 192 (18.5%) |

Batch 2 by language, flow through fix (CandidateFlow, TaintFlow): JavaScript 9 and 3 of 15, Python 5 and 6 of 8,
Java 3 and 5 of 12. A flow through the fix in either layer: 22 of 35.

`results/2026-12-31-batch1-before.jsonl` is batch 1 before the taint layer existed (CandidateFlow only).

What the numbers say, and what they do not:

- TaintFlow lists far fewer flows, and more of them are about the fix. It reaches the fix in fewer unseen repos.
- CandidateFlow reaches more fixes because every call in an entry function starts a flow. Those hits rarely
  change when the bug is fixed (3 of 35).
- The largest miss is JavaScript prototype pollution: the sink is an assignment (`obj[key] = value`), and
  TaintFlow only ends at calls. Next: `docs/notes/taint-layer-2026-12-31.md`.
- One pair could not be checked (its fix is the repo's first commit). Five needed a fresh database: the scratch
  Neo4j has 1.2 GB and was killed three times on larger graphs.
