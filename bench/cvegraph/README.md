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

## Measured on 2027-01-01 (current)

After the second round of changes (`docs/notes/taint-layer-2026-12-31.md`): the key-write sink, stored sources,
fields, returned values, callbacks, parameters of functions only tests call, typed objects, and the lines between
two steps. Rows: `results/2027-01-01-batch*.jsonl`; ids: `results/*-ids.txt`.

**Batch 4 is the only unseen one.** 24 pairs (8 per language, the smallest repos not used before), chosen before
any result was seen and measured once, after the last change. Batches 1 to 3 were looked at while fixing; they
show what changed, not how well it generalises.

| | Batch 4, unseen (21 built) | | Batch 2, used (35 built) | | Batch 1, used (24 built) | | Batch 3, used (14 built) | |
|---|---|---|---|---|---|---|---|---|
| | Candidate | Taint | Candidate | Taint | Candidate | Taint | Candidate | Taint |
| flow through fix | 8 (38%) | 10 (48%) | 17 (49%) | 18 (51%) | 14 (58%) | 20 (83%) | 8 (57%) | 6 (43%) |
| on a fix line (a step, or a line between steps) | 8 | 10 (48%) | 17 | 21 (60%) | 14 | 21 (88%) | 8 | 7 (50%) |
| gone on patched | 2 (10%) | 4 (19%) | 3 (9%) | 7 (20%) | 6 (25%) | 10 (42%) | 2 (14%) | 2 (14%) |
| flows per scan, median | 193 | 163 | 124 | 10 | 47.5 | 10 | 228.5 | 35.5 |
| best rank, median | 66.5 | 12 | 8 | 0 | 4 | 0 | 19 | 5 |
| best rank in the top 10 | 1 | 4 | 10 | 15 | 9 | 17 | 3 | 5 |
| flows in all scans | 4053 | 4782 | 5048 | 2599 | 2088 | 1324 | 2543 | 882 |
| of them through a fix | 26 (0.6%) | 118 (2.5%) | 105 (2.1%) | 351 (13.5%) | 126 (6.0%) | 193 (14.6%) | 41 (1.6%) | 55 (6.2%) |

Batch 3 is 14 JavaScript prototype-pollution fixes (CWE-1321), picked to test the key-write sink.

Flow through fix by language (CandidateFlow, TaintFlow, of built):

| | JavaScript | Python | Java |
|---|---|---|---|
| Batch 4, unseen | 4 and 3 of 8 | 2 and 4 of 7 | 2 and 3 of 6 |
| Batch 2 | 9 and 5 of 15 | 5 and 6 of 8 | 3 and 7 of 12 |
| Batch 1 | 6 and 10 of 12 | 5 and 6 of 6 | 3 and 4 of 6 |

A flow through the fix in either layer: 12 of 21 (batch 4), 24 of 35, 20 of 24, 9 of 14.

What the numbers say, and what they do not:

- On unseen repos TaintFlow now reaches more fixes than CandidateFlow (10 against 8 of 21), tells the vulnerable
  commit from the fixed one twice as often (4 against 2), and lists the right flow far higher (median rank 12
  against 66.5). Twenty-one pairs is a small sample: a difference of two repos is not proof.
- On large repos both layers list hundreds of flows (batch 4's Python repos hit TaintFlow's limit of 500), so
  "flows per scan" is close there. What differs is where the right flow is in the list.
- JavaScript is still the weakest language for TaintFlow (3 of 8 unseen, 5 of 15 in batch 2).
- A flow through the fix in neither layer: 9 of 21 unseen pairs. Among the causes seen while fixing: a fix that
  adds configuration is on no data path (XML parser flags), and a call on a type Joern could not resolve.
- Not built or not checked: in batch 4, one pair's graph was too large for the 1.2 GB scratch database
  (`build_failed`, the connection died) and two could not be prepared from their fix commit (not in the file);
  in batch 2, one pair whose fix is the repo's first commit. The database was killed many times; every missing
  pair was measured again alone after a restart.
- The Java pairs were measured once more after the last change (one flow per tainted object). That rule touches
  only sinks known by a type, which Joern's names give for Java alone, so the other rows are unchanged by it.

## Measured on 2026-12-31 (the first version of the layer)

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
