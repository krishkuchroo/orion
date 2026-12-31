# The taint layer (2026-12-31)

A second set of flows beside CandidateFlow, built from the same Joern data. FLOWS_TO, the CandidateFlow set and
their ranks are not changed: the lm and Claude engines are built on them (design section 2). The agent's `flows`
and `flow` tools read the new layer when a scan has it.

Code: `orion/graph/taintflow.py`. Tests: `tests/test_taintflow.py`. Results: `bench/flowbench/README.md`,
`bench/cvegraph/README.md`.

## What it adds to the graph

| Name | Kind | Meaning |
|---|---|---|
| `reads_input` | property on CpgCall and CpgParameter | outside input enters here |
| `line` | property on CpgParameter | where the parameter is declared (only on parameters that read input) |
| `TAINTS` | edge, CpgCall or CpgParameter to CpgCall | the value reaches an argument of that call |
| `TaintFlow` | node, with STARTS_AT, ENDS_AT and STEP edges | one path from an input to a sink |
| `taint_layer` | property on the Repo node | this scan has the layer |

All of it is overlay: `get_schema` does not show it, `orion gc` deletes it, and a rebuild replaces it.

## What changed against the old flows

| Old (FLOWS_TO, CandidateFlow) | New (TAINTS, TaintFlow) |
|---|---|
| A source is the first call that takes the input | A source is where the input is read: `req.query.x`, `request.args`, `request.getParameter(..)`, or a parameter |
| Every call in an entry function starts a flow | A flow starts only where input is read |
| `this` and `self` count as input | Never |
| Flask's `request` is not a source | Any read of `req` or `request` is, unless the function assigns to that name |
| A value is lost after it is passed to any call: `log(x); query(x)` stops at `log` | The variable stays tainted, and so does the object a method was called on |
| A flow is the shortest path, nearly always one step | A flow lists every call on the way, so a sanitizer on it can be seen |
| `sanitized` is almost always false | True only when every path to the sink passes a sanitizer |
| Sinks by a word anywhere in the call's text | Sinks by the call's own name, or the type its method belongs to (`new File(p)`, `builder.parse(xml)`) |
| `db.execute(sql)` is `code_exec` ("exec" is in "execute") | `sql`: a name match now beats any text match |
| `subprocess.run`, `os.popen`, `execFile` are no sinks | They are `code_exec` |
| One flow per sink | One per input and sink; the best flow into each sink is listed first |

Two of these change overlay values that existed before: `CpgCall.sink_category` and `sink_match` (a name match
wins; types and the new hints count), so the `sinks` tool lists more calls by name. No base node or edge changed.

## What counts as input

- A read of the request object, in any function and language: an access chain (`req.body.name`,
  `request.form["x"]`) or a method called on it (`req.get("host")`, `request.getParameter("q")`). Not the parts
  the server fills in: `session`, `app`, `getSession()`, `logout()` and a few more (`taintflow._SERVER_SIDE`).
- A parameter of a route handler, of an entry function (the graph's EntryPoint), or of a constructor that nothing
  in the repo calls. Not `this`, `self`, `cls`, and not `req`, `request`, `res`, `response`, `next`.

## What it still gets wrong

Found on real CVE fixes (`bench/cvegraph`), most costly first:

| # | Gap | Seen in |
|---|---|---|
| 1 | A sink must be a call. JavaScript prototype pollution writes through an assignment (`obj[key] = value`) | 7 of the 8 unseen pairs that only the old flows reach are JavaScript; 4 of the 7 are CWE-1321 |
| 2 | Input that arrives from a database or another service inside the function has no origin | CVE-2022-4860: the SQL is built from an API result |
| 3 | A sink is known by its name or its type. A call on a type Joern could not resolve is missed (`getRootPath().child(value)`), and a fix in a helper that only calls methods on the tainted object has no sink at all | CVE-2023-32985, CVE-2016-4987 |
| 3b | A public method that the repo itself also calls is not an entry function, so its parameters are not input | not measured |
| 4 | A value stored in a field in one function and read in another is not followed | not measured |
| 5 | `req` and `request` are recognised by name only | not measured |
| 6 | Java `@PreAuthorize` and `@Secured` still read "unknown" (gap 10 of the older note) | flowbench `java/guarded_route` |
| 7 | A legacy `--no-stream` build and `orion reanalyze` do not write or refresh the layer | by construction |
| 8 | The repo and file counts (`n_flows`, `n_sources`) still count the old flows | by construction |

Limits that are bounds, not results: a path is at most 12 calls, one input searches at most 5000 calls, a scan
keeps at most 500 TaintFlows and 200,000 TAINTS edges.
