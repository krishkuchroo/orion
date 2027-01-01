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
| `via_lines` | property on a TAINTS edge | the lines the value was on between the two calls |
| `TaintFlow` | node, with STARTS_AT, ENDS_AT and STEP edges | one path from an input to a sink; `path_lines` holds the lines before each step |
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
- A parameter of a route handler or of an entry function (the graph's EntryPoint). Not `this`, `self`, `cls`, and
  not `req`, `request`, `res`, `response`, `next`.
- A parameter of a function the entry test leaves out although outsiders call it (`taintflow.root_functions`):
  a constructor nothing in the repo calls, an anonymous function that is exported
  (`module.exports = function (obj, key) {..}`), and a function that only tests, examples or itself call (a
  library's interface: its own test suite calls it).
- **Stored input** (`source_kind` "stored"): the result of a call that reads what someone else stored or sent: a
  database row, another service's answer, a file, the environment (`profiles.STORED_SOURCE_HINTS`; a plain name
  such as `find` counts only when the call names the store, "mongo~find"). Less sure than a request read, so
  these flows are ranked after every other flow, and the calls do not get `reads_input`.

## How a value travels (added later on 2026-12-31)

| Rule | Example | Marked |
|---|---|---|
| Through a call, into its callee, on to the call's result | `run(build(x))` | proven, or inferred across a function |
| Into a function passed to a call that holds the value | `keys.reduce((o, k) => ..)`: `k` holds what `keys` held | inferred |
| Onto the object, and out of every read of that field in the same file | `this.url = url` then `fetch(this.url)` | inferred |
| Back to every caller, when the value starts inside the function or came up from a helper | `function id(req) { return req.query.id }` | inferred |
| Not from one operand to the other | `a === b`, `a + b`: Joern links them, only an assignment moves a value | |

A value that came into a function as an argument is not sent back to the function's other callers.

## Sinks that are not a named call

- **A write two levels into an object, under keys the caller chose** (JavaScript and TypeScript only). It ends
  a flow as `prototype_pollution`, `sink_match` "key_write", when one of its keys is tainted. `obj[key] = v` alone
  sets one property and does not count: a prototype is reached one level further in. So the write must be
  `obj[a][b] = v`, or into an object that was itself read under a computed key in the same function (`t = t[k]`
  in a loop, the callback of a `reduce` that returns `o[k]`), or into a parameter of a function that calls itself
  with `a[k]` (a recursive merge). Counting every `obj[key] = v` was tried first and listed up to 250 such
  flows in one small library. Joern draws no data-flow edge into the key of `obj[key]`, so the key is matched by
  the name of a variable that holds the value anywhere in the function. The flow is `sanitized` when the function
  names `__proto__`: it checks its keys, complete or not.
- **A typed object that is tainted itself:** a sink known by the type its method belongs to counts when the object
  is tainted, not only an argument (`root.child(value).exists()` on a `FilePath`). A sink known by its name still
  needs the value as an argument. A tainted object is one flow per function, the first call on it: without that,
  every `file.getName()` and `file.exists()` was its own flow (233 in one Jenkins plugin).

## The lines between two steps

A step of a flow is a call. The assignments and expressions between two calls are not steps, so each TAINTS edge
keeps `via_lines` (at most 16) and each TaintFlow `path_lines`: for every step, the lines the value was on before
it. The `flow` tool shows them as `via_lines`. `bench/cvegraph` counts a flow as "on a fix line" when a step is on
the fix or one of these lines is.

## What it still gets wrong

Found on real CVE fixes (`bench/cvegraph`):

| # | Gap | Seen in |
|---|---|---|
| 1 | A fix that adds configuration is on no data path: an XML parser made safe by a feature flag has no input flowing through the changed lines | CVE-2023-24441 and the other XXE fixes |
| 2 | A call on a type Joern could not resolve is no sink unless a later call on the same object is resolved (`getRootPath().child(value)` alone is missed). Needs the library's types, which Joern does not have | Jenkins plugins |
| 3 | A field is known by its file and name only: two classes in one file share a name, and a field read in another file (a subclass) is not followed | not measured |
| 4 | A key is matched by the variable's name anywhere in the function, also before the value got there | not measured |
| 5 | `req` and `request` are recognised by name only | not measured |
| 6 | Stored input is recognised by a list of call names. A read through an ORM (`User.objects.get`) or a cursor that is iterated is not on it | not measured |
| 7 | Spring security set on the class or in the security configuration is not read (guards) | guardbench README |
| 8 | The repo and file counts (`n_flows`, `n_sources`) still count the old flows | by construction |

Fixed since the first version of this note: prototype pollution through an assignment, input from a database or
another service, a value kept in a field, a helper that returns what it read, `@PreAuthorize` and `@Secured`
(their argument is read now), and the legacy `--no-stream` build (it writes the same layer;
`tests/test_taintflow_parity.py`). `orion reanalyze` leaves the layer as the build wrote it: it replaces only the
CandidateFlows, and refuses a profile other than the build's, so the layer stays right.

Limits that are bounds, not results: a path is at most 12 calls, one input searches at most 5000 calls, a scan
keeps at most 500 TaintFlows and 200,000 TAINTS edges.
