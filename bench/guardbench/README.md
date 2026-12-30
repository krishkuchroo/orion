# Guard benchmark

**Draft.** The cases and their expected answers are a draft until Krish reviews them.

Small hand-written apps, one per guard pack, with every route registration listed in `expected.json`:

- `"true"`: a guard runs before the handler
- `"false"`: nothing does
- `"unknown"`: a person reading the registration alone could not tell either

The answers come from reading the source, never from Orion's output. If Orion disagrees, change Orion, not the
answer. `line` is the line of the registration itself (the mapping annotation, for Spring).

```
./.venv/bin/python -m bench.guardbench.run            # needs Joern; one parse per pack, no Neo4j, no model
./.venv/bin/python -m bench.guardbench.run --pack flask
```

| Column | Meaning |
|---|---|
| wrong-true | Orion calls an open route guarded. The worst outcome: must be 0 |
| wrong-false | Orion calls a guarded route open: must be 0 |
| unknown-where-answered | the source has an answer and Orion says "unknown". Allowed; lower is better |
| unlisted | Orion claims "true" or "false" for something that is not a registration: must be 0 |

`tests/test_guardbench.py` checks the format without Joern, and the zeros in a slow test.

Lines that install protection but serve nothing (`router.use("/api", requireAuth)`) are in the sources and not in
`expected.json`: Orion must make no claim about them.

## Known limits, left out of the set

Orion gets these wrong, by decision for now:

- Express: `app.use(auth)` for a whole router is not seen, so the routes behind it read "false".
- Spring: security set on the class, or in the security configuration, is not seen, so its routes read "false".
