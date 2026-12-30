# Orion review in CI

`orion review --base REF --head REF` builds a graph for each of the two commits, compares them and reports
what the change did to the repo's security picture. This folder shows how to run it on every pull request.

**Status, 2026-12-30: untested on GitHub.** The workflow, the action and the container image in this
repository have been written but not run: the image has not been built (not even locally), and the workflow
has never run on GitHub. Expect to fix things the first time. What is tested is the `orion review` command
itself, without Joern or Neo4j (`tests/test_cli_review.py`, `tests/test_review_run.py`).

## Add it to a repository

1. Copy `docs/ci/github-actions.yml` to `.github/workflows/orion-review.yml` in the repository to review.
2. Keep `fetch-depth: 0` on the checkout. A shallow clone does not have the base commit, and the review then
   stops with exit code 2 and says so.
3. Open a pull request. The job builds the image, runs the review, uploads `review.sarif` to code scanning
   and posts `report.md` as a comment.

The workflow starts Neo4j 5 as a service container. The database is empty at the start of every job and is
thrown away at the end.

## Inputs of the action (`action.yml`)

| Input | What it does |
|---|---|
| `base` | The commit to compare against. Use the pull request's base sha. |
| `head` | The commit under review. Use the pull request's head sha. |
| `fail-on` | Change kinds that fail the job, comma-separated. Empty means the job only reports. |
| `llm-base-url` | Optional OpenAI-compatible endpoint for explanations. |
| `llm-model` | The model name at that endpoint. |

Change kinds: `unguarded_entry_point`, `removed_guard`, `removed_sanitizer`, `new_flow`, `new_entry_point`,
`new_sink`.

Exit codes of `orion review`: 0 done and nothing gating, 3 a change of a `fail-on` kind was found, 1 a build
or tool failure (no report is written), 2 a usage error.

## A model is optional, and a remote one receives code

Without a model the report is the comparison alone, and nothing leaves the runner.

With `llm-base-url` and `llm-model` set, Orion asks that endpoint for a short explanation of the ten most
severe changes. **Code snippets from the repository are sent to that endpoint.** Orion says so in its log
before it starts. The API key is read only from the `ORION_LLM_API_KEY` environment variable, which the
workflow sets from a secret; it is never an input, never logged and never written to a report.

## What the cache saves

Parsing is the slow part of a build. Orion keeps what Joern made of each source file in `~/.cache/orion`,
keyed by the repository, the file's path and its content. On a later run only files whose content changed
are parsed; the rest come from the cache. The workflow keeps that folder between runs with `actions/cache`.

Orion parses the whole repository again, and says why in the report, when:

- there is no cache yet;
- `package.json`, `tsconfig.json`, `requirements.txt`, `pyproject.toml`, `setup.py`, `pom.xml` or
  `build.gradle` changed;
- more than 30% of the source files changed;
- every 20th build (`ORION_INCREMENTAL_FULL_EVERY`);
- the language is not JavaScript/TypeScript or Python. Java always parses the whole repository.

Each commit still gets its own full graph in Neo4j. The cache only saves parsing.

**Today per-file parsing is switched off for every language, so each review parses both commits whole and
the cache saves nothing.** `tests/test_incremental_parity.py` checks whether a per-file build gives exactly
the graph of a whole-repo build; on 2026-12-30 it did not, for JavaScript or for Python. See
`docs/notes/incremental-parity-2026-12-30.md`. The rest of this section describes what happens once a
language is switched on.

The cache is never trimmed. Delete the folder (or change the cache key) to start over.

## Running the image by hand

```bash
docker build -t orion:new-day .
docker run --rm --network host -v "$PWD:/repo" orion:new-day review --repo /repo --base HEAD~1 --head HEAD --no-model
```

Neo4j must be reachable from the container; set `NEO4J_URI`, `NEO4J_USER` and `NEO4J_PASSWORD` with `-e`.
The reports land in `/repo/.orion/reviews/<id>/`.
