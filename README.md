# Orion

An open-source code-security scanner built on a code graph. Point it at a repository and Orion turns
the code into a graph, has a model look for vulnerabilities by querying that graph, and has a separate
check confirm each one before it is reported. The same graph answers questions about the code and
reviews what a pull request changed.

```bash
orion scan /path/to/repo --watch          # find vulnerabilities
orion ask "Which routes have no guard?" --run .orion/runs/<scan_id>/<timestamp>
orion review --base main --head HEAD      # what did this change do to security?
orion ui                                  # the same, in a local web app
```

Orion runs on your machine. The default agent model is a small open-weight model that runs in-process;
you can point Orion at any OpenAI-compatible endpoint instead.

## What it does

1. **Builds a code graph.** [Joern](https://joern.io) parses the repository into a code property graph,
   which Orion loads into its own Neo4j as a small fixed schema (files, methods, calls, parameters,
   entry points, dependencies, and the data flows between calls). At build time it also works out
   which code an attacker can reach from an entry point, which functions are chokepoints, and a
   ranked list of concrete source → sink candidate flows.
2. **Adds a security overlay.** On top of the graph Orion writes the security picture in plain terms:
   functions, entry points, routes and the guards in front of them, sources, sinks, sanitizers, and
   flows. A route is marked guarded or unguarded only when Orion recognises how it was registered;
   otherwise it says `unknown` instead of guessing. Protection applied to a whole router or class is
   not seen yet, so treat "unguarded" as a lead to check, not a fact. Flows come in two layers: the
   original candidate flows, which the `claude` and `lm` engines use and which are frozen, and a newer
   taint layer that starts only where input is actually read and lists every call on the way.
3. **Investigates.** A model works through the ranked flows and the unguarded routes. It can only read
   the graph and the source through read-only tools, so every claim has to cite something a tool
   actually showed.
4. **Verifies.** Each lead goes to a separate check that never sees the investigation. It returns
   `CONFIRM`, `REJECT`, `INCONCLUSIVE` or `ERROR`. A check that crashes is `ERROR`, never a silent
   `CONFIRM`.
5. **Reports.** A ranked, evidence-cited report, JSON verdicts, and a live, stoppable progress log.

It is framework-agnostic: language and framework knowledge lives in one place
(`orion/graph/profiles.py`), and an unknown stack falls back to a generic profile that treats the
parameters of entry points as untrusted input. Languages are detected from the repository's
manifests (JavaScript/TypeScript, Python, Java, Go); `--language` overrides.

Optional: `--runtime` runs the target after the build and marks the code that actually executed, plus
the calls the static graph missed (off by default; it executes the target on your machine).

## Three ways to use the graph

| Command | What it does |
|---|---|
| `orion scan REPO` | Builds the graph and reports verified findings. |
| `orion ask QUESTION` | Answers a question about one scan, with `file:line` citations checked against what the tools showed. |
| `orion review --base REF --head REF` | Builds both commits and reports what changed: new flows, new sinks, new entry points, unguarded entry points, removed guards, removed sanitizers. Writes Markdown, JSON and SARIF. Exit 3 when a `--fail-on` kind is found, so it can gate a pull request. |

`orion ui` puts all three in a local web app (findings first, the flow shown step by step in the code,
an Ask box on every screen).

## Scan engines

| Engine | Who investigates | Who verifies |
|---|---|---|
| `--engine claude` (default) | Four Claude Code agents in parallel, one per kind of bug | A separate Claude Code session |
| `--engine agent` | The model you configured (local by default), one flow or route at a time | The same model from a new context, which must cite its own tool results to confirm |
| `--engine lm --model PATH` | Orion-LM, the fine-tuned model (see below) | Skipped; leads are reported `INCONCLUSIVE` |

With `--engine agent` both passes use one model. The check is independent in context, not in model.

## Choosing the model

`orion ask`, `orion review` and `--engine agent` use the model set by environment variables, or by an
`[llm]` table in `~/.config/orion/orion.toml`. Orion never reads this from the scanned repository.

| Setting | Variable | Default |
|---|---|---|
| Provider | `ORION_LLM_PROVIDER` | `local` (or `openai` for any OpenAI-compatible endpoint) |
| Local model folder | `ORION_LLM_PATH` | `~/.cache/orion/models/orion-lm-base` |
| Endpoint | `ORION_LLM_BASE_URL`, `ORION_LLM_MODEL` | none |
| API key | `ORION_LLM_API_KEY` | none; environment only, never logged or written to a run folder |

- `orion model pull` downloads the local model from Hugging Face (needs the `lm` extra). This download
  path has not been run end to end yet.
- **A remote endpoint receives code from the repository.** Orion says so before it sends anything.
- `orion doctor` checks Python, Docker, Neo4j, Joern and the model settings.

## Where it stands

Everything below was measured; nothing is estimated. The notes hold the commands and raw output.

| What | Result | Note |
|---|---|---|
| Claude engine on [`pensarai/apex`](https://github.com/pensarai/apex) (TypeScript, 160,814-node graph, code Orion had never seen) | 5 vulnerabilities confirmed, including a HIGH shell command injection, and one false positive correctly rejected | [`examples/`](examples/) |
| Guard labelling, draft set across Express, Flask, Django and Spring | No route in the set is wrongly called guarded or unguarded. Left out of the set, and wrong today: protection applied to a whole router (`app.use(auth)`), a whole Spring class or the Spring security configuration is not seen, so those routes read unguarded. | `bench/guardbench/README.md` |
| Real CVE fixes, 21 repos never looked at while building (graph only, no model) | The taint layer has a flow through the fixed code in 10 of 21, the original flows in 8; median rank of that flow 12 against 66.5. In 9 of 21 neither layer reaches the fix. JavaScript is weakest (3 of 8). A small sample. | `bench/cvegraph/README.md` |
| Flow benchmark, 21 small hand-written cases in three languages | 21 of 21 with the taint layer (5 of 21 before it). The layer was built against these cases, so this is a regression check, not evidence of accuracy. | `bench/flowbench/README.md` |
| First `--engine agent` run, local 4-bit Qwen3.5-4B on a 16 GB laptop | Ran end to end in 19 min: 15 items, 11 leads, 6 confirmed. **The verdicts have not been checked for correctness**, and the run predates the taint layer. | `docs/notes/agent-scan-2026-12-30.md` |
| Per-file (incremental) parsing | Switched off: it did not reproduce the whole-repo graph for JavaScript or Python. `orion review` and `--incremental` parse the whole repo. | `docs/notes/incremental-parity-2026-12-30.md` |
| Review in CI (`Dockerfile`, `action.yml`, `docs/ci/`) | Written, never run on GitHub | `docs/ci/README.md` |

Known gaps in the graph are listed in `docs/notes/new-day-graph-gaps.md` and
`docs/notes/taint-layer-2026-12-31.md`. How strong a small local
model is for unattended scans is an open question; the numbers above are the start of that answer.

## Orion-LM

**Orion-LM** is a small open-weight model trained to use Orion's graph, so a scan needs no cloud model
at all. `orion scan --engine lm --model <path>` runs it in place of the investigation step.

| Part | Status |
|---|---|
| **Data**: 4,850 real vulnerability fixes from 13 public sources (no AI-written labels). Each fix becomes the vulnerable function, the same function after the fix, and unrelated functions from the same repo, each with Orion's own context and sink lines. Train and dev are split by repository. | Built: 17,086 examples (`train/`) |
| **Training**: Qwen3.5-4B with LoRA, on a 16 GB Apple M4 through Unsloth's MLX trainer, under a memory guard. First run on a balanced 7,000-row set. | Run C1 finished (dev loss 0.131); comparison against the base model is next |
| **Graph rows**: train on real Orion graphs, so the model learns to read source → sink paths and write its own Cypher. | Next (Stage 2) |
| **Evaluation**: CVEs published after 2026-05-31 (after the training cutoff of every compared model) in real JavaScript/TypeScript, Python and Java repositories, on both the vulnerable and the fixed commit, plus the OWASP Benchmark for false alarms. Orion-LM against frontier models working alone, scored on vulnerabilities found per million tokens and on false-alarm rate. Pre-registered; the test set is run once. | Harness built (`eval/`); no results yet |

## Getting started

You need Docker Desktop (for Neo4j), Python 3.12+ and [Joern](https://docs.joern.io/installation)
(looked up under `~/joern/joern-cli`, or set `JOERN_HOME`). macOS and Linux only. The default
`claude` engine also needs the Claude Code CLI (`npm install -g @anthropic-ai/claude-code`, signed in
once); the local model needs the `lm` extra and Apple Silicon.

```bash
git clone https://github.com/krishkuchroo/orion.git && cd orion
docker compose up -d                                   # Orion's own Neo4j on ports 7688 / 7475
python3 -m venv .venv && ./.venv/bin/pip install -e ".[semantic,lm,ui,dev]"
./.venv/bin/orion doctor
./.venv/bin/orion scan /path/to/repo --watch
```

Keep the virtual environment at `.venv`: the Claude agents' tool config (`.mcp/orion.json`) starts the
MCP server from `./.venv/bin/python`. Every setting has a working localhost default (`.env.example`).

```bash
orion scan ./repo                          # build, investigate, verify, report
orion scan ./repo --engine agent           # use the configured model instead of Claude
orion scan ./repo --json out.json          # also write verdicts as JSON
orion scan ./repo --language golang        # override language detection
orion scan --scan-id <id>                  # re-run on an already-built graph
orion ask "Where does user input reach eval?" --run .orion/runs/<scan_id>/<timestamp>
orion review --base main --head HEAD --fail-on new_flow,removed_guard
orion check --scan-id <id>                 # does this scan's graph hold together?
orion ui                                   # local web app on localhost
orion gc --keep 5 --dry-run                # list old scan graphs to delete
```

To look at the web app without a server, graph or model:

```bash
cd ui && npm install && npm run dev:fixtures
```

## Layout

```
orion/          the scanner: graph build and overlay (graph/), agent loop, tools and model adapters
                (agent/), chat and scan engine on that loop, PR review (review/), web server (ui/),
                Claude agents and MCP tools, report, CLI, runtime stage (runtime/), Orion-LM (lm/)
ui/             the web app's source (React); the built bundle ships in orion/ui/static/
bench/          benchmarks: flow cases (flowbench/), guard cases (guardbench/), real CVE fixes (cvegraph/)
train/          Orion-LM data and training: fix mining, splits, Stage 1 examples, balanced export
eval/           the pre-registered evaluation harness: test set, arms, matching, scoring
examples/       committed output of real scans
docs/           design specs and plans (docs/superpowers/), measured notes (docs/notes/), CI (docs/ci/)
```

## Tests

```bash
./.venv/bin/python -m pytest -m "not slow" tests train/tests eval/tests   # no tokens spent
```

Tests that need Neo4j skip cleanly when it is not running. Always pass `-m "not slow"` unless you mean
to run a slow test by name: the slow set starts Joern builds, and one old test starts a real Claude
Code session on your account.

## Licence

Apache-2.0. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
