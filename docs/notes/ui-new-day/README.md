# New web app: what was checked, and what is held

Written 2026-12-30 by the plan 5 (web app) session, branch `new-day-ui`.

## How to look at it

- With no server, graph or model: `cd ui && npm install && npm run dev:fixtures`, then open
  `http://localhost:5173`. The data is in `ui/src/fixtures/` (its README says which parts are
  recorded from the real server and which are hand-written to another plan's contract).
- Against the real server: `orion ui`. The built front end is committed in `orion/ui/static/`.
- Mockups (static pages): `docs/mockups/new-day/index.html`.

## Checked on this branch

- Vitest: unit tests of the router, API client, the chat and scan reducers and the formatters;
  every screen rendered against the fixtures in jsdom; text contrast computed from `tokens.css`
  for both themes (every text and background pairing is at least 4.5 to 1).
- `npm run build` runs the type check, the build and `ui/scripts/bundle-size.mjs`, which fails
  the build when first-load JavaScript is over 200 kB gzipped.
- By hand in a browser, fixtures mode: every screen at 1440px (dark) and several at 1024px
  (light). Fixed from that pass: the finding screen's code column was too narrow, a very long
  title pushed its card wider than the window at 1024px, the repo name in the top bar collapsed
  to three letters at 1024px, and an answer's steps were rebuilt (and closed) when it finished.
- By hand against the real server (`orion ui`, built bundle, Neo4j stopped): the run list,
  Findings and Finding detail for `examples/apiserver` with real code and highlighting, the
  scan screen's four phases with the recorded durations, Graph and Ask each showing the reason
  and `docker start orion-neo4j`, Reviews showing the command, and the model badge reading
  "Model: not reported" on today's `/api/model` shape.

## Held for the combined test pass (not run here)

- `cd ui && npx playwright test` (43 tests in `ui/e2e/`). They were written but never run, so
  expect some to need small fixes. `walkthrough.spec.ts` writes the screenshots of every screen
  at 1024px and 1440px in both themes into this folder; there are none here until it runs.
- Plan Task 10 step 6: one walk through every screen against the real server with Neo4j up and
  a real overlay, a real model answering in Ask, and a real `review.json` from plan 4.

## Guesses about other plans' contracts

- `GET /api/model` (plan 2): read as `{loaded, busy, name, provider, remote, path, host}`. With
  no `name` the badge reads "Model: not reported".
- Chat events (plan 2): `step` events are read with `tool`, `args`, `row_count`, `truncated`,
  `wall_s`, `file`, `start`, `end`, `rows`, `query`, `error`; a citation as
  `{file, line, grounded}` with an optional `raw`; the remote notice arrives as a `notice` event.
- `review.json` (plan 4): exactly the keys in plan 4 Task 4. A change with no `explanation`
  reads "No explanation: no model was configured" only when the review's `model` is null;
  otherwise it reads "No explanation was recorded for this change."
- The `overview` tool's children carry no counts, so the server endpoint adds `counts` to each
  child with one read-only query per kind (`null` when the graph has none).

## Rebuild to the chosen design (2026-12-30)

Krish picked direction E (Data flow) from `docs/mockups/new-day/` and asked for: dark, a softer tone,
far less text, lighter content, and ease of use, with the Ask box always in view and labelled
highlights in the code. The seven screens were rebuilt to that.

- **One soft dark theme.** `ui/src/styles/tokens.css`; the contrast test checks every text pairing
  at 4.5 to 1. Type is Geist at 16px, never below 15px.
- **Ask box on every screen.** `AskDock` sits at the bottom of the frame; a typed or suggested
  question opens the Ask screen and asks it there. On a finding it asks about that finding. `/`
  focuses it.
- **Findings.** One tab per verdict (opens on Confirmed), one line per finding.
- **A finding.** `FlowCode` shows the code for every step of the path: coloured line, the step's
  number, a label above it. The numbers match the step list on the left. Under the last step an
  amber note states the issue as it was reported (the finding's title). The server sends no
  separate "where the check is missing" position, so the note sits at the last step of the path.
- **Reviews** are read from the server's own folder and from `.orion/reviews` inside every repo a
  run was made on, which is where `orion review` writes. `warnings` are shown.
- **Held review findings fixed:** retry while streaming, retry keeping the failed answer, a stream
  that closes without `done`, the stop reply, scan state per run, stale data on a new address,
  graph-down wording, a model with no `remote` field, unknown guards on cards, a flow's `warning`,
  the hard-coded 30, an error boundary, answer announcements and list roles.

## Playwright and real data (2026-12-30, later)

- **Playwright:** the specs were brought to the rebuilt layout, with new ones for the Ask box, the
  verdict tabs, the step-to-code jump and Previous/Next. Run with a browser already on the machine:
  `PW_EXECUTABLE=<path to a chromium build> npx playwright test`. The screenshots in this folder
  (`<screen>-1024.png`, `<screen>-1440.png`) are written by `e2e/walkthrough.spec.ts`.
- **What the run found:** text fields had no visible focus ring (fixed).
- **Real data:** a run made by the agent scan on NodeGoat was opened with Neo4j up: findings, a
  finding with its code, the overview at three levels, a flow drawing, and one question answered by
  the local model. It showed four things, all fixed: a run the server does not name had a blank
  name (it is now called by its repo folder); the engine `agent` had no label; a step's function
  was shown by its full graph name; a folder listed every one of its flows (now the first six, with
  Show all).
- `orion ui` lists runs only under `.orion/runs` of the folder it is started in, plus the examples.
