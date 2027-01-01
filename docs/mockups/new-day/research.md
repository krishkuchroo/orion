# How shipped products show a findings list and a finding

Looked at on 2026-12-30, from public docs and marketing pages. Notes on layout, hierarchy, density,
colour and the code or flow view. Used to ground directions D, E and F. Nothing here is copied:
no branding, logos or exact looks.

## GitHub code scanning (docs.github.com, alert page and alert list screenshots)

- **List:** one bordered table. Each row is two lines: bold title with a small outlined severity
  pill, then a grey line "#217 closed as fixed 4 months ago, detected by CodeQL in file:23". Branch
  chip on the right. Open and Closed are tabs with counts above the table.
- **Detail:** breadcrumb, big title, a filled status pill ("Open") with "in main, 4 days ago".
  Two columns. Left: the code pane with the file path as its header, a few lines either side, and
  the message placed directly under the flagged line with a coloured left edge and a "Show paths"
  link. Under it a card with Tool, Rule ID and the description. Right: a narrow column of small
  labelled sections split by hairlines (Severity, Affected branches, Tags, Weaknesses).
- **Take:** the message lives inside the code, at the line. The right rail holds every fact so
  the main column stays about the code.

## Sentry issue details (docs.sentry.io)

- **Header:** issue type in bold, the message in lighter text beside it, the culprit path below in
  monospace. Two large right-aligned counts (Events, Users) with small labels above.
- **Body:** a workflow bar (primary filled button, secondary buttons, priority and assignee on the
  right), then a filter row, a small trend chart, then the event. Stack trace frames are stacked
  collapsible rows; the relevant frame is open with line numbers and the failing line tinted.
- **Right rail:** last seen, first seen, activity, people.
- **Take:** one purple primary action; counts as large numerals in the header; collapsible frames
  for a chain of code locations.

## Snyk Code (docs.snyk.io, code analysis overview and data flow screenshots)

- **List:** filter groups in a left column (Severity, Priority score, Status, Languages). Each
  issue is a card: square severity letter badge, title, CWE link, a three-line code preview with
  the line highlighted, a one-sentence explanation with the source and the sink named in coloured
  italics, "6 steps in 1 file", and Ignore / Full details buttons bottom right.
- **Detail:** a wide split panel. Left: the sentence, then "Data flow, 10 steps in 1 file" as a
  list of steps (line:column, the expression, SOURCE and SINK tags, a step number). Right: the
  whole file with every step's line tinted and the expressions highlighted.
- **Take:** this is the strongest flow view of the set. The sentence names source and sink in
  colour, and the step list and the code are side by side and tied by numbers.

## Semgrep (docs.semgrep.dev, findings page text; no screenshots on the page)

- Opens on a "Priority" tab with an "All" tab beside it. Filters for status, severity,
  confidence and project. Findings can be grouped by rule.
- **Take:** default to what matters (for Orion: confirmed), keep the rest one click away.

## Aikido (aikido.dev home page product shots)

- Light, lots of white, one violet action colour, rounded cards with very soft borders, underline
  tabs with count chips (Issues 56, Agents 128), a horizontal step tracker for a running job
  (Preflight, Discovery, Pentesting, Finalizing).
- **Take:** underline tabs with counts; the phase tracker suits Orion's scan and its flow path.

## Linear (linear.app home page product shot)

- Dark, near-black panels separated by one-pixel borders. A narrow sidebar with small icons and
  grouped links. Compact rows, properties as small icon-and-word chips (In Progress, High). An
  input box for asking or commenting sits inside the page.
- **Take:** density with calm; status as a small coloured icon, not a big pill; an Ask box in
  place on the finding page.

## Vercel (from memory of the dashboard; not re-checked today)

- Black and white, Geist type, thin borders, status as a small coloured dot with a word,
  monospace for commit ids and paths, underline tabs.
- **Take:** dot-and-word status and monospace for ids.

## What the three new directions take

| Direction | Borrows from | What |
|---|---|---|
| D. Triage | GitHub code scanning, Sentry | Table with count tabs and two-line rows; message inside the code at the line; right rail of facts; large counts in the header |
| E. Data flow | Snyk Code, Semgrep | Finding cards with a code preview and a sentence naming source and sink; split detail with the numbered step list beside the code |
| F. Console | Linear, Vercel, Aikido | Dark dense list grouped by verdict; properties panel; step tracker for the path; Ask box on the finding |
