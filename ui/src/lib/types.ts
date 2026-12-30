// The server's JSON, as it is. Written from the recorded fixtures in ../fixtures, not from memory.
// A value the server may leave out or send as null is typed that way, and the screens say
// "not recorded" for it: nothing here is ever filled in with a guess.

export type Decision = "CONFIRM" | "INCONCLUSIVE" | "REJECT" | "ERROR";

export interface Check {
  ok: boolean;
  detail: string | null;
}

// GET /api/health
export interface Health {
  neo4j: Check;
  joern: Check;
  models: { chat: Check; scan: Check };
  claude_cli: Check;
}

// GET /api/model. Plan 2 gives it `name`, `provider`, `remote` and `host`; the older server sends
// `exists`, `backend`, `loading` and no name. Both are read, so every field but `loaded` is optional.
export interface ModelState {
  loaded: boolean;
  busy?: boolean;
  name?: string | null;
  provider?: "local" | "openai" | string | null;
  remote?: boolean | null;
  path?: string | null;
  host?: string | null;
  exists?: boolean;
  loading?: boolean;
  error?: string | null;
}

export type RunStatus = "running" | "complete" | "incomplete" | "stopped" | "failed" | string;

export interface RunRow {
  id: string;
  scan_id: string | null;
  repo: string | null;
  engine: string | null;
  language: string | null;
  status: RunStatus;
  error: string | null;
  started: string | null;
  finished: string | null;
  example: boolean;
  name: string;
  has_verdicts: boolean;
  has_timestamps: boolean;
  counts: Partial<Record<Decision, number>>;
  events: number;
  skipped_lines: number;
}

export interface ActiveScan {
  run_id: string;
  repo: string;
  engine: string;
  stopping: boolean;
}

// GET /api/runs
export interface RunList {
  runs: RunRow[];
  active: ActiveScan | null;
}

export interface PhaseTiming {
  phase: string;
  started: string | null;
  ended: string | null;
  seconds: number | null;
  events: number;
  status: "running" | "done" | "error" | string;
}

export interface Capabilities {
  source: Check;
  graph: Check;
  chat: Check;
}

export interface ScanSummary {
  files: number | null;
  methods: number | null;
  calls: number | null;
  entry_points: number | null;
  candidate_flows: number | null;
  dependencies: number | null;
}

// GET /api/runs/{id}
export interface RunDetail extends RunRow {
  phases: PhaseTiming[];
  build: { nodes?: number | null; edges?: number | null; total_seconds?: number | null; facts?: string[] } | null;
  summary: ScanSummary | null;
  capabilities: Capabilities;
}

export interface Location {
  file: string;
  line: number | null;
  raw?: string;
  origin?: string;
}

export interface PathNode {
  uid?: string | null;
  file?: string | null;
  line?: number | null;
  code?: string | null;
  function?: string | null;
  role?: string | null;
}

export interface Finding {
  n: number;
  index: number;
  decision: Decision;
  reason: string | null;
  verifier_evidence: string | null;
  claim: string | null;
  lead_evidence: string | null;
  title: string;
  confidence: string | null;
  shape: string | null;
  cwe: string | null;
  file: string | null;
  line: number | null;
  function: string | null;
  location_structured: boolean;
  path: PathNode[] | null;
  source_uid: string | null;
  sink_uid: string | null;
  anchored: boolean;
  sink_centrality: number | null;
  verified: boolean;
  locations: Location[];
  cypher: string[];
}

// GET /api/runs/{id}/findings
export interface FindingList {
  findings: Finding[];
  counts: Partial<Record<Decision, number>>;
  has_verdicts: boolean;
}

// GET /api/runs/{id}/code
export interface CodeWindow {
  file: string;
  start: number;
  end: number;
  focus: number | null;
  total_lines: number;
  lines: string[];
  language: string | null;
  drift: unknown;
}

// One progress event of a scan (a line of progress.jsonl).
export interface ProgressEvent {
  ts?: string | null;
  phase?: string | null;
  event?: string | null;
  detail?: string | null;
  shape?: string | null;
  lead?: number | null;
  turn?: number | null;
}

// ---- overlay tools (plan 1): GET /api/runs/{id}/overview and /flows/{flow_id} ------------------

export interface OverviewCounts {
  n_functions?: number;
  n_entry_points?: number;
  n_unguarded?: number;
  n_guard_unknown?: number;
  n_sources?: number;
  n_sinks?: number;
  n_flows?: number;
  n_routes?: number;
  n_routes_unguarded?: number;
  n_routes_guard_unknown?: number;
  sink_counts?: Record<string, number>;
}

export interface OverviewChild {
  path: string;
  kind: "folder" | "file";
  summary: string | null;
  counts?: OverviewCounts | null; // added by the server endpoint; null when the graph reported none
}

export interface Overview {
  path: string;
  kind: "repo" | "folder" | "file";
  summary: string | null;
  counts: OverviewCounts;
  findings: number;
  children: OverviewChild[];
  truncated: boolean;
  warning?: string;
}

export type StepRole = "source" | "step" | "sanitizer" | "sink";

export interface FlowStep {
  i: number;
  uid: string;
  role: StepRole;
  file: string | null;
  function: string | null;
  line: number | null;
  code: string | null;
}

export interface EntryRow {
  kind: "route" | "entry";
  uid: string;
  function: string | null;
  file: string | null;
  line: number | null;
  http_method?: string | null;
  route?: string | null;
  guarded?: "true" | "false" | "unknown" | string | null;
  guards: string[];
}

export interface FlowDetail {
  flow_id: string;
  rank: number;
  category: string | null;
  source_kind: string | null;
  sanitized: boolean | null;
  guarded: "true" | "false" | "unknown" | string | null;
  sink_match: string | null;
  source_uid: string | null;
  sink_uid: string | null;
  source: { file: string | null; line: number | null };
  sink: { file: string | null; line: number | null; code: string | null };
  steps: FlowStep[];
  entry: EntryRow[];
  guards: string[];
  warning?: string;
}

// GET /api/runs/{id}/flows (the older list: candidate flows by rank)
export interface FlowRow {
  rank: number;
  sink_category: string | null;
  source_uid: string | null;
  sink_uid: string | null;
  hops: number | null;
  source: { file: string | null; line: number | null; code: string | null; function: string | null } | null;
  sink: { file: string | null; line: number | null; code: string | null; function: string | null } | null;
}

export interface FlowList {
  total: number | null;
  flows: FlowRow[];
}

// GET /api/runs/{id}/graph?source=&sink= : the flow as graph elements
export interface GraphElements {
  kind: string;
  nodes: { data: Record<string, unknown> & { id: string } }[];
  edges: { data: { id: string; source: string; target: string; kind: string } }[];
  total: number;
  shown: number;
  reason?: string;
}

// ---- chat ------------------------------------------------------------------------------------------

export interface Citation {
  raw?: string;
  file: string | null;
  line: number | null;
  grounded: boolean;
}

export interface ChatStep {
  n: number;
  kind: string;
  caption?: string | null;
  tool?: string | null;
  args?: Record<string, unknown> | null;
  query?: string | null;
  file?: string | null;
  start?: number | null;
  end?: number | null;
  rows?: unknown[] | null;
  row_count?: number | null;
  truncated?: boolean | null;
  error?: string | null;
  wall_s?: number | null;
  tool_s?: number | null;
}

export interface ChatTurn {
  role: "user" | "assistant";
  text: string;
  finding?: number | null;
  steps?: ChatStep[];
  citations?: Citation[];
  stopped?: boolean;
  error?: string | null;
  wall_s?: number | null;
  ts?: string;
  model?: { name: string; remote: boolean } | null;
}

export interface ChatSessionRow {
  id: string;
  turns: number;
  first: string | null;
}

export interface ChatHistory {
  session: string;
  meta: Record<string, unknown> | null;
  turns: ChatTurn[];
}

export interface StreamEvent {
  event: string;
  data: any; // eslint-disable-line @typescript-eslint/no-explicit-any
}

// ---- connect + scan -------------------------------------------------------------------------------

export interface EngineState {
  available: boolean;
  reason: string | null;
}

export interface Inspect {
  kind: "path" | "git";
  url?: string;
  path?: string;
  exists: boolean | null;
  name?: string;
  markers?: { marker: string; frontend: string; language: string }[];
  frontend?: string | null;
  language?: string | null;
  ambiguous?: boolean;
  file_count?: number | null;
  file_count_capped?: boolean;
  engines?: Record<string, EngineState>;
}

// ---- reviews (plan 4's review.json) ---------------------------------------------------------------

export type ChangeKind =
  | "unguarded_entry_point"
  | "removed_guard"
  | "removed_sanitizer"
  | "new_flow"
  | "new_entry_point"
  | "new_sink";

export interface RefInfo {
  ref: string | null;
  commit: string | null;
  scan_id?: string | null;
}

export interface ReviewRow {
  id: string;
  repo: string | null;
  base: RefInfo | null;
  head: RefInfo | null;
  created: string | null;
  counts: Record<string, number> | null;
}

export interface Change {
  n: number;
  kind: ChangeKind | string;
  severity: "high" | "medium" | "low" | string;
  file: string | null;
  line: number | null;
  title: string;
  detail: string | null;
  explanation: string | null;
  flow: FlowDetail | null;
}

export interface Review extends ReviewRow {
  model: { name: string; remote: boolean } | null;
  build: {
    mode: "per_file" | "full" | string;
    files_parsed: number | null;
    files_cached: number | null;
    seconds: number | null;
    fallback_reason: string | null;
  } | null;
  changes: Change[];
  /** What could not be compared; written by `orion review`. */
  warnings?: string[] | null;
}
