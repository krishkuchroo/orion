// One typed function per server endpoint, and `sse` for the two streams (scan events, chat).
// With VITE_FIXTURES=1 every call is answered from ../fixtures instead of the network.
import type {
  ChatHistory,
  ChatSessionRow,
  CodeWindow,
  Finding,
  FindingList,
  FlowDetail,
  FlowList,
  GraphElements,
  Health,
  Inspect,
  ModelState,
  Overview,
  Review,
  ReviewRow,
  RunDetail,
  RunList,
  ScanSummary,
  StreamEvent,
} from "./types";

export class ApiError extends Error {
  status: number;
  detail: string;
  constructor(status: number, detail: string) {
    super(detail);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
  }
}

type Fixtures = typeof import("../fixtures/index");
// Built in only for a fixtures run or the unit tests; a normal build carries no fixture data at all.
const HAS_FIXTURES = import.meta.env.VITE_FIXTURES === "1" || import.meta.env.MODE === "test";
let fixturesOn = import.meta.env.VITE_FIXTURES === "1";
let fixtureDelay = 60; // ms between scripted stream events, so a page shows the stream arriving
let loaded: Promise<Fixtures> | null = null;

/** Tests switch fixtures mode on and off, and drop the delay between stream events. */
export function configure(opts: { fixtures?: boolean; delay?: number }): void {
  if (opts.fixtures !== undefined) fixturesOn = opts.fixtures && HAS_FIXTURES;
  if (opts.delay !== undefined) fixtureDelay = opts.delay;
}

export function usingFixtures(): boolean {
  return fixturesOn;
}

function fixtures(): Promise<Fixtures> {
  if (!HAS_FIXTURES) throw new Error("fixtures are not part of this build");
  loaded ??= import("../fixtures/index");
  return loaded;
}

function detailOf(body: unknown, fallback: string): string {
  if (body && typeof body === "object" && "detail" in body) {
    const d = (body as { detail: unknown }).detail;
    return typeof d === "string" ? d : JSON.stringify(d);
  }
  return fallback;
}

async function request<T>(method: string, url: string, body?: unknown): Promise<T> {
  if (fixturesOn) {
    const r = (await fixtures()).reply(method, url, body);
    if (r.status >= 400) throw new ApiError(r.status, detailOf(r.body, `HTTP ${r.status}`));
    return structuredClone(r.body) as T;
  }
  let res: Response;
  try {
    res = await fetch(url, {
      method,
      headers: body === undefined ? undefined : { "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, "The Orion server is not answering. Start it with: orion ui");
  }
  let parsed: unknown = null;
  try {
    parsed = await res.json();
  } catch {
    parsed = null;
  }
  if (!res.ok) throw new ApiError(res.status, detailOf(parsed, `HTTP ${res.status}`));
  return parsed as T;
}

const get = <T>(url: string) => request<T>("GET", url);
const post = <T>(url: string, body?: unknown) => request<T>("POST", url, body);
const e = encodeURIComponent;
const run = (id: string) => `/api/runs/${e(id)}`;

function query(params: Record<string, string | number | null | undefined>): string {
  const parts = Object.entries(params)
    .filter(([, v]) => v !== null && v !== undefined && v !== "")
    .map(([k, v]) => `${k}=${e(String(v))}`);
  return parts.length ? `?${parts.join("&")}` : "";
}

/** The server names only its examples. Any other run is called by its repo folder, or by its id. */
export function named<T extends { id: string; name?: string | null; repo?: string | null }>(r: T): Omit<T, "name"> & { name: string } {
  const folder = (r.repo ?? "").split(/[\\/]/).filter(Boolean).pop();
  return { ...r, name: r.name || folder || r.id };
}

export const api = {
  health: () => get<Health>("/api/health"),
  model: () => get<ModelState>("/api/model"),

  inspect: (input: string) => post<Inspect>("/api/repo/inspect", { input }),
  startScan: (body: { repo?: string; git_url?: string; engine: string; language?: string | null }) =>
    post<{ run_id: string; repo: string }>("/api/scans", body),
  stopScan: (id: string) => post<{ stopped: boolean }>(`/api/scans/${e(id)}/stop`),

  runs: () => get<RunList>("/api/runs").then((out) => ({ ...out, runs: out.runs.map(named) })),
  run: (id: string) => get<RunDetail>(run(id)).then(named),
  summary: (id: string) => get<Partial<ScanSummary>>(`${run(id)}/summary`),
  eventsUrl: (id: string) => `${run(id)}/events`,

  findings: (id: string) => get<FindingList>(`${run(id)}/findings`),
  finding: (id: string, n: number) => get<Finding>(`${run(id)}/findings/${n}`),
  code: (id: string, file: string, line?: number | null, context = 12) =>
    get<CodeWindow>(`${run(id)}/code${query({ file, line, context })}`),
  files: (id: string, q = "") => get<{ files: string[]; total: number }>(`${run(id)}/files${query({ q })}`),

  overview: (id: string, path = "") => get<Overview>(`${run(id)}/overview${query({ path })}`),
  flows: (id: string, limit = 100, offset = 0) => get<FlowList>(`${run(id)}/flows${query({ limit, offset })}`),
  flow: (id: string, flowId: string) => get<FlowDetail>(`${run(id)}/flows/${e(flowId)}`),
  graphForFlow: (id: string, source: string, sink: string) =>
    get<GraphElements>(`${run(id)}/graph${query({ source, sink })}`),
  graphForFinding: (id: string, n: number) => get<GraphElements>(`${run(id)}/graph${query({ finding: n })}`),

  suggestions: (id: string, finding?: number | null) =>
    get<{ suggestions: string[] }>(`${run(id)}/chat/suggestions${query({ finding })}`),
  sessions: (id: string) => get<{ sessions: ChatSessionRow[] }>(`${run(id)}/chat`),
  session: (id: string, session: string) => get<ChatHistory>(`${run(id)}/chat/${e(session)}`),
  chatUrl: (id: string) => `${run(id)}/chat`,

  reviews: () => get<{ reviews: ReviewRow[] }>("/api/reviews"),
  review: (id: string) => get<Review>(`/api/reviews/${e(id)}`),
};

export interface SseOptions {
  method?: "GET" | "POST";
  body?: unknown;
  signal?: AbortSignal;
}

/** Split complete `event:`/`data:` blocks off the front of a buffer. Returns the events and what is left. */
export function parseSse(buffer: string): { events: StreamEvent[]; rest: string } {
  const text = buffer.replace(/\r\n/g, "\n");
  const blocks = text.split("\n\n");
  const rest = blocks.pop() ?? "";
  const events: StreamEvent[] = [];
  for (const block of blocks) {
    let event = "message";
    const data: string[] = [];
    for (const line of block.split("\n")) {
      if (line.startsWith("event:")) event = line.slice(6).trim();
      else if (line.startsWith("data:")) data.push(line.slice(5).replace(/^ /, ""));
    }
    if (!data.length) continue; // a comment or a keep-alive ping
    let parsed: unknown = data.join("\n");
    try {
      parsed = JSON.parse(parsed as string);
    } catch {
      /* not JSON: pass the text through */
    }
    events.push({ event, data: parsed });
  }
  return { events, rest };
}

const sleep = (ms: number, signal?: AbortSignal) =>
  new Promise<void>((resolve) => {
    if (ms <= 0 && !signal) return resolve();
    const t = setTimeout(resolve, ms);
    signal?.addEventListener("abort", () => {
      clearTimeout(t);
      resolve();
    });
  });

/**
 * Read a server-sent event stream. `onEvent` gets each event in order; the promise resolves when the
 * stream ends or `signal` aborts it, and rejects with an ApiError when the server refuses the request
 * or the connection drops part-way.
 */
export async function sse(url: string, onEvent: (event: StreamEvent) => void, opts: SseOptions = {}): Promise<void> {
  const method = opts.method ?? "GET";
  if (fixturesOn) {
    const s = (await fixtures()).stream(method, url);
    if (s.status >= 400) throw new ApiError(s.status, s.detail ?? `HTTP ${s.status}`);
    for (const event of s.events) {
      if (opts.signal?.aborted) return;
      if (fixtureDelay > 0) await sleep(fixtureDelay, opts.signal);
      if (opts.signal?.aborted) return;
      onEvent(structuredClone(event));
    }
    if (s.cut) throw new ApiError(0, "The connection to the server was lost.");
    if (s.hold && opts.signal) await sleep(24 * 3600 * 1000, opts.signal);
    return;
  }
  let res: Response;
  try {
    res = await fetch(url, {
      method,
      headers: { Accept: "text/event-stream", ...(opts.body === undefined ? {} : { "Content-Type": "application/json" }) },
      body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
      signal: opts.signal,
    });
  } catch {
    if (opts.signal?.aborted) return;
    throw new ApiError(0, "The Orion server is not answering. Start it with: orion ui");
  }
  if (!res.ok) {
    let parsed: unknown = null;
    try {
      parsed = await res.json();
    } catch {
      parsed = null;
    }
    throw new ApiError(res.status, detailOf(parsed, `HTTP ${res.status}`));
  }
  if (!res.body) return;
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const out = parseSse(buffer);
      buffer = out.rest;
      out.events.forEach(onEvent);
    }
  } catch {
    if (opts.signal?.aborted) return;
    throw new ApiError(0, "The connection to the server was lost.");
  }
  parseSse(buffer + "\n\n").events.forEach(onEvent);
}
