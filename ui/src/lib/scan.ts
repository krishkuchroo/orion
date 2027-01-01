// A scan's progress events as a pure reducer. Per phase: a state, the latest detail line, and a
// duration only when the phase has two timestamps to subtract. Nothing is estimated.
import type { ProgressEvent } from "./types";

export const PHASES = ["build", "discover", "verify", "report"] as const;
export type PhaseName = (typeof PHASES)[number];
export type PhaseState = "waiting" | "running" | "done" | "failed";

export const PHASE_LABEL: Record<PhaseName, string> = {
  build: "Build graph",
  discover: "Find leads",
  verify: "Verify",
  report: "Report",
};

export interface Phase {
  name: PhaseName;
  state: PhaseState;
  detail: string | null;
  first: string | null; // timestamp of the phase's first event that had one
  last: string | null;
  error: string | null;
}

export interface ScanState {
  phases: Phase[];
  warnings: string[]; // shown on the run; the scan itself did not fail
  events: number;
  ended: string | null; // the status the server sent when the stream ended
}

export function initialScan(): ScanState {
  return {
    phases: PHASES.map((name) => ({ name, state: "waiting", detail: null, first: null, last: null, error: null })),
    warnings: [],
    events: 0,
    ended: null,
  };
}

/** An overlay failure arrives as build/error on a build that otherwise succeeded: a warning, not a failed scan. */
export function isOverlayWarning(ev: ProgressEvent): boolean {
  return ev.phase === "build" && ev.event === "error" && /overlay/i.test(ev.detail ?? "");
}

export function reduce(state: ScanState, ev: ProgressEvent): ScanState {
  const next: ScanState = { ...state, events: state.events + 1 };
  const detail = typeof ev.detail === "string" && ev.detail.trim() ? ev.detail.trim() : null;
  if (ev.event === "warn" && detail) next.warnings = [...state.warnings, detail];
  if (isOverlayWarning(ev) && detail) next.warnings = [...state.warnings, detail];

  const at = PHASES.indexOf(ev.phase as PhaseName);
  if (at < 0) return next;
  // An error the scan carried on from (the phase finished, or a later one began) was not fatal:
  // the phase is done and the error text becomes a warning.
  const survived: string[] = [];
  const recover = (p: Phase): Phase => {
    if (p.error) survived.push(p.error);
    return { ...p, state: "done", error: null };
  };
  next.phases = state.phases.map((p, i) => {
    if (i < at) return p.state === "running" ? { ...p, state: "done" } : p.state === "failed" ? recover(p) : p;
    if (i > at) return p;
    const q: Phase = { ...p, detail: detail ?? p.detail };
    if (typeof ev.ts === "string" && ev.ts) {
      q.first ??= ev.ts;
      q.last = ev.ts;
    }
    if (isOverlayWarning(ev)) {
      q.detail = p.detail;
      if (q.state === "waiting") q.state = "running";
    } else if (ev.event === "error") {
      q.state = "failed";
      q.error = detail;
    } else if (ev.event === "done") {
      if (q.state === "failed") return recover(q);
      q.state = "done";
    } else if (q.state === "waiting" || (ev.event === "start" && q.state === "done")) {
      q.state = "running";
    }
    return q;
  });
  if (survived.length) next.warnings = [...next.warnings, ...survived];
  return next;
}

export function end(state: ScanState, status: string): ScanState {
  return { ...state, ended: status };
}

export function reduceAll(events: ProgressEvent[]): ScanState {
  return events.reduce(reduce, initialScan());
}

/** Seconds between a finished phase's first and last timestamps; null unless both exist and differ in order. */
export function phaseSeconds(p: Phase): number | null {
  if (p.state !== "done" && p.state !== "failed") return null;
  if (!p.first || !p.last) return null;
  const a = Date.parse(p.first);
  const b = Date.parse(p.last);
  if (Number.isNaN(a) || Number.isNaN(b) || b < a || p.first === p.last) return null;
  return (b - a) / 1000;
}

export function overall(state: ScanState): "waiting" | "running" | "done" | "failed" | "stopped" {
  if (state.ended === "complete") return "done"; // the server's word wins over any error event on the way
  if (state.ended === "stopped") return "stopped";
  if (state.ended === "failed" || state.ended === "error") return "failed";
  if (state.phases.some((p) => p.state === "failed")) return "failed";
  if (state.ended && state.ended !== "running") return "stopped"; // incomplete: its process is gone
  if (state.phases.every((p) => p.state === "waiting")) return "waiting";
  return "running";
}
