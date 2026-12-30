// Wording and number formatting shared by the screens. Nothing here invents a value: a missing one
// comes back as "not recorded".
import type { Decision, OverviewCounts } from "./types";

export const NOT_RECORDED = "not recorded";

export const VERDICT_ORDER: Decision[] = ["CONFIRM", "INCONCLUSIVE", "REJECT", "ERROR"];
export const VERDICT_LABEL: Record<Decision, string> = {
  CONFIRM: "Confirmed",
  INCONCLUSIVE: "Unclear",
  REJECT: "Rejected",
  ERROR: "Check failed",
};

export function verdictLabel(decision: string): string {
  return VERDICT_LABEL[decision as Decision] ?? decision;
}

/** `routes/user.js:42`; the file alone when there is no line; null when there is no file. */
export function location(at: { file?: string | null; line?: number | null }): string | null {
  if (!at.file) return null;
  return typeof at.line === "number" ? `${at.file}:${at.line}` : at.file;
}

export function basename(path: string): string {
  const parts = path.split("/").filter(Boolean);
  return parts[parts.length - 1] ?? path;
}

export function plural(n: number, one: string, many = `${one}s`): string {
  return `${n.toLocaleString("en-US")} ${n === 1 ? one : many}`;
}

export function count(n: number | null | undefined): string {
  return typeof n === "number" ? n.toLocaleString("en-US") : NOT_RECORDED;
}

export function shortCommit(commit: string | null | undefined): string | null {
  return commit ? commit.slice(0, 7) : null;
}

export function duration(seconds: number | null | undefined): string | null {
  if (typeof seconds !== "number" || !Number.isFinite(seconds) || seconds < 0) return null;
  if (seconds < 1) return "under 1 s";
  if (seconds < 60) return `${Math.round(seconds)} s`;
  const m = Math.floor(seconds / 60);
  const s = Math.round(seconds - m * 60);
  if (m < 60) return s ? `${m} min ${s} s` : `${m} min`;
  const h = Math.floor(m / 60);
  return `${h} h ${m % 60} min`;
}

export function when(iso: string | null | undefined): string | null {
  if (!iso) return null;
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return null;
  return d.toLocaleString("en-GB", { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });
}

/** The first sentence of a reason, for the one-line "why" on a list row. */
export function firstSentence(text: string | null | undefined): string {
  if (!text) return "";
  const flat = text.replace(/\s+/g, " ").trim();
  const m = /^(.{20,}?[.!?])\s/.exec(flat + " ");
  return m ? m[1] : flat;
}

/**
 * "21 routes, 8 without a guard" (and ", 1 with guards unknown"), or null when the overview has no
 * routes. "Unknown" is never folded into "without a guard".
 */
export function routesLine(c: OverviewCounts): string | null {
  const n = c.n_routes ?? 0;
  if (n <= 0) return null;
  const parts = [plural(n, "route"), `${count(c.n_routes_unguarded)} without a guard`];
  const unknown = c.n_routes_guard_unknown ?? 0;
  if (unknown > 0) parts.push(`${unknown} with guards unknown`);
  return parts.join(", ");
}

export function entryPointsLine(c: OverviewCounts): string {
  if (typeof c.n_entry_points !== "number") return `entry points ${NOT_RECORDED}`;
  const parts = [plural(c.n_entry_points, "entry point")];
  if (c.n_entry_points > 0) {
    parts.push(`${count(c.n_unguarded)} without a guard`);
    if ((c.n_guard_unknown ?? 0) > 0) parts.push(`${c.n_guard_unknown} with guards unknown`);
  }
  return parts.join(", ");
}

const ENGINE: Record<string, string> = { lm: "Local model", claude: "Claude agents", agent: "Agent" };
export function engineLabel(engine: string | null | undefined): string {
  return engine ? (ENGINE[engine] ?? engine) : `Engine ${NOT_RECORDED}`;
}

const LANGUAGE: Record<string, string> = { golang: "Go", javascript: "JavaScript", python: "Python", java: "Java" };
export function languageLabel(language: string | null | undefined): string | null {
  return language ? (LANGUAGE[language] ?? language) : null;
}

/** A graph function name without the file and module in front: `a/b.js::program:Handler:<lambda>2` reads `Handler:<lambda>2`. */
export function shortFunction(name: string | null | undefined): string | null {
  if (!name) return null;
  const cut = name.lastIndexOf("::program:");
  const short = cut >= 0 ? name.slice(cut + "::program:".length) : name.slice(name.lastIndexOf("/") + 1);
  return short || name;
}
