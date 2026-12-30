// The chat stream as a pure reducer: (state, event) -> state. The screen feeds it the server's SSE
// events (`model`, `start`, `token`, `step`, `answer`, `notice`, `error`, `done`) and renders the state.
import type { ChatStep, Citation, StreamEvent } from "./types";

export interface OpenAnswer {
  text: string;
  steps: ChatStep[];
  citations: Citation[] | null; // null until the final answer arrives
  final: boolean; // the server sent `answer`: the text is the checked answer, not the raw stream
  error: string | null;
  stopped: boolean;
}

export interface ChatState {
  loadingModel: boolean;
  session: string | null;
  notices: string[];
  answer: OpenAnswer | null;
  done: boolean;
}

export const initialChat: ChatState = { loadingModel: false, session: null, notices: [], answer: null, done: false };

const blank: OpenAnswer = { text: "", steps: [], citations: null, final: false, error: null, stopped: false };

const text = (data: unknown): string => {
  const t = (data as { text?: unknown } | null)?.text;
  return typeof t === "string" ? t : "";
};

export function reduce(state: ChatState, ev: StreamEvent): ChatState {
  const answer = state.answer ?? blank;
  switch (ev.event) {
    case "model":
      return { ...state, loadingModel: ev.data?.state === "loading" };
    case "start":
      return { ...state, loadingModel: false, session: ev.data?.session ?? state.session, answer: { ...blank }, done: false };
    case "token":
      if (answer.final) return state; // the checked answer is already in place
      return { ...state, loadingModel: false, answer: { ...answer, text: answer.text + text(ev.data) } };
    case "step":
      return { ...state, loadingModel: false, answer: { ...answer, steps: [...answer.steps, ev.data as ChatStep] } };
    case "answer":
      return {
        ...state,
        answer: {
          ...answer,
          text: text(ev.data),
          citations: Array.isArray(ev.data?.citations) ? (ev.data.citations as Citation[]) : [],
          final: true,
        },
      };
    case "notice": {
      const t = text(ev.data);
      return !t || state.notices.includes(t) ? state : { ...state, notices: [...state.notices, t] };
    }
    case "error":
      // The partial answer stays on screen; the error sits beside it and the question can be retried.
      return { ...state, loadingModel: false, answer: { ...answer, error: text(ev.data) || "The answer could not be finished." }, done: true };
    case "done":
      return { ...state, loadingModel: false, answer: state.answer ? { ...answer, stopped: answer.stopped || Boolean(ev.data?.stopped) } : state.answer, done: true };
    default:
      return state;
  }
}

/** One line for a step: what the agent looked up, in plain words. */
export function stepTitle(step: ChatStep): string {
  if (step.caption) return step.caption;
  const tool = step.tool ?? step.kind;
  const args = step.args ?? {};
  const arg = (k: string) => (typeof args[k] === "string" || typeof args[k] === "number" ? String(args[k]) : null);
  const fn = arg("function");
  switch (tool) {
    case "find_function":
      return `Looked for functions named ${arg("name") ?? "…"}`;
    case "callers":
      return `Looked for the callers of ${fn ?? "a function"}`;
    case "callees":
      return `Looked for what ${fn ?? "a function"} calls`;
    case "read_function":
      return `Read ${fn ?? "a function"}`;
    case "read_code":
      return step.file ? `Read ${step.file}` : "Read code";
    case "entry_points":
      return "Listed entry points";
    case "sinks":
      return arg("category") ? `Listed ${arg("category")} sinks` : "Listed sinks";
    case "flows":
      return "Listed data flows";
    case "flow":
      return `Read flow ${arg("flow_id") ?? ""}`.trim();
    case "findings":
      return "Listed findings";
    case "overview":
      return arg("path") ? `Looked at ${arg("path")}` : "Looked at the repo overview";
    case "search_code":
      return `Searched the code for "${arg("text") ?? ""}"`;
    case "run_cypher":
      return "Ran a graph query";
    default:
      return tool ? `Used ${tool}` : "Looked something up";
  }
}

/** What a step returned, in a few words; null when the server did not say. */
export function stepResult(step: ChatStep): string | null {
  if (step.error) return "failed";
  const parts: string[] = [];
  if (typeof step.row_count === "number") parts.push(`${step.row_count} ${step.row_count === 1 ? "row" : "rows"}${step.truncated ? " (more not shown)" : ""}`);
  else if (typeof step.start === "number" && typeof step.end === "number") parts.push(`lines ${step.start} to ${step.end}`);
  if (typeof step.wall_s === "number") parts.push(`${step.wall_s.toFixed(1)} s`);
  return parts.length ? parts.join(" · ") : null;
}
