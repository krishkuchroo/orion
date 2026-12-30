import { describe, expect, it } from "vitest";
import { initialChat, reduce, stepResult, stepTitle, type ChatState } from "./chat";
import type { StreamEvent } from "./types";

const run = (events: StreamEvent[], from: ChatState = initialChat) => events.reduce(reduce, from);
const ev = (event: string, data: unknown = {}): StreamEvent => ({ event, data });

describe("chat reducer", () => {
  it("appends tokens to the open answer", () => {
    const s = run([ev("start", { session: "s1" }), ev("token", { text: "It " }), ev("token", { text: "works." })]);
    expect(s.session).toBe("s1");
    expect(s.answer?.text).toBe("It works.");
    expect(s.answer?.final).toBe(false);
    expect(s.done).toBe(false);
  });

  it("adds one collapsed line per step", () => {
    const s = run([ev("start"), ev("step", { n: 1, kind: "callers", row_count: 4 }), ev("step", { n: 2, kind: "read_code" })]);
    expect(s.answer?.steps.map((x) => x.n)).toEqual([1, 2]);
  });

  it("replaces the streamed text with the final answer and attaches citations", () => {
    const citations = [{ file: "a.js", line: 10, grounded: true }, { file: "b.js", line: 3, grounded: false }];
    const s = run([ev("start"), ev("token", { text: "It runs ex" }), ev("answer", { text: "It runs exec at a.js:10.", citations }), ev("done", { stopped: false })]);
    expect(s.answer?.text).toBe("It runs exec at a.js:10.");
    expect(s.answer?.citations).toEqual(citations);
    expect(s.answer?.final).toBe(true);
    expect(s.done).toBe(true);
  });

  it("ignores a late token once the final answer is in place", () => {
    const s = run([ev("start"), ev("answer", { text: "Final.", citations: [] }), ev("token", { text: " extra" })]);
    expect(s.answer?.text).toBe("Final.");
  });

  it("keeps the partial text and sets the error when the stream fails", () => {
    const s = run([ev("start"), ev("token", { text: "Half an ans" }), ev("error", { text: "The connection to the server was lost." })]);
    expect(s.answer?.text).toBe("Half an ans");
    expect(s.answer?.error).toBe("The connection to the server was lost.");
    expect(s.answer?.final).toBe(false);
    expect(s.done).toBe(true);
  });

  it("shows a notice once", () => {
    const s = run([ev("notice", { text: "Using the remote model m at h." }), ev("start"), ev("notice", { text: "Using the remote model m at h." })]);
    expect(s.notices).toEqual(["Using the remote model m at h."]);
  });

  it("tracks the model loading until it is ready", () => {
    expect(run([ev("model", { state: "loading" })]).loadingModel).toBe(true);
    expect(run([ev("model", { state: "loading" }), ev("model", { state: "ready" })]).loadingModel).toBe(false);
  });

  it("records a stopped answer", () => {
    const s = run([ev("start"), ev("token", { text: "x" }), ev("done", { stopped: true })]);
    expect(s.answer?.stopped).toBe(true);
  });

  it("ignores an event it does not know", () => {
    expect(run([ev("heartbeat")])).toEqual(initialChat);
  });
});

describe("step lines", () => {
  it("names a step in plain words", () => {
    expect(stepTitle({ n: 1, kind: "callers", tool: "callers", args: { function: "save" } })).toBe("Looked for the callers of save");
    expect(stepTitle({ n: 1, kind: "run_cypher" })).toBe("Ran a graph query");
    expect(stepTitle({ n: 1, kind: "x", caption: "Checked the guard" })).toBe("Checked the guard");
  });

  it("reports only what the server sent about a result", () => {
    expect(stepResult({ n: 1, kind: "callers", row_count: 4, wall_s: 0.21 })).toBe("4 rows · 0.2 s");
    expect(stepResult({ n: 1, kind: "read_code", start: 3, end: 9 })).toBe("lines 3 to 9");
    expect(stepResult({ n: 1, kind: "callers" })).toBeNull();
    expect(stepResult({ n: 1, kind: "callers", error: "boom", row_count: 0 })).toBe("failed");
  });
});
