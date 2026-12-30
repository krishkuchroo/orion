import { describe, expect, it } from "vitest";
import recorded from "../fixtures/recorded_events.json";
import { end, initialScan, overall, phaseSeconds, reduce, reduceAll } from "./scan";
import type { ProgressEvent } from "./types";

const e = (phase: string, event: string, ts?: string, detail = ""): ProgressEvent => ({ phase, event, ts, detail });
const states = (events: ProgressEvent[]) => reduceAll(events).phases.map((p) => p.state);

describe("scan reducer", () => {
  it("starts with every phase waiting", () => {
    expect(initialScan().phases.map((p) => [p.name, p.state])).toEqual([
      ["build", "waiting"], ["discover", "waiting"], ["verify", "waiting"], ["report", "waiting"],
    ]);
  });

  it("marks phases from start and done events", () => {
    expect(states([e("build", "start")])).toEqual(["running", "waiting", "waiting", "waiting"]);
    expect(states([e("build", "start"), e("build", "done"), e("discover", "start")])).toEqual(["done", "running", "waiting", "waiting"]);
  });

  it("closes an earlier phase when a later one begins", () => {
    expect(states([e("build", "start"), e("discover", "start")])).toEqual(["done", "running", "waiting", "waiting"]);
  });

  it("keeps the latest detail line", () => {
    const s = reduceAll([e("build", "start", undefined, "building"), e("build", "timing", undefined, "parse: 9.1s"), e("build", "timing", undefined, "")]);
    expect(s.phases[0].detail).toBe("parse: 9.1s");
  });

  it("never invents a duration", () => {
    const none = reduceAll([e("build", "start"), e("build", "done")]);
    expect(phaseSeconds(none.phases[0])).toBeNull();
    const one = reduceAll([e("build", "start", "2026-01-01T00:00:00+00:00"), e("build", "done")]);
    expect(phaseSeconds(one.phases[0])).toBeNull();
    const running = reduceAll([e("build", "start", "2026-01-01T00:00:00+00:00"), e("build", "timing", "2026-01-01T00:00:09+00:00")]);
    expect(phaseSeconds(running.phases[0])).toBeNull();
    const two = reduceAll([e("build", "start", "2026-01-01T00:00:00+00:00"), e("build", "done", "2026-01-01T00:01:12+00:00")]);
    expect(phaseSeconds(two.phases[0])).toBe(72);
  });

  it("fails a phase on an error event", () => {
    const s = reduceAll([e("build", "start"), e("build", "error", undefined, "joern-parse exited 1")]);
    expect(s.phases[0].state).toBe("failed");
    expect(s.phases[0].error).toBe("joern-parse exited 1");
    expect(overall(s)).toBe("failed");
  });

  it("treats an overlay failure as a warning on a build that otherwise succeeded", () => {
    const s = reduceAll([
      e("build", "start"),
      e("build", "error", undefined, "this scan's overlay is not usable: error: link_text failed"),
      e("build", "done"),
      e("discover", "start"),
    ]);
    expect(s.phases[0].state).toBe("done");
    expect(s.warnings).toEqual(["this scan's overlay is not usable: error: link_text failed"]);
    expect(overall(s)).toBe("running");
  });

  it("collects warn events", () => {
    expect(reduceAll([e("build", "warn", undefined, "two language markers; picked jssrc")]).warnings).toHaveLength(1);
  });

  it("ignores an event with no known phase", () => {
    const s = reduce(initialScan(), { event: "note", detail: "x" });
    expect(s.phases.every((p) => p.state === "waiting")).toBe(true);
    expect(s.events).toBe(1);
  });

  it("reads the recorded apiserver run as four finished phases with real durations", () => {
    const events = (recorded as { event: string; data: { event: ProgressEvent } }[]).filter((x) => x.event === "progress").map((x) => x.data.event);
    const s = end(reduceAll(events), "complete");
    expect(s.phases.map((p) => p.state)).toEqual(["done", "done", "done", "done"]);
    expect(Math.round(phaseSeconds(s.phases[0])!)).toBe(1004);
    expect(overall(s)).toBe("done");
  });

  it("reports a stopped scan", () => {
    expect(overall(end(reduceAll([e("build", "start")]), "stopped"))).toBe("stopped");
  });

  it("shows a scan that completed as finished, even after an error event that did not stop it", () => {
    const s = end(reduceAll([
      e("build", "start"),
      e("build", "error", undefined, "semantic index failed, continuing graph-only: no model"),
      e("build", "done"),
      e("discover", "start"), e("discover", "done"),
    ]), "complete");
    expect(s.phases[0].state).toBe("done");
    expect(s.warnings).toEqual(["semantic index failed, continuing graph-only: no model"]);
    expect(overall(s)).toBe("done");
  });

  it("turns an error into a warning when a later phase starts anyway", () => {
    const s = reduceAll([e("build", "start"), e("build", "error", undefined, "exploit corpus index skipped: x"), e("discover", "start")]);
    expect(s.phases[0].state).toBe("done");
    expect(s.warnings).toHaveLength(1);
  });

  it("reports a scan the server says failed as failed, not stopped", () => {
    expect(overall(end(reduceAll([e("build", "start")]), "failed"))).toBe("failed");
  });
});
