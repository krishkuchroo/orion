import { describe, expect, it } from "vitest";
import { count, duration, entryPointsLine, firstSentence, location, routesLine, verdictLabel } from "./format";

describe("format", () => {
  it("writes a location as file:line", () => {
    expect(location({ file: "routes/user.js", line: 42 })).toBe("routes/user.js:42");
  });

  it("gives the file alone when the line is missing", () => {
    expect(location({ file: "routes/user.js", line: null })).toBe("routes/user.js");
    expect(location({ file: "routes/user.js" })).toBe("routes/user.js");
  });

  it("gives nothing when there is no file", () => {
    expect(location({ file: null, line: 4 })).toBeNull();
  });

  it("uses the plain verdict words", () => {
    expect(["CONFIRM", "INCONCLUSIVE", "REJECT", "ERROR"].map(verdictLabel)).toEqual(["Confirmed", "Unclear", "Rejected", "Check failed"]);
  });

  it("says not recorded for a number the server did not send", () => {
    expect(count(null)).toBe("not recorded");
    expect(count(undefined)).toBe("not recorded");
    expect(count(0)).toBe("0");
    expect(count(275453)).toBe("275,453");
  });

  it("shows routes beside entry points, and never calls unknown unguarded", () => {
    const nodegoat = { n_entry_points: 24, n_unguarded: 0, n_guard_unknown: 24, n_routes: 21, n_routes_unguarded: 8, n_routes_guard_unknown: 1 };
    expect(routesLine(nodegoat)).toBe("21 routes, 8 without a guard, 1 with guards unknown");
    expect(entryPointsLine(nodegoat)).toBe("24 entry points, 0 without a guard, 24 with guards unknown");
    expect(routesLine({ n_entry_points: 3 })).toBeNull();
    expect(routesLine({ n_routes: 20, n_routes_unguarded: 8 })).toBe("20 routes, 8 without a guard");
    // a count the server left out is never shown as 0
    expect(routesLine({ n_routes: 20 })).toBe("20 routes, not recorded without a guard");
    expect(entryPointsLine({ n_entry_points: 3 })).toBe("3 entry points, not recorded without a guard");
  });

  it("formats a duration only when there is one", () => {
    expect(duration(null)).toBeNull();
    expect(duration(0.0003)).toBe("under 1 s");
    expect(duration(72)).toBe("1 min 12 s");
    expect(duration(1003.8)).toBe("16 min 44 s");
  });

  it("takes the first sentence of a reason", () => {
    expect(firstSentence("The lead is right about egress_selector.go:300. More follows here.")).toBe("The lead is right about egress_selector.go:300.");
    expect(firstSentence(null)).toBe("");
  });
});

describe("names from real runs", () => {
  it("shortens a graph function name to what a reader needs", async () => {
    const { shortFunction } = await import("./format");
    expect(shortFunction("app/routes/contributions.js::program:ContributionsHandler:<lambda>2")).toBe("ContributionsHandler:<lambda>2");
    expect(shortFunction("handleRootHealth")).toBe("handleRootHealth");
    expect(shortFunction(null)).toBeNull();
  });

  it("calls a run the server did not name by its repo folder, then by its id", async () => {
    const { named } = await import("./api");
    expect(named({ id: "r1", name: null, repo: "/home/me/fixtures/NodeGoat" }).name).toBe("NodeGoat");
    expect(named({ id: "r1", name: "apiserver", repo: "/x/y" }).name).toBe("apiserver");
    expect(named({ id: "r1", name: null, repo: null }).name).toBe("r1");
  });
});
