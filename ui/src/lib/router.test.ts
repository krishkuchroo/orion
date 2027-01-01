import { describe, expect, it } from "vitest";
import { build, parse, runOf, type Route } from "./router";

const ROUTES: [string, Route][] = [
  ["#/", { name: "home" }],
  ["#/r/example-apiserver/findings", { name: "findings", run: "example-apiserver" }],
  ["#/r/example-apiserver/findings/3", { name: "finding", run: "example-apiserver", n: 3 }],
  ["#/r/example-apiserver/ask", { name: "ask", run: "example-apiserver" }],
  ["#/r/example-apiserver/ask?finding=2", { name: "ask", run: "example-apiserver", finding: 2 }],
  ["#/r/example-apiserver/graph", { name: "graph", run: "example-apiserver" }],
  ["#/r/x/graph?path=app%2Froutes&flow=F3", { name: "graph", run: "x", path: "app/routes", flow: "F3" }],
  ["#/r/ui-20261230T101500Z/scan", { name: "scan", run: "ui-20261230T101500Z" }],
  ["#/reviews", { name: "reviews" }],
  ["#/reviews/20261230T101500Z-9f8e7d6", { name: "review", id: "20261230T101500Z-9f8e7d6" }],
  ["#/settings", { name: "settings" }],
];

describe("router", () => {
  it.each(ROUTES)("parses %s", (hash, route) => {
    expect(parse(hash)).toEqual(route);
  });

  it.each(ROUTES)("builds %s", (hash, route) => {
    expect(build(route)).toBe(hash);
  });

  it("opens a run on its findings", () => {
    expect(parse("#/r/abc")).toEqual({ name: "findings", run: "abc" });
  });

  it("treats an empty hash as home", () => {
    expect(parse("")).toEqual({ name: "home" });
    expect(parse("#")).toEqual({ name: "home" });
  });

  it("keeps an unknown address as not found, without guessing a screen", () => {
    for (const hash of ["#/nope", "#/r/a/findings/x", "#/r/a/what", "#/reviews/a/b", "#/r/a/ask/extra"]) {
      expect(parse(hash)).toEqual({ name: "notfound", hash });
    }
  });

  it("round-trips a run id that needs escaping", () => {
    const route: Route = { name: "findings", run: "a b/c" };
    expect(parse(build(route))).toEqual(route);
  });

  it("names the run a route belongs to", () => {
    expect(runOf({ name: "ask", run: "r1" })).toBe("r1");
    expect(runOf({ name: "settings" })).toBeNull();
  });
});
