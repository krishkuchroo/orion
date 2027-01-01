import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setFlags } from "../fixtures/index";
import { api, ApiError, configure, parseSse, sse } from "./api";
import type { StreamEvent } from "./types";

const RUN = "example-apiserver";

describe("api in fixtures mode", () => {
  beforeEach(() => {
    configure({ fixtures: true, delay: 0 });
    setFlags([]);
  });
  afterEach(() => configure({ fixtures: false }));

  it("returns the recorded findings shape", async () => {
    const out = await api.findings(RUN);
    expect(out.has_verdicts).toBe(true);
    expect(out.counts).toEqual({ CONFIRM: 5, REJECT: 3 });
    expect(out.findings).toHaveLength(8);
    const first = out.findings[0];
    expect(first.decision).toBe("CONFIRM");
    expect(first.file).toBe("pkg/server/egressselector/egress_selector.go");
    expect(first.line).toBe(300);
    expect(Object.keys(first)).toEqual(expect.arrayContaining(["n", "title", "reason", "locations", "anchored", "path"]));
  });

  it("turns a 409 into an ApiError carrying the server's detail", async () => {
    const error = await api.overview(RUN).catch((e) => e);
    expect(error).toBeInstanceOf(ApiError);
    expect(error.status).toBe(409);
    expect(error.detail).toContain("orion scan <repo>");
  });

  it("answers the endpoints other sessions are building, to their contracts", async () => {
    const model = await api.model();
    expect(Object.keys(model).sort()).toEqual(["busy", "host", "loaded", "name", "path", "provider", "remote"]);
    const overview = await api.overview("ui-20261230T101500Z");
    expect(overview.kind).toBe("repo");
    expect(overview.counts.n_routes).toBe(21);
    const flow = await api.flow("ui-20261230T101500Z", "F0");
    expect(flow.steps.map((s) => s.role)).toEqual(["source", "step", "sink"]);
    const { reviews } = await api.reviews();
    expect(Object.keys(reviews[0]).sort()).toEqual(["base", "counts", "created", "head", "id", "repo"]);
    const review = await api.review(reviews[0].id);
    expect(Object.keys(review.changes[0]).sort()).toEqual(
      ["detail", "explanation", "file", "flow", "kind", "line", "n", "severity", "title"],
    );
  });

  it("delivers stream events in order and resolves when the stream ends", async () => {
    const seen: StreamEvent[] = [];
    await sse(api.chatUrl("ui-20261230T101500Z"), (e) => seen.push(e), { method: "POST", body: { session: "s", message: "q" } });
    const kinds = seen.map((e) => e.event);
    expect(kinds[0]).toBe("model");
    expect(kinds[1]).toBe("start");
    expect(kinds.at(-2)).toBe("answer");
    expect(kinds.at(-1)).toBe("done");
    expect(kinds.indexOf("step")).toBeLessThan(kinds.indexOf("token"));
  });

  it("rejects when the stream drops part-way, after delivering what arrived", async () => {
    setFlags(["stream-cut"]);
    const seen: StreamEvent[] = [];
    const error = await sse(api.chatUrl("ui-20261230T101500Z"), (e) => seen.push(e), { method: "POST", body: {} }).catch((e) => e);
    expect(error).toBeInstanceOf(ApiError);
    expect(seen.filter((e) => e.event === "token").length).toBeGreaterThan(0);
    expect(seen.some((e) => e.event === "answer")).toBe(false);
  });
});

describe("api over the network", () => {
  beforeEach(() => configure({ fixtures: false }));
  afterEach(() => vi.unstubAllGlobals());

  const json = (status: number, body: unknown) =>
    new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

  it("asks the server and returns its JSON", async () => {
    const fetchMock = vi.fn(async (_url: string) => json(200, { findings: [], counts: {}, has_verdicts: false }));
    vi.stubGlobal("fetch", fetchMock);
    expect(await api.findings("a b")).toEqual({ findings: [], counts: {}, has_verdicts: false });
    expect(fetchMock.mock.calls[0][0]).toBe("/api/runs/a%20b/findings");
  });

  it("turns an HTTP 409 into an ApiError with the server's detail", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => json(409, { detail: "a scan is already running" })));
    const error = await api.startScan({ repo: "/x", engine: "lm" }).catch((e) => e);
    expect(error).toBeInstanceOf(ApiError);
    expect(error.status).toBe(409);
    expect(error.detail).toBe("a scan is already running");
  });

  it("says the server is not answering when the request cannot be made", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => { throw new TypeError("failed to fetch"); }));
    const error = await api.runs().catch((e) => e);
    expect(error.status).toBe(0);
    expect(error.detail).toContain("orion ui");
  });

  it("reads a stream that arrives in pieces, in order, and resolves at its end", async () => {
    const enc = new TextEncoder();
    const pieces = ['event: start\r\ndata: {"session":"s"}\r\n\r\nevent: tok', 'en\r\ndata: {"text":"Hel', 'lo"}\r\n\r\n', ': ping\r\n\r\n', 'event: done\r\ndata: {"stopped":false}\r\n\r\n'];
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        pieces.forEach((p) => controller.enqueue(enc.encode(p)));
        controller.close();
      },
    });
    vi.stubGlobal("fetch", vi.fn(async () => new Response(body, { status: 200 })));
    const seen: StreamEvent[] = [];
    await sse("/api/runs/x/chat", (e) => seen.push(e), { method: "POST", body: { message: "hi" } });
    expect(seen).toEqual([
      { event: "start", data: { session: "s" } },
      { event: "token", data: { text: "Hello" } },
      { event: "done", data: { stopped: false } },
    ]);
  });

  it("rejects a refused stream with the server's detail", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => json(409, { detail: "A scan is running." })));
    const error = await sse("/api/runs/x/chat", () => {}, { method: "POST", body: {} }).catch((e) => e);
    expect(error).toBeInstanceOf(ApiError);
    expect(error.detail).toBe("A scan is running.");
  });
});

describe("parseSse", () => {
  it("keeps an unfinished block for the next read", () => {
    const out = parseSse('event: a\ndata: 1\n\nevent: b\ndata: {"x"');
    expect(out.events).toEqual([{ event: "a", data: 1 }]);
    expect(out.rest).toBe('event: b\ndata: {"x"');
  });
});
