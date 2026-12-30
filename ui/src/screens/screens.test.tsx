// The screens against the fixtures, in jsdom. These cover the behaviour the plan's Review Focus names
// (graph down, zero findings, a dropped answer stream, a running scan) without a browser.
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../App";
import { modelLabel } from "../components/ModelBadge";
import { APISERVER, NODEGOAT, setFlags } from "../fixtures/index";
import { configure } from "../lib/api";
import { useApp } from "../lib/store";
import { bySeverity } from "./ReviewDetail";

vi.mock("../lib/highlight", () => ({ highlight: async () => null }));
vi.mock("../components/FlowGraph", () => ({ FlowGraph: ({ steps }: { steps: unknown[] }) => <div data-testid="flow-graph">{steps.length} steps drawn</div> }));

async function open(hash: string, flags: string[] = []) {
  setFlags(flags);
  window.location.hash = hash;
  const view = render(<App />);
  await screen.findByRole("banner");
  return view;
}

beforeEach(() => {
  configure({ fixtures: true, delay: 0 });
  window.scrollTo = () => undefined;
  localStorage.clear();
  useApp.setState({ runs: null, active: null, model: null, run: null, runId: null, runError: null, runsError: null, modelError: null });
});

afterEach(() => {
  cleanup();
  setFlags([]);
  window.location.hash = "";
});

describe("findings", () => {
  it("is the first screen of a run and shows what matters", async () => {
    await open(`#/r/${APISERVER}`);
    expect(await screen.findByRole("heading", { name: "Findings" })).toBeTruthy();
    const counts = await screen.findByLabelText("Findings by verdict");
    expect(counts.textContent).toContain("8 findings");
    expect(counts.textContent).toContain("5 confirmed");
    expect(counts.textContent).toContain("3 rejected");
    const first = within(screen.getByRole("list", { name: "Findings" })).getAllByRole("listitem")[0];
    expect(within(first).getByText("Confirmed")).toBeTruthy();
    expect(within(first).getByText(/\.go:\d+/)).toBeTruthy();
  });

  it("keeps the server's order", async () => {
    await open(`#/r/${NODEGOAT}/findings`);
    const rows = within(await screen.findByRole("list", { name: "Findings" })).getAllByRole("listitem");
    expect(rows.map((r) => r.querySelector(".verdict")!.textContent)).toEqual(["Confirmed", "Unclear", "Unclear", "Rejected", "Check failed"]);
    expect(within(rows[2]).getByText("Location not recorded")).toBeTruthy();
  });

  it("says plainly when a run has no findings, and offers Ask and Graph", async () => {
    await open("#/r/empty/findings");
    expect(await screen.findByText("No findings in this run.")).toBeTruthy();
    const main = screen.getByRole("main");
    expect(within(main).getByRole("link", { name: "Ask about this repo" }).getAttribute("href")).toBe("#/r/empty/ask");
    expect(within(main).getByRole("link", { name: "Look at the graph" }).getAttribute("href")).toBe("#/r/empty/graph");
  });

  it("still renders with the graph database stopped", async () => {
    await open(`#/r/${APISERVER}/findings`, ["graph-down"]);
    expect((await screen.findByLabelText("Findings by verdict")).textContent).toContain("5 confirmed");
  });

  it("shows a long title and path in full on hover", async () => {
    await open("#/r/long/findings");
    const row = within(await screen.findByRole("list", { name: "Findings" })).getAllByRole("listitem")[0];
    expect(row.querySelector(".row-title")!.getAttribute("title")!.length).toBeGreaterThanOrEqual(300);
    expect(row.querySelector(".chip")!.getAttribute("title")!.length).toBeGreaterThanOrEqual(180);
  });
});

describe("finding detail", () => {
  it("shows the reason, the code with the line marked, and the path with roles", async () => {
    await open(`#/r/${NODEGOAT}/findings/1`);
    expect(await screen.findByRole("heading", { name: "Request body is passed to eval in the contributions handler" })).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Why it was confirmed" })).toBeTruthy();
    const marked = await waitFor(() => {
      const el = document.querySelector(".code-line.marked");
      expect(el).toBeTruthy();
      return el!;
    });
    expect(marked.getAttribute("data-line")).toBe("32");
    expect(marked.textContent).toContain("eval(req.body.preTax)");
    const steps = document.querySelectorAll(".steps > li");
    expect([...steps].map((s) => s.querySelector(".role")!.textContent)).toEqual(["Source", "Sink"]);
    expect(screen.getByRole("link", { name: "Ask about this" }).getAttribute("href")).toBe(`#/r/${NODEGOAT}/ask?finding=1`);
  });

  it("says so when the location was not recorded", async () => {
    await open(`#/r/${NODEGOAT}/findings/3`);
    expect(await screen.findByText(/The location was not recorded for this finding/)).toBeTruthy();
    expect(screen.getByText("No data-flow path was recorded for this finding.")).toBeTruthy();
  });

  it("still renders with the graph database stopped", async () => {
    await open(`#/r/${APISERVER}/findings/1`, ["graph-down"]);
    expect(await screen.findByRole("heading", { name: "Why it was confirmed" })).toBeTruthy();
    await waitFor(() => expect(document.querySelector(".code-line.marked")!.getAttribute("data-line")).toBe("300"));
  });
});

describe("ask", () => {
  const askFirstSuggestion = async () => fireEvent.click(await screen.findByRole("button", { name: "Where does request data reach eval?" }));

  it("streams an answer to a suggested question, with steps collapsed to one line each", async () => {
    await open(`#/r/${NODEGOAT}/ask`);
    await askFirstSuggestion();
    expect(await screen.findByText(/Request data reaches eval\(\) in one place/)).toBeTruthy();
    const steps = within(screen.getByRole("list", { name: "Steps" })).getAllByRole("listitem");
    expect(steps).toHaveLength(2);
    expect(steps[0].querySelector("details")!.open).toBe(false);
    expect(steps[0].textContent).toContain("Listed code_exec sinks");
  });

  it("opens the code for a grounded citation, and marks an ungrounded one without making it a link", async () => {
    await open(`#/r/${NODEGOAT}/ask`);
    await askFirstSuggestion();
    const grounded = await screen.findByRole("button", { name: /app\/routes\/contributions\.js:32/ });
    const bad = screen.getByText("not verified").closest(".chip")!;
    expect(bad.textContent).toContain("app/routes/session.js:14");
    expect(bad.tagName).toBe("SPAN");
    expect(bad.closest("a")).toBeNull();
    expect(bad.querySelector("a, button")).toBeNull();
    fireEvent.click(grounded);
    await waitFor(() => expect(document.querySelector(".code-line.marked")!.getAttribute("data-line")).toBe("32"));
  });

  it("keeps the partial answer when the stream drops, shows the error, and offers a retry", async () => {
    await open(`#/r/${NODEGOAT}/ask`, ["stream-cut"]);
    await askFirstSuggestion();
    expect(await screen.findByText(/The connection to the server was lost/)).toBeTruthy();
    expect(screen.getByText(/the contributions handler passes req\.body\.preTax/)).toBeTruthy();
    const retry = await screen.findByRole("button", { name: "Try again" });
    setFlags([]); // the connection is back
    fireEvent.click(retry);
    expect(await screen.findByRole("button", { name: /app\/routes\/contributions\.js:32/ })).toBeTruthy();
    expect(screen.queryByText(/The connection to the server was lost/)).toBeNull();
    expect(screen.getAllByText("Where does request data reach eval?")).toHaveLength(1);
  });

  it("says which finding a pinned question is about", async () => {
    await open(`#/r/${NODEGOAT}/ask?finding=2`);
    expect(await screen.findByText(/About finding 2: Redirect target is taken from the query string/)).toBeTruthy();
    expect(screen.getByPlaceholderText("Ask about finding 2")).toBeTruthy();
  });

  it("shows the remote notice above the first answer, once", async () => {
    await open(`#/r/${NODEGOAT}/ask`, ["remote-model"]);
    await askFirstSuggestion();
    await screen.findByRole("button", { name: /app\/routes\/contributions\.js:32/ });
    expect(screen.getAllByText(/Using the remote model gpt-oss-120b at llm\.example\.internal/)).toHaveLength(1);
  });

  it("gives the reason and what to do when the graph database is stopped, with nothing left loading", async () => {
    await open(`#/r/${NODEGOAT}/ask`, ["graph-down"]);
    expect(await screen.findByText("Questions cannot be answered right now.")).toBeTruthy();
    expect(screen.getByText("Neo4j is not reachable, so the graph cannot be read.")).toBeTruthy();
    expect(screen.getByText("docker start orion-neo4j")).toBeTruthy();
    expect((screen.getByLabelText("Your question") as HTMLTextAreaElement).disabled).toBe(true);
    expect(screen.queryByText(/^Loading/)).toBeNull();
  });
});

describe("graph", () => {
  it("opens on the repo with its summary line and one card per child", async () => {
    await open(`#/r/${NODEGOAT}/graph`);
    const summary = await screen.findByLabelText("Summary of this level");
    expect(summary.textContent).toContain("468 functions");
    expect(summary.textContent).toContain("24 entry points, 0 without a guard, 24 with guards unknown");
    expect(summary.textContent).toContain("21 routes, 8 without a guard, 1 with guards unknown");
    const cards = within(screen.getByRole("list", { name: "Inside this level" })).getAllByRole("listitem");
    expect(cards).toHaveLength(4);
    expect(cards[0].textContent).toContain("app");
    expect(cards[0].textContent).toContain("22 entry points");
    expect(cards[0].textContent).toContain("55 sinks");
    expect(cards[0].textContent).toContain("209 flows");
    expect(cards[2].textContent).toContain("Counts not recorded");
  });

  it("steps into a folder and back up through the breadcrumb", async () => {
    await open(`#/r/${NODEGOAT}/graph`);
    fireEvent.click(await screen.findByRole("button", { name: /Folder\s*app/ }));
    window.dispatchEvent(new HashChangeEvent("hashchange"));
    const crumbs = await screen.findByRole("navigation", { name: "Where you are" });
    await waitFor(() => expect(within(crumbs).getByText("app").getAttribute("aria-current")).toBe("page"));
    expect(await screen.findByRole("button", { name: /Folder\s*routes/ })).toBeTruthy();
    fireEvent.click(within(crumbs).getByRole("button", { name: "NodeGoat" }));
    window.dispatchEvent(new HashChangeEvent("hashchange"));
    expect(await screen.findByRole("button", { name: /File\s*server\.js/ })).toBeTruthy();
  });

  it("draws a picked flow's path, each step with role, place and code", async () => {
    await open(`#/r/${NODEGOAT}/graph?flow=F0`);
    expect((await screen.findByTestId("flow-graph")).textContent).toBe("3 steps drawn");
    const panel = screen.getByLabelText("Flow F0");
    expect(panel.textContent).toContain("Reached from POST /contributions");
    expect(panel.textContent).toContain("Guarded by isLoggedIn");
    const steps = panel.querySelectorAll(".steps > li");
    expect([...steps].map((s) => s.querySelector(".role")!.textContent)).toEqual(["Source", "Step", "Sink"]);
    expect(steps[2].textContent).toContain("app/routes/contributions.js:32");
    expect(steps[2].textContent).toContain("eval(req.body.preTax)");
  });

  it("never calls unknown guards unguarded", async () => {
    await open(`#/r/${NODEGOAT}/graph?flow=F1`);
    expect((await screen.findByLabelText("Flow F1")).textContent).toContain("Guards unknown");
  });

  it("shows the server's text and the rebuild command on a 409", async () => {
    await open(`#/r/${APISERVER}/graph`);
    expect(await screen.findByText(/this scan has no security overlay/)).toBeTruthy();
    expect(screen.getByText("orion scan <repo>")).toBeTruthy();
    expect(screen.queryByText(/^Loading/)).toBeNull();
  });

  it("gives the reason and what to do when the graph database is stopped", async () => {
    await open(`#/r/${NODEGOAT}/graph`, ["graph-down"]);
    expect(await screen.findByText(/graph unavailable: Couldn't connect/)).toBeTruthy();
    expect(screen.getAllByText("docker start orion-neo4j").length).toBeGreaterThan(0);
    await waitFor(() => expect(screen.queryByText(/^Loading/)).toBeNull());
  });
});

describe("reviews", () => {
  it("lists each review's base, head, time and counts", async () => {
    await open("#/reviews");
    const rows = within(await screen.findByRole("list", { name: "Reviews" })).getAllByRole("listitem");
    expect(rows).toHaveLength(2);
    expect(rows[0].textContent).toContain("main → feature/export");
    expect(rows[0].textContent).toContain("shop-api");
    expect(rows[0].textContent).toContain("2026");
    expect(rows[0].textContent).toContain("1 new data flow to a sink");
    expect(rows[1].textContent).toContain("No security-relevant changes");
  });

  it("shows the command when there are no reviews", async () => {
    await open("#/reviews", ["no-reviews"]);
    expect(await screen.findByText("orion review --base <ref> --head <ref>")).toBeTruthy();
  });

  it("ranks a review's changes by severity, with file:line and an explanation or the reason there is none", async () => {
    await open("#/reviews/20261230T101500Z-9f8e7d6");
    const rows = within(await screen.findByRole("list", { name: "Changes, most severe first" })).getAllByRole("listitem");
    expect(rows.map((r) => r.querySelector(".tag")!.textContent)).toEqual(["High", "High", "Medium", "Low"]);
    expect(rows[0].textContent).toContain("New data flow to a sink");
    expect(rows[0].textContent).toContain("routes/export.js:42");
    expect(rows[0].textContent).toContain("Anyone who can call the route can run commands.");
    expect(rows[2].textContent).toContain("Guard removed");
    expect(rows[2].textContent).toContain("No explanation was recorded for this change.");
  });

  it("says no model was configured when a review ran without one, and that nothing changed", async () => {
    await open("#/reviews/20261229T160000Z-0c0ffee");
    expect(await screen.findByText("No security-relevant changes.")).toBeTruthy();
    expect(screen.getByText("None: no model was configured")).toBeTruthy();
  });

  it("sorts by severity, then by number, and puts an unknown severity last", () => {
    const c = (n: number, severity: string) => ({ n, severity, kind: "new_sink", file: null, line: null, title: "", detail: null, explanation: null, flow: null });
    expect(bySeverity([c(1, "low"), c(2, "odd"), c(3, "high"), c(4, "medium"), c(5, "high")]).map((x) => x.n)).toEqual([3, 5, 4, 1, 2]);
  });
});

describe("connect and scan", () => {
  const check = async (value: string) => {
    fireEvent.change(await screen.findByLabelText("Folder path or git URL"), { target: { value } });
    fireEvent.click(screen.getByRole("button", { name: "Check" }));
  };

  it("shows the detected language and only the engines the server says are available, with the reason for the rest", async () => {
    await open("#/");
    await check("~/code/NodeGoat");
    expect((await screen.findByTestId("detected")).textContent).toContain("JavaScript");
    expect(screen.getByTestId("detected").textContent).toContain("114 source files");
    const claude = screen.getByRole("radio", { name: /Claude agents/ }) as HTMLInputElement;
    const lm = screen.getByRole("radio", { name: /Local model/ }) as HTMLInputElement;
    expect(claude.disabled).toBe(false);
    expect(claude.checked).toBe(true);
    expect(lm.disabled).toBe(true);
    expect(lm.closest("label")!.textContent).toContain("Not available: model not found at");
  });

  it("says when there is no folder at the path", async () => {
    await open("#/");
    await check("/nope/nothing");
    expect(await screen.findByText("No folder at that path.")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Start scan" })).toBeNull();
  });

  it("starts a scan, follows its phases live, and stops it after a confirmation", async () => {
    await open("#/");
    await check("~/code/NodeGoat");
    fireEvent.click(await screen.findByRole("button", { name: "Start scan" }));
    await waitFor(() => expect(window.location.hash).toBe("#/r/ui-20261230T120000Z/scan"));
    window.dispatchEvent(new HashChangeEvent("hashchange"));
    await waitFor(() => expect(document.querySelector('[data-phase="discover"]')!.getAttribute("data-state")).toBe("running"));
    expect(document.querySelector('[data-phase="build"]')!.getAttribute("data-state")).toBe("done");
    expect(document.querySelector('[data-phase="build"]')!.textContent).toContain("1 min 12 s");
    expect(document.querySelector('[data-phase="verify"]')!.getAttribute("data-state")).toBe("waiting");
    expect(screen.getByTestId("scan-state").textContent).toContain("Scan in progress");
    expect(await screen.findByRole("link", { name: /Scanning NodeGoat/ })).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Stop scan" }));
    expect(screen.getByText(/Stop this scan\?/)).toBeTruthy();
    expect(screen.getByTestId("scan-state").textContent).toContain("Scan in progress"); // nothing stopped yet
    fireEvent.click(screen.getByRole("button", { name: "Yes, stop it" }));
    await waitFor(() => expect(screen.getByTestId("scan-state").textContent).toContain("Stopped"));
    expect(screen.queryByRole("button", { name: "Stop scan" })).toBeNull();
  });

  it("while a scan runs: the top bar says so, Start is disabled with the reason, and other runs still open", async () => {
    await open("#/", ["scanning"]);
    const pill = await screen.findByRole("link", { name: /Scanning NodeGoat/ });
    expect(pill.getAttribute("href")).toBe("#/r/ui-20261230T120000Z/scan");
    expect(within(screen.getByRole("banner")).queryByRole("link", { name: "Scan a repo" })).toBeNull();
    await check("~/code/NodeGoat");
    const start = (await screen.findByRole("button", { name: "Start scan" })) as HTMLButtonElement;
    expect(start.disabled).toBe(true);
    expect(screen.getByText(/A scan is already running/)).toBeTruthy();
    cleanup();
    await open(`#/r/${APISERVER}/findings`, ["scanning"]);
    expect((await screen.findByLabelText("Findings by verdict")).textContent).toContain("5 confirmed");
  });

  it("offers the findings when a scan has finished, and shows an overlay failure as a warning", async () => {
    await open(`#/r/${NODEGOAT}/scan`);
    await waitFor(() => expect(screen.getByTestId("scan-state").textContent).toContain("Scan finished"));
    expect(screen.getAllByRole("link", { name: "See findings" })[0].getAttribute("href")).toBe(`#/r/${NODEGOAT}/findings`);
    expect(document.querySelector('[data-phase="build"]')!.getAttribute("data-state")).toBe("done");
    const warning = screen.getByText(/The scan itself did not fail/).closest(".notice")!;
    expect(warning.textContent).toContain("this scan's overlay is not usable");
  });
});

describe("settings and the model badge", () => {
  it("shows a local model by name, with its path", async () => {
    await open("#/settings");
    expect(await screen.findByRole("link", { name: /Local: qwen3\.5-4b-4bit-local/ })).toBeTruthy();
    expect(await screen.findByText("~/.cache/orion/models/qwen3.5-4b-4bit-local")).toBeTruthy();
    expect(screen.getByTestId("where").textContent).toContain("Code from the repo is not sent anywhere");
  });

  it("shows a remote model in the warning colour and says where code is sent", async () => {
    await open("#/settings", ["remote-model"]);
    const badge = await screen.findByRole("link", { name: /Remote: gpt-oss-120b/ });
    expect(badge.className).toContain("remote");
    await waitFor(() => expect(screen.getByTestId("where").textContent).toContain("Code from the repo is sent to llm.example.internal"));
  });

  it("names the variables that change the model and has no input for a key", async () => {
    await open("#/settings");
    for (const name of ["ORION_LLM_PATH", "ORION_LLM_BASE_URL", "ORION_LLM_MODEL", "ORION_LLM_API_KEY"]) {
      expect(await screen.findByText(name)).toBeTruthy();
    }
    expect(within(screen.getByRole("main")).queryAllByRole("textbox")).toHaveLength(0);
    expect(document.querySelectorAll("main input, main textarea, main select")).toHaveLength(0);
  });

  it("reads the older model shape without breaking", async () => {
    await open("#/settings", ["old-model"]);
    expect(await screen.findByRole("link", { name: /Model: not reported/ })).toBeTruthy();
    expect(await screen.findByText("Not reported by this server")).toBeTruthy();
    expect(screen.getByRole("heading", { name: "What Orion needs" })).toBeTruthy();
  });

  it("never invents a model name", () => {
    expect(modelLabel(null)).toBe("Model: not reported");
    expect(modelLabel({ loaded: false })).toBe("Model: not reported");
    expect(modelLabel({ loaded: true, name: "m", remote: true })).toBe("Remote: m");
  });
});

describe("the frame", () => {
  it("has a labelled sidebar and a not-found screen", async () => {
    await open("#/nope");
    const nav = screen.getByRole("navigation", { name: "Sections" });
    expect(within(nav).getAllByRole("listitem").map((li) => li.textContent!.replace(/ \(.*\)/, ""))).toEqual(["Findings", "Ask", "Graph", "Review", "Settings", "All runs"]);
    expect(screen.getByText("There is no screen at this address.")).toBeTruthy();
  });

  it("says so when a run does not exist", async () => {
    await open("#/r/gone/findings");
    expect(await screen.findByText("This run could not be opened.")).toBeTruthy();
  });
});
