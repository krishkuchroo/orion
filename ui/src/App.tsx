import { useEffect, useState } from "react";
import { AppShell } from "./components/AppShell";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { Problem } from "./components/Problem";
import { ApiError } from "./lib/api";
import { build, parse, runOf, type Route } from "./lib/router";
import { useApp } from "./lib/store";
import { Ask } from "./screens/Ask";
import { Connect } from "./screens/Connect";
import { FindingDetail } from "./screens/FindingDetail";
import { Findings } from "./screens/Findings";
import { Graph } from "./screens/Graph";
import { ReviewDetail } from "./screens/ReviewDetail";
import { Reviews } from "./screens/Reviews";
import { Scan } from "./screens/Scan";
import { Settings } from "./screens/Settings";

const LAST = "orion.lastRun";

function remembered(): string | null {
  try {
    return localStorage.getItem(LAST);
  } catch {
    return null;
  }
}

function Screen({ route }: { route: Route }) {
  const { run, runError } = useApp();
  const id = runOf(route);
  const detail = run && run.id === id ? run : null;
  if (id && runError) {
    return (
      <>
        <Problem error={new ApiError(404, runError)} what="This run could not be opened." />
        <p style={{ marginTop: 16 }}>
          <a className="btn" href={build({ name: "home" })}>
            See all runs
          </a>
        </p>
      </>
    );
  }
  switch (route.name) {
    case "home":
      return <Connect />;
    case "findings":
      return <Findings run={route.run} detail={detail} />;
    case "finding":
      return <FindingDetail run={route.run} n={route.n} />;
    case "ask":
      return <Ask run={route.run} detail={detail} finding={route.finding} />;
    case "graph":
      return <Graph run={route.run} detail={detail} path={route.path} flow={route.flow} />;
    case "scan":
      return <Scan key={route.run} run={route.run} detail={detail} />;
    case "reviews":
      return <Reviews />;
    case "review":
      return <ReviewDetail id={route.id} />;
    case "settings":
      return <Settings />;
    case "notfound":
      return (
        <div className="card empty">
          <p>There is no screen at this address.</p>
          <div className="actions">
            <a className="btn" href={build({ name: "home" })}>
              See all runs
            </a>
          </div>
        </div>
      );
  }
}

export function App() {
  const [route, setRoute] = useState<Route>(() => parse(location.hash));
  const [lastRun, setLastRun] = useState<string | null>(remembered);
  const { runs, active, model, run, loadRuns, loadModel, loadRun } = useApp();
  const id = runOf(route);

  useEffect(() => {
    const onHash = () => {
      setRoute(parse(location.hash));
      window.scrollTo(0, 0);
    };
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  useEffect(() => {
    void loadRuns();
    void loadModel();
    const timer = setInterval(() => void loadRuns(), 5000); // keeps the Scan control honest
    return () => clearInterval(timer);
  }, [loadRuns, loadModel]);

  useEffect(() => {
    if (!id) return;
    void loadRun(id);
    setLastRun(id);
    try {
      localStorage.setItem(LAST, id);
    } catch {
      /* private mode: the sidebar just forgets the run on reload */
    }
  }, [id, loadRun]);

  // A remembered run that no longer exists is forgotten, so the sidebar never links to nothing.
  const known = lastRun && runs && !runs.some((r) => r.id === lastRun) ? null : lastRun;

  return (
    <AppShell route={route} run={run} lastRun={known} runs={runs} active={active} model={model}>
      {/* keyed by screen: moving to another screen clears one that failed, without remounting on every address change */}
      <ErrorBoundary key={`${route.name}:${id ?? ""}:${route.name === "review" ? route.id : ""}`}>
        <Screen route={route} />
      </ErrorBoundary>
    </AppShell>
  );
}
