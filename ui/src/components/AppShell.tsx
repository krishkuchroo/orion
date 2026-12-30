import type { ReactNode } from "react";
import { engineLabel, languageLabel, when } from "../lib/format";
import { build, runOf, type Route } from "../lib/router";
import type { ActiveScan, ModelState, RunDetail, RunRow } from "../lib/types";
import { ModelBadge } from "./ModelBadge";

interface Props {
  route: Route;
  run: RunDetail | null;
  lastRun: string | null;
  runs: RunRow[] | null;
  active: ActiveScan | null;
  model: ModelState | null;
  children: ReactNode;
}

function NavLink({ href, label, current, disabled }: { href: string | null; label: string; current: boolean; disabled?: string }) {
  if (!href) {
    return (
      <li>
        <a aria-disabled="true">
          {label}
          <span className="visually-hidden"> ({disabled})</span>
        </a>
      </li>
    );
  }
  return (
    <li>
      <a href={href} aria-current={current ? "page" : undefined}>
        {label}
      </a>
    </li>
  );
}

/** The frame every screen sits in: top bar (repo, model, scan) and the labelled sidebar. */
export function AppShell({ route, run, lastRun, runs, active, model, children }: Props) {
  const runId = runOf(route) ?? lastRun;
  const shown = run && run.id === runId ? run : (runs?.find((r) => r.id === runId) ?? null);
  const need = "Open a run first";
  const scanningName = active ? (runs?.find((r) => r.id === active.run_id)?.name ?? "a repo") : null;
  const meta = shown ? [languageLabel(shown.language), engineLabel(shown.engine), when(shown.finished ?? shown.started)].filter(Boolean).join(" · ") : "";
  const at = route.name;

  return (
    <div className="app">
      <header className="topbar">
        <a className="brand" href={build({ name: "home" })}>
          Orion
        </a>
        <div className="repo">
          {shown ? (
            <>
              <span className="repo-name" title={shown.repo ?? shown.name}>
                {shown.name}
              </span>
              <span className="repo-meta">{meta}</span>
            </>
          ) : (
            <span className="repo-name muted">No run open</span>
          )}
        </div>
        <div className="topbar-right">
          <ModelBadge model={model} />
          {active ? (
            <a className="scan-pill" href={build({ name: "scan", run: active.run_id })} title="A scan is running. Open it">
              <span className="dot running" />
              Scanning {scanningName}
            </a>
          ) : (
            <a className="btn primary" href={build({ name: "home" })}>
              Scan a repo
            </a>
          )}
        </div>
      </header>
      <nav className="sidebar" aria-label="Sections">
        <div className="sidebar-inner">
          <ul className="nav">
            <NavLink href={runId ? build({ name: "findings", run: runId }) : null} label="Findings" current={at === "findings" || at === "finding"} disabled={need} />
            <NavLink href={runId ? build({ name: "ask", run: runId }) : null} label="Ask" current={at === "ask"} disabled={need} />
            <NavLink href={runId ? build({ name: "graph", run: runId }) : null} label="Graph" current={at === "graph"} disabled={need} />
            <NavLink href={build({ name: "reviews" })} label="Review" current={at === "reviews" || at === "review"} />
            <NavLink href={build({ name: "settings" })} label="Settings" current={at === "settings"} />
          </ul>
          <div className="nav-sep" />
          <ul className="nav">
            <NavLink href={build({ name: "home" })} label="All runs" current={at === "home" || at === "scan"} />
          </ul>
        </div>
      </nav>
      <main className="main">
        <div className="page">{children}</div>
      </main>
    </div>
  );
}
