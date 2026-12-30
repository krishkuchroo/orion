import type { ReactNode } from "react";
import { engineLabel, languageLabel } from "../lib/format";
import { build, runOf, type Route } from "../lib/router";
import type { ActiveScan, ModelState, RunDetail, RunRow } from "../lib/types";
import { AskDock } from "./AskDock";
import { Icon } from "./Icon";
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

function NavLink({ href, label, icon, current, disabled }: { href: string | null; label: string; icon: string; current: boolean; disabled?: string }) {
  if (!href) {
    return (
      <li>
        <a aria-disabled="true" title={disabled}>
          <Icon name={icon} />
          {label}
          <span className="visually-hidden"> ({disabled})</span>
        </a>
      </li>
    );
  }
  return (
    <li>
      <a href={href} aria-current={current ? "page" : undefined}>
        <Icon name={icon} />
        {label}
      </a>
    </li>
  );
}

/** The frame every screen sits in: the sidebar (repo, sections, model) and the Ask box docked at the bottom. */
export function AppShell({ route, run, lastRun, runs, active, model, children }: Props) {
  const runId = runOf(route) ?? lastRun;
  const shown = run && run.id === runId ? run : (runs?.find((r) => r.id === runId) ?? null);
  const need = "Open a run first";
  const scanningName = active ? (runs?.find((r) => r.id === active.run_id)?.name ?? "a repo") : null;
  const meta = shown ? [languageLabel(shown.language), engineLabel(shown.engine)].filter(Boolean).join(", ") : "";
  const at = route.name;
  const wide = at === "finding";

  return (
    <div className="app">
      <nav className="side" aria-label="Sections">
        <a className="brand" href={build({ name: "home" })}>
          <span className="mark" aria-hidden="true">
            O
          </span>
          Orion
        </a>
        <a className="repo" href={build({ name: "home" })} title={shown ? `${shown.repo ?? shown.name}. See all runs` : "See all runs"}>
          {shown ? (
            <>
              <span className="repo-name">{shown.name}</span>
              <span className="repo-meta">{meta}</span>
            </>
          ) : (
            <span className="repo-name muted">No run open</span>
          )}
        </a>
        <div>
          <ul className="nav">
            <NavLink href={runId ? build({ name: "findings", run: runId }) : null} label="Findings" icon="list" current={at === "findings" || at === "finding"} disabled={need} />
            <NavLink href={runId ? build({ name: "ask", run: runId }) : null} label="Ask" icon="ask" current={at === "ask"} disabled={need} />
            <NavLink href={runId ? build({ name: "graph", run: runId }) : null} label="Graph" icon="graph" current={at === "graph"} disabled={need} />
            <NavLink href={build({ name: "reviews" })} label="Review" icon="review" current={at === "reviews" || at === "review"} />
            <NavLink href={build({ name: "settings" })} label="Settings" icon="gear" current={at === "settings"} />
          </ul>
          <div className="nav-sep" />
          <ul className="nav">
            <NavLink href={build({ name: "home" })} label="All runs" icon="runs" current={at === "home" || at === "scan"} />
          </ul>
        </div>
        <div className="side-bot">
          <ModelBadge model={model} />
          {active ? (
            <a className="scan-pill" href={build({ name: "scan", run: active.run_id })} title="A scan is running. Open it">
              <span className="dot running" />
              <span className="clip">Scanning {scanningName}</span>
            </a>
          ) : (
            <a className="btn" href={build({ name: "home" })}>
              <Icon name="plus" />
              Scan a repo
            </a>
          )}
        </div>
      </nav>
      <div className="col">
        <main className="main">
          <div className={`page${wide ? " wide" : ""}`}>{children}</div>
        </main>
        {at !== "ask" && <AskDock run={runId} runName={shown?.name ?? null} finding={route.name === "finding" ? route.n : undefined} />}
      </div>
    </div>
  );
}
