import { lazy, Suspense, useEffect, useState } from "react";
import { Breadcrumb } from "../components/Breadcrumb";
import { Chip } from "../components/Chip";
import { PathSteps } from "../components/PathSteps";
import { Problem } from "../components/Problem";
import { ZoomCard } from "../components/ZoomCard";
import { api } from "../lib/api";
import { count, entryPointsLine, location, routesLine } from "../lib/format";
import { go } from "../lib/router";
import type { FlowDetail, FlowRow, RunDetail } from "../lib/types";
import { useLoad } from "../lib/useLoad";

const FlowGraph = lazy(() => import("../components/FlowGraph").then((m) => ({ default: m.FlowGraph })));

function under(path: string, file: string | null | undefined): boolean {
  if (!path) return true;
  return Boolean(file) && (file === path || file!.startsWith(`${path}/`) || file!.endsWith(`/${path}`) || file!.includes(`/${path}/`));
}

function guardLine(flow: FlowDetail): string {
  const guarded = flow.guarded === "true" ? "Guarded" : flow.guarded === "false" ? "No guard on the way in" : "Guards unknown";
  const by = flow.guards.length ? ` by ${flow.guards.join(", ")}` : "";
  const clean = flow.sanitized === true ? "passes a sanitizer" : flow.sanitized === false ? "no sanitizer on the path" : "sanitizer not recorded";
  return `${guarded}${flow.guarded === "true" ? by : ""}, ${clean}`;
}

function entryLine(flow: FlowDetail): string | null {
  if (!flow.entry.length) return null;
  const names = flow.entry.map((e) => (e.kind === "route" ? `${e.http_method ?? ""} ${e.route ?? ""}`.trim() || "a route" : (e.function ?? "an entry point")));
  return `Reached from ${names.join(", ")}`;
}

function FlowPanel({ run, flowId }: { run: string; flowId: string }) {
  const flow = useLoad(() => api.flow(run, flowId), [run, flowId]);
  const f = flow.data;
  return (
    <div className="card" aria-label={`Flow ${flowId}`}>
      <div className="toolbar">
        <h3>Flow {flowId}</h3>
        {f && <span className="tag">{f.category ?? "category not recorded"}</span>}
      </div>
      {flow.loading && !f && <p className="loading" style={{ padding: "16px 24px" }}>Loading the flow</p>}
      {flow.error && (
        <div style={{ padding: 16 }}>
          <Problem error={flow.error} what="This flow could not be shown." onRetry={flow.reload} />
        </div>
      )}
      {f && (
        <>
          {f.warning && (
            <div className="notice warn" role="status" style={{ margin: "0 16px 8px" }}>
              <span className="wrap">{f.warning}</span>
            </div>
          )}
          <p style={{ padding: "0 20px 12px" }} className="wrap muted">
            {entryLine(f) && <>{entryLine(f)}. </>}
            {guardLine(f)}
          </p>
          <Suspense fallback={<p className="loading" style={{ padding: "16px 24px" }}>Loading the drawing</p>}>
            <FlowGraph steps={f.steps} />
          </Suspense>
          <details className="more" style={{ padding: "4px 20px 12px" }}>
            <summary>The same path in words</summary>
            <PathSteps steps={f.steps} />
          </details>
        </>
      )}
    </div>
  );
}

function FlowPick({ row, picked, onPick }: { row: FlowRow; picked: boolean; onPick: () => void }) {
  const from = location(row.source ?? {});
  const to = location(row.sink ?? {});
  return (
    <li>
      <button type="button" className="flow-pick" aria-pressed={picked} onClick={onPick}>
        <span className="id">F{row.rank}</span>
        <span className="ends">
          {from ? <Chip text={from} /> : <span className="muted">source not recorded</span>}
          <span className="muted">to</span>
          {to ? <Chip text={to} /> : <span className="muted">sink not recorded</span>}
        </span>
        {row.sink_category && <span className="tag">{row.sink_category}</span>}
      </button>
    </li>
  );
}

/** Zoom levels as plain cards: the repo, then a folder, then a file. Picking a flow draws its path. */
export function Graph({ run, detail, path = "", flow }: { run: string; detail: RunDetail | null; path?: string; flow?: string }) {
  const overview = useLoad(() => api.overview(run, path), [run, path]);
  const flows = useLoad(() => api.flows(run, 100, 0), [run]);
  const o = overview.data;
  const open = (p: string) => go({ name: "graph", run, path: p || undefined });
  const pick = (id: string | undefined) => go({ name: "graph", run, path: path || undefined, flow: id });

  const here = o ? (flows.data?.flows ?? []).filter((r) => under(o.path, r.source?.file) || under(o.path, r.sink?.file)) : [];
  const routes = o ? routesLine(o.counts) : null;
  // A folder can have dozens of flows: the first few are listed, the picked one always among them.
  const [allFlows, setAllFlows] = useState(false);
  useEffect(() => setAllFlows(false), [run, path]);
  const FEW = 6;
  const listed = allFlows ? here : here.filter((r, i) => i < FEW || flow === `F${r.rank}`);

  return (
    <>
      <div className="page-head">
        <h1>Graph</h1>
      </div>
      <Breadcrumb root={detail?.name ?? "repo"} path={o?.path ?? path} onGo={open} />
      {overview.loading && !o && <p className="loading">Loading this level</p>}
      {overview.error && <Problem error={overview.error} what="The graph could not be read for this run." onRetry={overview.reload} />}
      {o && (
        <>
          {o.warning && (
            <div className="notice warn" role="status" style={{ marginBottom: 16 }}>
              <span>{o.warning}</span>
            </div>
          )}
          <div className="card counts" aria-label="Summary of this level">
            <span className="count">
              <b>{count(o.counts.n_functions)}</b> functions
            </span>
            <span className="count">{entryPointsLine(o.counts)}</span>
            {routes && <span className="count">{routes}</span>}
            <span className="count">
              <b>{count(o.counts.n_sinks)}</b> sinks
            </span>
            <span className="count">
              <b>{count(o.counts.n_flows)}</b> flows
            </span>
            <span className="count">
              <b>{count(o.findings)}</b> {o.findings === 1 ? "finding" : "findings"}
            </span>
          </div>
          {o.kind !== "file" && o.children.length === 0 && <p className="muted">Nothing is recorded inside this folder.</p>}
          {o.children.length > 0 && (
            <ul className="zoom-grid" aria-label="Inside this level">
              {o.children.map((c) => (
                <ZoomCard key={`${c.kind}:${c.path}`} child={c} onOpen={open} />
              ))}
            </ul>
          )}
          {o.truncated && <p className="help">Only the first {o.children.length} are shown. Step into a folder to see the rest.</p>}

          <section className="section">
            <h2>Flows</h2>
            {flows.loading && !flows.data && <p className="loading">Loading flows</p>}
            {flows.error && <Problem error={flows.error} what="The flows could not be listed." onRetry={flows.reload} />}
            {flows.data && here.length === 0 && (
              <p className="muted">
                {flows.data.flows.length === 0 ? "This scan has no flows." : "None of the top-ranked flows starts or ends here."}
              </p>
            )}
            {here.length > 0 && (
              <>
                <ul className="card rows" aria-label="Flows">
                  {listed.map((r) => (
                    <FlowPick key={r.rank} row={r} picked={flow === `F${r.rank}`} onPick={() => pick(flow === `F${r.rank}` ? undefined : `F${r.rank}`)} />
                  ))}
                </ul>
                {listed.length < here.length && (
                  <p style={{ marginTop: 8 }}>
                    <button type="button" className="btn quiet small" onClick={() => setAllFlows(true)}>
                      Show all {here.length}
                    </button>
                  </p>
                )}
                <p className="help">
                  {here.length} of the {flows.data!.flows.length} top-ranked flows
                  {typeof flows.data!.total === "number" ? ` (${flows.data!.total.toLocaleString("en-US")} in the scan)` : ""}.
                </p>
              </>
            )}
            {flow && (
              <div style={{ marginTop: 16 }}>
                <FlowPanel run={run} flowId={flow} />
              </div>
            )}
          </section>
        </>
      )}
    </>
  );
}
