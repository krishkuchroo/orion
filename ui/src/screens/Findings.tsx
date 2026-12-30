import { useEffect, useState } from "react";
import { Icon, VERDICT_ICON } from "../components/Icon";
import { Problem } from "../components/Problem";
import { api } from "../lib/api";
import { location, VERDICT_LABEL, VERDICT_ORDER, verdictLabel } from "../lib/format";
import { build } from "../lib/router";
import type { Finding, RunDetail } from "../lib/types";
import { useLoad } from "../lib/useLoad";

function Row({ run, f }: { run: string; f: Finding }) {
  const at = location(f) ?? location(f.locations[0] ?? {});
  return (
    <li>
      <a className="frow" href={build({ name: "finding", run, n: f.n })}>
        <span className={`sev ${f.decision}`} title={verdictLabel(f.decision)}>
          <Icon name={VERDICT_ICON[f.decision] ?? "unclear"} size={18} />
          <span className="visually-hidden">{verdictLabel(f.decision)}</span>
        </span>
        <span className="title" title={f.title}>
          {f.title}
        </span>
        <span className="where" title={at ?? undefined}>
          <bdi>{at ?? "Location not recorded"}</bdi>
        </span>
        <Icon name="chev" />
      </a>
    </li>
  );
}

/** The home of a run: one tab per verdict, one line per finding, in the server's order. */
export function Findings({ run, detail }: { run: string; detail: RunDetail | null }) {
  const list = useLoad(() => api.findings(run), [run]);
  const data = list.data;
  const all = data?.findings ?? [];
  const running = detail?.status === "running";
  const [picked, setPicked] = useState<string | null>(null);
  useEffect(() => setPicked(null), [run]);

  // Counted from the list itself, so a verdict this screen does not know is still counted under "All".
  const n = (d: string) => all.filter((f) => f.decision === d).length;
  const first = VERDICT_ORDER.find((d) => n(d) > 0);
  const tab = picked ?? (first === "CONFIRM" ? "CONFIRM" : "ALL");
  const shown = tab === "ALL" ? all : all.filter((f) => f.decision === tab);

  return (
    <>
      <div className="page-head">
        <h1>Findings</h1>
      </div>
      {list.loading && !data && (
        <div className="skeleton" role="status" aria-label="Loading findings">
          <i />
          <i />
          <i />
        </div>
      )}
      {list.error && <Problem error={list.error} what="The findings could not be loaded." onRetry={list.reload} />}
      {data && !data.has_verdicts && (
        <div className="card empty">
          <p>{running ? "This scan is still running. Findings appear when it finishes." : "This run did not record any verdicts."}</p>
          <div className="actions">
            <a className="btn primary" href={build({ name: "scan", run })}>
              {running ? "Follow the scan" : "See what the scan did"}
            </a>
          </div>
        </div>
      )}
      {data && data.has_verdicts && all.length === 0 && (
        <div className="card empty">
          <p>No findings in this run.</p>
          <div className="actions">
            <a className="btn" href={build({ name: "graph", run })}>
              Look at the graph
            </a>
          </div>
        </div>
      )}
      {data && all.length > 0 && (
        <>
          <div className="tabs" role="group" aria-label="Findings by verdict">
            {VERDICT_ORDER.map((d) => (
              <button key={d} type="button" className={d} aria-pressed={tab === d} onClick={() => setPicked(d)}>
                {VERDICT_LABEL[d]} <b>{n(d)}</b>
              </button>
            ))}
            <button type="button" aria-pressed={tab === "ALL"} onClick={() => setPicked("ALL")}>
              All <b>{all.length}</b>
            </button>
          </div>
          {shown.length === 0 ? (
            <div className="card empty">
              <p>None with this verdict.</p>
            </div>
          ) : (
            <ol className="card rows" aria-label="Findings">
              {shown.map((f) => (
                <Row key={f.n} run={run} f={f} />
              ))}
            </ol>
          )}
        </>
      )}
    </>
  );
}
