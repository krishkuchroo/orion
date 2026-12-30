import { Chip } from "../components/Chip";
import { Problem } from "../components/Problem";
import { VerdictBadge } from "../components/VerdictBadge";
import { api } from "../lib/api";
import { firstSentence, location, plural, VERDICT_LABEL, VERDICT_ORDER } from "../lib/format";
import { build } from "../lib/router";
import type { Finding, RunDetail } from "../lib/types";
import { useLoad } from "../lib/useLoad";

function Row({ run, f }: { run: string; f: Finding }) {
  const at = location(f) ?? location(f.locations[0] ?? {});
  const why = firstSentence(f.reason);
  return (
    <li>
      <a className="row" href={build({ name: "finding", run, n: f.n })}>
        <span>
          <VerdictBadge decision={f.decision} />
        </span>
        <span style={{ minWidth: 0 }}>
          <span className="row-title clamp-2" title={f.title}>
            {f.title}
          </span>
          <span className="row-meta">{at ? <Chip text={at} /> : <span className="muted small">Location not recorded</span>}</span>
          {why && (
            <span className="row-why clamp-1" title={why}>
              {why}
            </span>
          )}
        </span>
      </a>
    </li>
  );
}

/** The home of a run: counts by verdict, then the findings in the server's order. */
export function Findings({ run, detail }: { run: string; detail: RunDetail | null }) {
  const list = useLoad(() => api.findings(run), [run]);
  const data = list.data;
  const total = data?.findings.length ?? 0;
  const running = detail?.status === "running";

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Findings</h1>
          <p className="lede">What the scan reported, in the order it ranked them.</p>
        </div>
        {total > 0 && (
          <a className="btn" href={build({ name: "ask", run })}>
            Ask about this repo
          </a>
        )}
      </div>
      {list.loading && !data && <p className="loading">Loading findings</p>}
      {list.error && <Problem error={list.error} what="The findings could not be loaded." onRetry={list.reload} />}
      {data && !data.has_verdicts && (
        <div className="card empty">
          <p>{running ? "This scan is still running. Findings appear when it finishes." : "This run did not record any verdicts."}</p>
          <div className="actions">
            <a className="btn" href={build({ name: "scan", run })}>
              {running ? "Follow the scan" : "See what the scan did"}
            </a>
          </div>
        </div>
      )}
      {data && data.has_verdicts && total === 0 && (
        <div className="card empty">
          <p>No findings in this run.</p>
          <div className="actions">
            <a className="btn" href={build({ name: "ask", run })}>
              Ask about this repo
            </a>
            <a className="btn" href={build({ name: "graph", run })}>
              Look at the graph
            </a>
          </div>
        </div>
      )}
      {data && total > 0 && (
        <>
          <div className="card counts" aria-label="Findings by verdict">
            <span className="count">
              <b>{total}</b> {total === 1 ? "finding" : "findings"}
            </span>
            {VERDICT_ORDER.map((d) => {
              const n = data.counts[d] ?? 0;
              return (
                <span key={d} className={`count ${n > 0 ? d : ""}`} title={plural(n, VERDICT_LABEL[d].toLowerCase(), VERDICT_LABEL[d].toLowerCase())}>
                  <b>{n}</b> {VERDICT_LABEL[d].toLowerCase()}
                </span>
              );
            })}
          </div>
          <ol className="card rows" aria-label="Findings">
            {data.findings.map((f) => (
              <Row key={f.n} run={run} f={f} />
            ))}
          </ol>
        </>
      )}
    </>
  );
}
