import { useEffect, useState } from "react";
import { FlowCode, lineId, type Mark } from "../components/FlowCode";
import { Icon, VERDICT_ICON } from "../components/Icon";
import { roleLabel } from "../components/PathSteps";
import { Problem } from "../components/Problem";
import { VerdictBadge } from "../components/VerdictBadge";
import { api } from "../lib/api";
import { firstSentence, location, NOT_RECORDED, shortFunction } from "../lib/format";
import { build } from "../lib/router";
import type { Finding } from "../lib/types";
import { useLoad } from "../lib/useLoad";

const WHY: Record<string, string> = {
  CONFIRM: "Why it was confirmed",
  INCONCLUSIVE: "Why it is unclear",
  REJECT: "Why it was ruled out",
  ERROR: "Why the check failed",
};
const ROLES = ["source", "step", "sanitizer", "sink"];

function places(f: Finding): { file: string; line: number | null }[] {
  const out: { file: string; line: number | null }[] = [];
  const add = (file?: string | null, line?: number | null) => {
    if (file && !out.some((p) => p.file === file && p.line === (line ?? null))) out.push({ file, line: line ?? null });
  };
  add(f.file, f.line);
  f.locations.forEach((l) => add(l.file, l.line));
  return out;
}

/** The steps of the recorded path that name a file, numbered as the path numbers them. */
export function marksOf(f: Finding): Mark[] {
  const out: Mark[] = [];
  (f.path ?? []).forEach((s, i) => {
    if (!s.file) return;
    const role = s.role && ROLES.includes(s.role) ? s.role : "step";
    out.push({ n: i + 1, role, file: s.file, line: s.line ?? null, label: roleLabel(s.role), hint: shortFunction(s.function) ? `in ${shortFunction(s.function)}` : null });
  });
  return out;
}

function show(file: string, line: number | null) {
  if (line === null) return;
  const el = document.getElementById(lineId(file, line));
  if (!el) return;
  el.scrollIntoView({ block: "center", behavior: "smooth" });
  el.classList.remove("flash");
  void el.offsetWidth; // restart the highlight if the same step is picked twice
  el.classList.add("flash");
}

export function FindingDetail({ run, n }: { run: string; n: number }) {
  const loaded = useLoad(() => api.finding(run, n), [run, n]);
  const list = useLoad(() => api.findings(run), [run]);
  const f = loaded.data && loaded.data.n === n ? loaded.data : null; // never the previous finding while the next one loads
  const [at, setAt] = useState<{ file: string; line: number | null } | null>(null);
  useEffect(() => setAt(null), [run, n]);

  const all = f ? places(f) : [];
  const path = f ? marksOf(f) : [];
  const place = at ?? all[0] ?? null;
  const marks: Mark[] = path.length ? path : place ? [{ n: 1, role: "place", file: place.file, line: place.line, label: "Reported here" }] : [];
  const where = f ? (location(f) ?? location(all[0] ?? {})) : null;
  const flawed = f?.decision === "CONFIRM" || f?.decision === "INCONCLUSIVE";
  const short = f ? firstSentence(f.reason) : "";
  // What the code note says: the issue as it was reported. The verifier's reasoning stays in its own box.
  const issue = f ? (f.title.length > 220 ? `${f.title.slice(0, 219)}…` : f.title) : null;
  const rest = f?.reason && f.reason.replace(/\s+/g, " ").trim() !== short;

  const order = list.data?.findings.map((x) => x.n) ?? [];
  const i = order.indexOf(n);
  const prev = i > 0 ? order[i - 1] : null;
  const next = i >= 0 && i < order.length - 1 ? order[i + 1] : null;

  return (
    <>
      <a className="back" href={build({ name: "findings", run })}>
        <Icon name="left" size={14} />
        Findings
      </a>
      {loaded.loading && !f && (
        <div className="skeleton" role="status" aria-label="Loading the finding">
          <i />
          <i style={{ height: 320 }} />
        </div>
      )}
      {loaded.error && <Problem error={loaded.error} what="This finding could not be loaded." onRetry={loaded.reload} />}
      {f && (
        <>
          <div className="fhead">
            <span className={`sev ${f.decision}`} aria-hidden="true">
              <Icon name={VERDICT_ICON[f.decision] ?? "unclear"} size={22} />
            </span>
            <div style={{ minWidth: 0 }}>
              <h1 className={f.title.length > 160 ? "clamp-2" : undefined} title={f.title}>
                {f.title}
              </h1>
              <div className="under">
                <VerdictBadge decision={f.decision} />
                <span>
                  Finding {f.n}
                  {order.length ? ` of ${order.length}` : ""}
                </span>
                {where ? <span className="mono wrap">{where}</span> : <span>Location not recorded</span>}
              </div>
            </div>
            <div className="acts">
              {prev !== null && (
                <a className="btn" href={build({ name: "finding", run, n: prev })}>
                  Previous
                </a>
              )}
              {next !== null && (
                <a className="btn" href={build({ name: "finding", run, n: next })}>
                  Next
                </a>
              )}
            </div>
          </div>
          <div className="split">
            <div className="left">
              <section className={`wrongbox${flawed ? "" : " calm"}`}>
                <h2>{WHY[f.decision] ?? "Reason"}</h2>
                <p>{short || "No reason was recorded."}</p>
                {(rest || (f.claim && f.claim !== f.title)) && (
                  <details className="more">
                    <summary>Full reasoning</summary>
                    <div>
                      {f.reason && <p>{f.reason}</p>}
                      {f.claim && f.claim !== f.title && <p className="muted">Reported as: {f.claim}</p>}
                    </div>
                  </details>
                )}
              </section>
              <section className="flowlist">
                <h2>
                  {path.length ? "Data flow" : "Places"}
                  {path.length > 0 && <span>{path.length === 1 ? "1 step" : `${path.length} steps`}</span>}
                </h2>
                {path.length > 0 ? (
                  <ol aria-label="Steps of the path">
                    {path.map((m) => (
                      <li key={m.n}>
                        <button type="button" className="fl-step" onClick={() => show(m.file, m.line)} title="Show this line in the code">
                          <span className={`n ${m.role}`}>{m.n}</span>
                          <span className="role">{m.label}</span>
                          <span className="at">{location(m)}</span>
                        </button>
                      </li>
                    ))}
                  </ol>
                ) : (
                  <>
                    <p className="muted" style={{ marginBottom: all.length ? 8 : 0 }}>
                      No data-flow path was recorded for this finding.
                    </p>
                    {all.length > 0 && (
                      <ol aria-label="Places this finding mentions">
                        {all.map((p, k) => (
                          <li key={location(p)}>
                            <button type="button" className="fl-step" onClick={() => setAt(p)} aria-pressed={place === p || (!at && k === 0)}>
                              <span className="n place">{k + 1}</span>
                              <span className="at" style={{ gridColumn: 2 }}>
                                {location(p)}
                              </span>
                            </button>
                          </li>
                        ))}
                      </ol>
                    )}
                  </>
                )}
              </section>
              <p className="facts">
                <span>
                  Confidence <b>{f.confidence ? f.confidence.toLowerCase() : NOT_RECORDED}</b>
                </span>
                <span>
                  CWE <b>{f.cwe ?? NOT_RECORDED}</b>
                </span>
              </p>
            </div>
            {marks.length > 0 ? (
              <FlowCode run={run} marks={marks} note={flawed ? issue : null} />
            ) : (
              <section className="card pad" aria-label="Code">
                <p className="muted">The location was not recorded for this finding, so there is no code to show.</p>
              </section>
            )}
          </div>
        </>
      )}
    </>
  );
}
