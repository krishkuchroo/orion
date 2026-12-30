import { useEffect, useState } from "react";
import { Chip } from "../components/Chip";
import { CodeWindow } from "../components/CodeWindow";
import { PathSteps } from "../components/PathSteps";
import { Problem } from "../components/Problem";
import { VerdictBadge } from "../components/VerdictBadge";
import { api } from "../lib/api";
import { location, NOT_RECORDED } from "../lib/format";
import { build } from "../lib/router";
import type { Finding } from "../lib/types";
import { useLoad } from "../lib/useLoad";

const WHY: Record<string, string> = {
  CONFIRM: "Why it was confirmed",
  INCONCLUSIVE: "Why it is unclear",
  REJECT: "Why it was rejected",
  ERROR: "Why the check failed",
};

function Prose({ title, text }: { title: string; text: string }) {
  const [open, setOpen] = useState(false);
  const long = text.length > 420;
  return (
    <section className="card pad">
      <h2>{title}</h2>
      <p className={`prose${long && !open ? " clipped" : ""}`} style={{ marginTop: 8 }}>
        {text}
      </p>
      {long && (
        <p style={{ marginTop: 8 }}>
          <button className="btn quiet small" onClick={() => setOpen(!open)} aria-expanded={open}>
            {open ? "Show less" : "Show all of it"}
          </button>
        </p>
      )}
    </section>
  );
}

function places(f: Finding): { file: string; line: number | null }[] {
  const out: { file: string; line: number | null }[] = [];
  const add = (file?: string | null, line?: number | null) => {
    if (file && !out.some((p) => p.file === file && p.line === (line ?? null))) out.push({ file, line: line ?? null });
  };
  add(f.file, f.line);
  f.locations.forEach((l) => add(l.file, l.line));
  return out;
}

export function FindingDetail({ run, n }: { run: string; n: number }) {
  const loaded = useLoad(() => api.finding(run, n), [run, n]);
  const f = loaded.data;
  const [at, setAt] = useState<{ file: string; line: number | null } | null>(null);
  useEffect(() => setAt(null), [run, n]);

  const all = f ? places(f) : [];
  const shown = at ?? all[0] ?? null;
  const where = f ? (location(f) ?? location(all[0] ?? {})) : null;
  const path = f?.path?.length ? f.path : null;

  return (
    <>
      <a className="back" href={build({ name: "findings", run })}>
        &larr; All findings
      </a>
      {loaded.loading && !f && <p className="loading">Loading the finding</p>}
      {loaded.error && <Problem error={loaded.error} what="This finding could not be loaded." onRetry={loaded.reload} />}
      {f && (
        <>
          <div className="finding-head">
            <h1 className={f.title.length > 160 ? "clamp-2" : undefined} title={f.title}>
              {f.title}
            </h1>
            <a className="btn primary" href={build({ name: "ask", run, finding: f.n })}>
              Ask about this
            </a>
          </div>
          <div className="finding-meta">
            <VerdictBadge decision={f.decision} />
            {where ? <Chip text={where} /> : <span className="muted">Location not recorded</span>}
            <span className="muted">
              Finding {f.n} &middot; confidence: {f.confidence ? f.confidence.toLowerCase() : NOT_RECORDED} &middot; {f.cwe ?? `CWE ${NOT_RECORDED}`}
            </span>
          </div>
          <div className="two-col">
            <div className="stack">
              {f.reason ? <Prose title={WHY[f.decision] ?? "Reason"} text={f.reason} /> : <section className="card pad"><h2>{WHY[f.decision] ?? "Reason"}</h2><p className="muted" style={{ marginTop: 8 }}>No reason was recorded.</p></section>}
              {f.claim && f.claim !== f.title && <Prose title="What was reported" text={f.claim} />}
              <section>
                <h2 style={{ marginBottom: 12 }}>Path</h2>
                {path ? (
                  <PathSteps steps={path} onOpen={(file, line) => setAt({ file, line })} />
                ) : (
                  <div className="card pad">
                    <p className="muted">No data-flow path was recorded for this finding.</p>
                    {all.length > 0 && (
                      <>
                        <p style={{ marginTop: 12 }}>Places it mentions:</p>
                        <ul className="row-meta" style={{ marginTop: 8 }}>
                          {all.map((p) => {
                            const text = location(p)!;
                            return (
                              <li key={text} style={{ minWidth: 0, maxWidth: "100%" }}>
                                <Chip text={text} onClick={() => setAt(p)} />
                              </li>
                            );
                          })}
                        </ul>
                      </>
                    )}
                  </div>
                )}
              </section>
            </div>
            {shown ? (
              <CodeWindow run={run} file={shown.file} line={shown.line} />
            ) : (
              <section className="card pad" aria-label="Code">
                <h2>Code</h2>
                <p className="muted" style={{ marginTop: 8 }}>
                  The location was not recorded for this finding, so there is no code to show.
                </p>
              </section>
            )}
          </div>
        </>
      )}
    </>
  );
}
