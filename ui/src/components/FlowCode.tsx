import { useEffect, useState, type CSSProperties } from "react";
import { api } from "../lib/api";
import type { Highlighted } from "../lib/highlight";
import type { CodeWindow as Win } from "../lib/types";
import { useLoad } from "../lib/useLoad";
import { Problem } from "./Problem";

/** One marked place in the code: a numbered step of the path, or the place a finding points at. */
export interface Mark {
  n: number;
  role: string; // source | step | sanitizer | sink | place
  file: string;
  line: number | null;
  label: string; // "Source", "Sink", ...
  hint?: string | null; // a few words beside the label, e.g. the function it is in
}

interface Segment {
  file: string;
  start: number;
  lines: string[];
  language: string | null;
  total: number | null;
}

/** Windows of the same file that touch or overlap become one, so a line is never shown twice. */
export function mergeWindows(wins: { file: string; win: Win }[]): Segment[] {
  const files: string[] = [];
  for (const w of wins) if (!files.includes(w.file)) files.push(w.file);
  const out: Segment[] = [];
  for (const file of files) {
    const mine = wins.filter((w) => w.file === file).map((w) => w.win).sort((a, b) => a.start - b.start);
    let cur: Segment | null = null;
    for (const w of mine) {
      if (cur && w.start <= cur.start + cur.lines.length) {
        const have = cur.start + cur.lines.length;
        cur.lines = cur.lines.concat(w.lines.slice(Math.max(0, have - w.start)));
      } else {
        cur = { file, start: w.start, lines: [...w.lines], language: w.language ?? null, total: w.total_lines ?? null };
        out.push(cur);
      }
    }
  }
  return out;
}

export const lineId = (file: string, line: number) => `code-${file.replace(/[^\w]+/g, "-")}-${line}`;

function Lines({ seg, marks, note }: { seg: Segment; marks: Mark[]; note?: string | null }) {
  const [colours, setColours] = useState<Highlighted | null>(null);
  useEffect(() => {
    let live = true;
    setColours(null);
    import("../lib/highlight")
      .then((m) => m.highlight(seg.lines, seg.language))
      .then((out) => live && setColours(out))
      .catch(() => undefined); // plain text is a fine fallback
    return () => {
      live = false;
    };
  }, [seg]);
  const last = marks[marks.length - 1];
  return (
    <>
      {seg.lines.map((text, i) => {
        const no = seg.start + i;
        const here = marks.filter((m) => m.file === seg.file && m.line === no);
        const m = here[here.length - 1];
        const tokens = colours?.[i];
        return (
          <div key={no}>
            {here.map((h) => (
              <div key={h.n} className={`note ${h.role}`}>
                {h.label}
                {h.hint && <span>{h.hint}</span>}
              </div>
            ))}
            <div id={lineId(seg.file, no)} className={`ln${m ? ` ${m.role}` : ""}`} data-line={no} aria-current={m ? "true" : undefined}>
              {m && <span className={`n ${m.role} mk`}>{m.n}</span>}
              <span className="no">{no}</span>
              <span className="src">{tokens ? tokens.map((t, k) => <span key={k} className="tok" style={t.style as CSSProperties}>{t.content}</span>) : text}</span>
            </div>
            {note && m && m === last && (
              <div className="note gap">
                <span className="n gap mk" aria-hidden="true">
                  !
                </span>
                <div>
                  The issue <span>{note}</span>
                </div>
              </div>
            )}
          </div>
        );
      })}
    </>
  );
}

/**
 * The code a finding is about, with every step of its path marked: coloured line, the step's number,
 * and a short label above it. `note` (the issue, as reported) is put under the last marked line.
 */
export function FlowCode({ run, marks, note }: { run: string; marks: Mark[]; note?: string | null }) {
  const key = marks.map((m) => `${m.file}:${m.line}`).join("|");
  const loaded = useLoad(
    () => Promise.all(marks.map((m, i) => api.code(run, m.file, m.line, i === marks.length - 1 ? 6 : 3).then((win) => ({ file: m.file, win })))),
    [run, key],
  );
  const segs = loaded.data ? mergeWindows(loaded.data) : [];
  const roles = [...new Set(marks.map((m) => m.role))];
  const LEGEND: Record<string, string> = { source: "Source", step: "Step on the way", sanitizer: "Sanitizer", sink: "Sink", place: "Reported line" };

  return (
    <section className="codepane" aria-label="Code">
      <div className="cf">
        <span className="name" title={marks[0]?.file}>
          {marks[0]?.file}
        </span>
        {segs[0]?.total != null && <span className="r">{segs[0].total} lines</span>}
      </div>
      {marks.length > 1 && (
        <div className="legend" aria-label="Legend">
          {roles.map((r) => (
            <span key={r}>
              <i className={r} />
              {LEGEND[r] ?? r}
            </span>
          ))}
          {note && (
            <span>
              <i className="gap" />
              The issue
            </span>
          )}
        </div>
      )}
      {loaded.loading && !loaded.data && <p className="loading" style={{ padding: "16px 18px" }}>Loading the code</p>}
      {loaded.error && (
        <div style={{ padding: 16 }}>
          <Problem error={loaded.error} what="The code could not be shown." onRetry={loaded.reload} />
        </div>
      )}
      {segs.length > 0 && (
        <div className="cb" tabIndex={0}>
          <div>
            {segs.map((seg, i) => {
              const prev = segs[i - 1];
              const sameFile = prev && prev.file === seg.file;
              const hidden = sameFile ? seg.start - (prev.start + prev.lines.length) : 0;
              return (
                <div key={`${seg.file}:${seg.start}`}>
                  {i > 0 && !sameFile && <div className="fileh">{seg.file}</div>}
                  {hidden > 0 && (
                    <div className="gapl">
                      {hidden} {hidden === 1 ? "line" : "lines"} not shown
                    </div>
                  )}
                  <Lines seg={seg} marks={marks} note={note} />
                </div>
              );
            })}
          </div>
        </div>
      )}
    </section>
  );
}
