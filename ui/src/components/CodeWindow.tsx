import { useEffect, useState, type CSSProperties } from "react";
import { api } from "../lib/api";
import type { Highlighted } from "../lib/highlight";
import { useLoad } from "../lib/useLoad";
import { Problem } from "./Problem";

/** A window of source around one line, with that line marked. Highlighting arrives after the text. */
export function CodeWindow({ run, file, line, context = 12 }: { run: string; file: string; line: number | null; context?: number }) {
  const code = useLoad(() => api.code(run, file, line, context), [run, file, line, context]);
  const [colours, setColours] = useState<Highlighted | null>(null);
  const win = code.data;

  useEffect(() => {
    setColours(null);
    if (!win) return;
    let live = true;
    import("../lib/highlight")
      .then((m) => m.highlight(win.lines, win.language))
      .then((out) => live && setColours(out))
      .catch(() => undefined); // plain text is a fine fallback
    return () => {
      live = false;
    };
  }, [win]);

  return (
    <section className="card code" aria-label={`Code: ${file}`}>
      <div className="code-head">
        <span className="chip" title={file}>
          {file}
        </span>
        {win && (
          <span className="muted small" style={{ whiteSpace: "nowrap" }}>
            lines {win.start} to {win.end} of {win.total_lines}
          </span>
        )}
      </div>
      {code.loading && <p className="loading" style={{ padding: "16px 24px" }}>Loading the code</p>}
      {code.error && (
        <div style={{ padding: 16 }}>
          <Problem error={code.error} what="The code could not be shown." />
        </div>
      )}
      {win && (
        <div className="code-body" tabIndex={0}>
          {win.lines.map((text, i) => {
            const no = win.start + i;
            const marked = line !== null && no === line;
            const tokens = colours?.[i];
            return (
              <div key={no} className={`code-line${marked ? " marked" : ""}`} data-line={no} aria-current={marked ? "true" : undefined}>
                <span className="no">{no}</span>
                <span className="src">
                  {tokens ? tokens.map((t, k) => <span key={k} className="tok" style={t.style as CSSProperties}>{t.content}</span>) : text}
                </span>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}
