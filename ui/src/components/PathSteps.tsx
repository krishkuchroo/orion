import { location, shortFunction } from "../lib/format";
import { Chip } from "./Chip";

export interface Step {
  role?: string | null;
  file?: string | null;
  line?: number | null;
  code?: string | null;
  function?: string | null;
}

const ROLE: Record<string, string> = { source: "Source", sink: "Sink", sanitizer: "Sanitizer", step: "Step" };

export function roleLabel(role: string | null | undefined): string {
  return role ? (ROLE[role] ?? role) : "Step";
}

/** A data-flow path as numbered steps: role, where, and one line of code. */
export function PathSteps({ steps, onOpen }: { steps: Step[]; onOpen?: (file: string, line: number | null) => void }) {
  return (
    <ol className="card steps">
      {steps.map((s, i) => {
        const at = location(s);
        return (
          <li key={i}>
            <span className="step-no" aria-hidden="true">
              {i + 1}
            </span>
            <div style={{ minWidth: 0 }}>
              <div className="step-top">
                <span className={`role ${s.role ?? "step"}`}>{roleLabel(s.role)}</span>
                {at ? (
                  <Chip text={at} onClick={onOpen && s.file ? () => onOpen(s.file!, s.line ?? null) : undefined} />
                ) : (
                  <span className="muted">location not recorded</span>
                )}
                {s.function && <span className="muted small clip" title={s.function}>in {shortFunction(s.function)}</span>}
              </div>
              {s.code && (
                <code className="step-code" title={s.code}>
                  {s.code}
                </code>
              )}
            </div>
          </li>
        );
      })}
    </ol>
  );
}
