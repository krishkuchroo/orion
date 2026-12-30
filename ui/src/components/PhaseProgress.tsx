import { duration } from "../lib/format";
import { PHASE_LABEL, phaseSeconds, type ScanState } from "../lib/scan";

const STATE: Record<string, string> = { waiting: "Waiting", running: "Running", done: "Done", failed: "Failed" };

/** The four phases of a scan, each with its state, its latest line, and a duration only when one was measured. */
export function PhaseProgress({ scan }: { scan: ScanState }) {
  return (
    <ol className="card phases" aria-label="Scan phases">
      {scan.phases.map((p) => {
        const took = duration(phaseSeconds(p));
        return (
          <li key={p.name} data-phase={p.name} data-state={p.state}>
            <span className={`dot ${p.state}`} aria-hidden="true" />
            <span className="phase-name">{PHASE_LABEL[p.name]}</span>
            <span className="clip muted" title={p.error ?? p.detail ?? undefined}>
              {p.error ?? p.detail ?? ""}
            </span>
            <span className="phase-state">
              {STATE[p.state]}
              {took ? ` · ${took}` : ""}
            </span>
          </li>
        );
      })}
    </ol>
  );
}
