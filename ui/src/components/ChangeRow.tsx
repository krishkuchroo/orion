import { location } from "../lib/format";
import type { Change } from "../lib/types";
import { Chip } from "./Chip";

export const KIND_LABEL: Record<string, string> = {
  unguarded_entry_point: "Entry point without a guard",
  removed_guard: "Guard removed",
  removed_sanitizer: "Sanitizer removed",
  new_flow: "New data flow to a sink",
  new_entry_point: "New entry point",
  new_sink: "New sink",
};

export const kindLabel = (kind: string) => KIND_LABEL[kind] ?? kind.replace(/_/g, " ");

const SEVERITY: Record<string, string> = { high: "High", medium: "Medium", low: "Low" };
export const SEVERITY_ORDER = ["high", "medium", "low"];

export function ChangeRow({ change, hadModel }: { change: Change; hadModel: boolean }) {
  const at = location(change);
  return (
    <li>
      <div className="row">
        <span>
          <span className={`tag ${change.severity}`}>{SEVERITY[change.severity] ?? change.severity}</span>
        </span>
        <span style={{ minWidth: 0 }}>
          <span className="row-title clamp-2" title={change.title}>
            {change.title}
          </span>
          <span className="row-meta">
            <span className="muted">{kindLabel(change.kind)}</span>
            {at ? <Chip text={at} /> : <span className="muted small">Location not recorded</span>}
          </span>
          {change.explanation ? (
            <span className="row-why wrap" style={{ display: "block" }}>
              {change.explanation}
            </span>
          ) : (
            <span className="row-why" style={{ display: "block" }}>
              {change.detail && <span className="wrap">{change.detail} </span>}
              <span>{hadModel ? "No explanation was recorded for this change." : "No explanation: no model was configured"}</span>
            </span>
          )}
        </span>
      </div>
    </li>
  );
}
