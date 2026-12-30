import { location } from "../lib/format";
import type { Change } from "../lib/types";
import { Icon } from "./Icon";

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

/** One change on one line; opening it shows what kind of change it is, where, and the explanation. */
export function ChangeRow({ change, hadModel, open }: { change: Change; hadModel: boolean; open?: boolean }) {
  const at = location(change);
  return (
    <li>
      <details className="chg" open={open}>
        <summary>
          <span>
            <span className={`tag ${change.severity}`}>{SEVERITY[change.severity] ?? change.severity}</span>
          </span>
          <span className="title" title={change.title}>
            {change.title}
          </span>
          <span className="muted small">{kindLabel(change.kind)}</span>
          <Icon name="chev" />
        </summary>
        <div className="body">
          {at ? <span className="mono wrap">{at}</span> : <span className="muted">Location not recorded</span>}
          {change.explanation ? (
            <p className="wrap">{change.explanation}</p>
          ) : (
            <>
              {change.detail && <p className="wrap">{change.detail}</p>}
              <p className="muted">{hadModel ? "No explanation was recorded for this change." : "No explanation: no model was configured"}</p>
            </>
          )}
        </div>
      </details>
    </li>
  );
}
