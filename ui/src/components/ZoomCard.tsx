import { basename, count } from "../lib/format";
import type { OverviewChild } from "../lib/types";
import { Icon } from "./Icon";

/** One child of the current level, as a card with its own counts. Clicking it steps into it. */
export function ZoomCard({ child, onOpen }: { child: OverviewChild; onOpen: (path: string) => void }) {
  const c = child.counts ?? null;
  const open = c?.n_unguarded ?? 0;
  const unknown = c?.n_guard_unknown ?? 0;
  return (
    <li>
      <button type="button" className="card zoom-card" onClick={() => onOpen(child.path)} title={child.path}>
        <span className="kind">
          <Icon name={child.kind === "folder" ? "folder" : "file"} />
          {child.kind === "folder" ? "Folder" : "File"}
        </span>
        <span className="name">{basename(child.path)}</span>
        {c ? (
          <span className="zoom-counts">
            <span>
              {count(c.n_entry_points)} entry points, {count(c.n_sinks)} sinks, {count(c.n_flows)} flows
            </span>
            {open > 0 && <span className="alert">{open} without a guard</span>}
            {/* "unknown" is its own line: it is never folded into "without a guard" */}
            {unknown > 0 && <span>{unknown} with guards unknown</span>}
          </span>
        ) : (
          <span className="zoom-counts">
            <span>Counts not recorded</span>
          </span>
        )}
      </button>
    </li>
  );
}
