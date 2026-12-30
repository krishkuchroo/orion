import { basename, count, routesLine } from "../lib/format";
import type { OverviewChild } from "../lib/types";

/** One child of the current level, as a card with its own counts. Clicking it steps into it. */
export function ZoomCard({ child, onOpen }: { child: OverviewChild; onOpen: (path: string) => void }) {
  const c = child.counts ?? null;
  const routes = c ? routesLine(c) : null;
  return (
    <li>
      <button type="button" className="card zoom-card" onClick={() => onOpen(child.path)} title={child.path}>
        <span className="kind">{child.kind === "folder" ? "Folder" : "File"}</span>
        <span className="name">{basename(child.path)}</span>
        {c ? (
          <span className="zoom-counts">
            <span>
              <b>{count(c.n_entry_points)}</b> entry points
            </span>
            <span className={(c.n_unguarded ?? 0) > 0 ? "alert" : undefined}>
              <b>{count(c.n_unguarded)}</b> without a guard
            </span>
            <span>
              <b>{count(c.n_sinks)}</b> sinks
            </span>
            <span>
              <b>{count(c.n_flows)}</b> flows
            </span>
            {routes && <span style={{ gridColumn: "1 / -1" }}>{routes}</span>}
          </span>
        ) : (
          <span className="zoom-counts">
            <span className="muted" style={{ gridColumn: "1 / -1" }}>
              Counts not recorded
            </span>
          </span>
        )}
      </button>
    </li>
  );
}
