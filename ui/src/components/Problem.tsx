import type { ApiError } from "../lib/api";

export const START_NEO4J = "docker start orion-neo4j";
export const REBUILD = "orion scan <repo>";

/** Why something could not be shown, and what to do about it. Never a spinner. */
export function Problem({ error, what, onRetry }: { error: ApiError; what: string; onRetry?: () => void }) {
  const graphDown = error.status === 503 || /neo4j|graph unavailable|not reachable/i.test(error.detail);
  const noOverlay = error.status === 409 && /orion scan/.test(error.detail);
  const serverDown = error.status === 0;
  return (
    <div className={`notice ${serverDown || graphDown ? "error" : "warn"}`} role="alert">
      <div>
        <p>
          <b>{what}</b>
        </p>
        <p className="wrap">{error.detail}</p>
        {graphDown && !serverDown && (
          <p>
            The graph database is not running. Start it with: <code>{START_NEO4J}</code>
          </p>
        )}
        {noOverlay && (
          <p>
            Rebuild this scan to add what is missing: <code>{REBUILD}</code>
          </p>
        )}
      </div>
      {onRetry && (
        <button className="btn small" onClick={onRetry}>
          Try again
        </button>
      )}
    </div>
  );
}

export function Unavailable({ reason, what }: { reason: string; what: string }) {
  const graphDown = /neo4j|graph/i.test(reason) && /not reachable|unavailable|connect/i.test(reason);
  return (
    <div className="notice warn" role="status">
      <div>
        <p>
          <b>{what}</b>
        </p>
        <p className="wrap">{reason}</p>
        {graphDown && (
          <p>
            Start the graph database with: <code>{START_NEO4J}</code>
          </p>
        )}
      </div>
    </div>
  );
}
