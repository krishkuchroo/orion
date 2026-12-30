import { kindLabel } from "../components/ChangeRow";
import { Problem } from "../components/Problem";
import { api } from "../lib/api";
import { NOT_RECORDED, shortCommit, when } from "../lib/format";
import { build } from "../lib/router";
import type { ReviewRow } from "../lib/types";
import { useLoad } from "../lib/useLoad";

export const REVIEW_COMMAND = "orion review --base <ref> --head <ref>";

export function countsLine(counts: Record<string, number> | null): string {
  const parts = Object.entries(counts ?? {}).filter(([, n]) => n > 0);
  if (!parts.length) return "No security-relevant changes";
  return parts.map(([kind, n]) => `${n} ${kindLabel(kind).toLowerCase()}`).join(" · ");
}

function refText(ref: ReviewRow["base"]): string {
  if (!ref) return NOT_RECORDED;
  return ref.ref ?? shortCommit(ref.commit) ?? NOT_RECORDED;
}

export function Reviews() {
  const list = useLoad(() => api.reviews(), []);
  const rows = list.data?.reviews ?? [];
  return (
    <>
      <div className="page-head">
        <div>
          <h1>Reviews</h1>
          <p className="lede">What changed for security between two commits.</p>
        </div>
      </div>
      {list.loading && !list.data && <p className="loading">Loading reviews</p>}
      {list.error && <Problem error={list.error} what="The reviews could not be loaded." onRetry={list.reload} />}
      {list.data && rows.length === 0 && (
        <div className="card empty">
          <p>No reviews yet.</p>
          <p>
            Make one from a terminal, in the repo you want reviewed:
            <br />
            <code>{REVIEW_COMMAND}</code>
          </p>
        </div>
      )}
      {rows.length > 0 && (
        <ul className="card rows" aria-label="Reviews">
          {rows.map((r) => (
            <li key={r.id}>
              <a className="row plain" href={build({ name: "review", id: r.id })}>
                <span style={{ minWidth: 0 }}>
                  <span className="row-title wrap">
                    {refText(r.base)} &rarr; {refText(r.head)}
                  </span>
                  <span className="row-meta muted small">
                    <span>{r.repo ?? `repo ${NOT_RECORDED}`}</span>
                    <span>{when(r.created) ?? `time ${NOT_RECORDED}`}</span>
                  </span>
                </span>
                <span className="muted" style={{ textAlign: "right", maxWidth: 380 }}>
                  {countsLine(r.counts)}
                </span>
              </a>
            </li>
          ))}
        </ul>
      )}
    </>
  );
}
