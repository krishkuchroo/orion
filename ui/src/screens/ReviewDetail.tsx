import { ChangeRow, kindLabel, SEVERITY_ORDER } from "../components/ChangeRow";
import { Icon } from "../components/Icon";
import { Problem } from "../components/Problem";
import { api } from "../lib/api";
import { count, duration, NOT_RECORDED, shortCommit, when } from "../lib/format";
import { build } from "../lib/router";
import type { Change, RefInfo } from "../lib/types";
import { useLoad } from "../lib/useLoad";

function refText(info: RefInfo | null | undefined): string {
  if (!info) return NOT_RECORDED;
  const commit = shortCommit(info.commit);
  return [info.ref, commit].filter(Boolean).join(" ") || NOT_RECORDED;
}

export function bySeverity(changes: Change[]): Change[] {
  const rank = (c: Change) => {
    const i = SEVERITY_ORDER.indexOf(c.severity);
    return i < 0 ? SEVERITY_ORDER.length : i;
  };
  return [...changes].sort((a, b) => rank(a) - rank(b) || a.n - b.n);
}

export function ReviewDetail({ id }: { id: string }) {
  const loaded = useLoad(() => api.review(id), [id]);
  const r = loaded.data;
  const changes = r ? bySeverity(Array.isArray(r.changes) ? r.changes : []) : [];
  const counts = Object.entries(r?.counts ?? {}).filter(([, n]) => n > 0);
  const warnings = Array.isArray(r?.warnings) ? r.warnings : [];
  const hadModel = Boolean(r?.model);
  const b = r?.build;
  return (
    <>
      <a className="back" href={build({ name: "reviews" })}>
        <Icon name="left" size={14} />
        Reviews
      </a>
      {loaded.loading && !r && (
        <div className="skeleton" role="status" aria-label="Loading the review">
          <i />
          <i />
        </div>
      )}
      {loaded.error && <Problem error={loaded.error} what="This review could not be loaded." onRetry={loaded.reload} />}
      {r && (
        <>
          <div className="page-head" style={{ marginBottom: 12 }}>
            <h1 className="wrap">Review of {r.head?.ref ?? shortCommit(r.head?.commit) ?? id}</h1>
          </div>
          <p className="meta-line">
            <span>
              <b>{refText(r.base)}</b> to <b>{refText(r.head)}</b>
            </span>
            {r.repo && <span className="wrap">{r.repo}</span>}
            <span>{when(r.created) ?? `time ${NOT_RECORDED}`}</span>
          </p>
          <details className="more" style={{ marginBottom: 16 }}>
            <summary>How it was made</summary>
            <dl className="kv" style={{ marginTop: 8 }}>
              <dt>Graph build</dt>
              <dd>
                {b ? (
                  <>
                    {b.mode === "per_file" ? "Changed files only" : b.mode === "full" ? "Whole repo" : b.mode}, {count(b.files_parsed)} files parsed, {count(b.files_cached)} from cache,{" "}
                    {duration(b.seconds) ?? `time ${NOT_RECORDED}`}
                    {b.fallback_reason ? ` (${b.fallback_reason})` : ""}
                  </>
                ) : (
                  NOT_RECORDED
                )}
              </dd>
              <dt>Explanations</dt>
              <dd>{r.model ? `${r.model.remote === true ? "Remote" : r.model.remote === false ? "Local" : "Model"}: ${r.model.name}` : "None: no model was configured"}</dd>
            </dl>
          </details>
          {warnings.length > 0 && (
            <div className="notice warn" role="status" style={{ marginBottom: 16 }}>
              <div>
                <p>
                  <b>Not everything could be compared.</b>
                </p>
                {warnings.map((w, i) => (
                  <p key={i} className="wrap">
                    {w}
                  </p>
                ))}
              </div>
            </div>
          )}
          {changes.length === 0 ? (
            <div className="card empty">
              <p>No security-relevant changes.</p>
            </div>
          ) : (
            <>
              <p className="meta-line" aria-label="Changes by kind">
                <span>
                  <b>{changes.length}</b> {changes.length === 1 ? "change" : "changes"}
                </span>
                {counts.map(([kind, n]) => (
                  <span key={kind}>
                    <b>{n}</b> {kindLabel(kind).toLowerCase()}
                  </span>
                ))}
              </p>
              <ol className="card rows" aria-label="Changes, most severe first">
                {changes.map((c, i) => (
                  <ChangeRow key={c.n} change={c} hadModel={hadModel} open={i === 0} />
                ))}
              </ol>
            </>
          )}
        </>
      )}
    </>
  );
}
