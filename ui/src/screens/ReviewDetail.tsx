import { ChangeRow, kindLabel, SEVERITY_ORDER } from "../components/ChangeRow";
import { Chip } from "../components/Chip";
import { Problem } from "../components/Problem";
import { api } from "../lib/api";
import { count, duration, NOT_RECORDED, shortCommit, when } from "../lib/format";
import { build } from "../lib/router";
import type { Change, RefInfo } from "../lib/types";
import { useLoad } from "../lib/useLoad";

function Ref({ info }: { info: RefInfo | null }) {
  if (!info) return <span className="muted">{NOT_RECORDED}</span>;
  const commit = shortCommit(info.commit);
  return (
    <>
      <b className="wrap">{info.ref ?? NOT_RECORDED}</b> {commit && <Chip text={info.commit!}>{commit}</Chip>}
    </>
  );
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
  const changes = r ? bySeverity(r.changes ?? []) : [];
  const counts = Object.entries(r?.counts ?? {}).filter(([, n]) => n > 0);
  const b = r?.build;
  return (
    <>
      <a className="back" href={build({ name: "reviews" })}>
        &larr; All reviews
      </a>
      {loaded.loading && !r && <p className="loading">Loading the review</p>}
      {loaded.error && <Problem error={loaded.error} what="This review could not be loaded." onRetry={loaded.reload} />}
      {r && (
        <>
          <div className="page-head">
            <div>
              <h1 className="wrap">Review of {r.head?.ref ?? shortCommit(r.head?.commit) ?? id}</h1>
              <p className="lede">What changed for security between two commits{r.repo ? ` of ${r.repo}` : ""}.</p>
            </div>
          </div>
          <div className="card pad">
            <dl className="kv">
              <dt>Base</dt>
              <dd>
                <Ref info={r.base} />
              </dd>
              <dt>Head</dt>
              <dd>
                <Ref info={r.head} />
              </dd>
              <dt>Reviewed</dt>
              <dd>{when(r.created) ?? NOT_RECORDED}</dd>
              <dt>Graph build</dt>
              <dd>
                {b ? (
                  <>
                    {b.mode === "per_file" ? "Changed files only" : b.mode === "full" ? "Whole repo" : b.mode} &middot; {count(b.files_parsed)} files parsed, {count(b.files_cached)} from cache &middot;{" "}
                    {duration(b.seconds) ?? `time ${NOT_RECORDED}`}
                    {b.fallback_reason ? ` (${b.fallback_reason})` : ""}
                  </>
                ) : (
                  NOT_RECORDED
                )}
              </dd>
              <dt>Explanations</dt>
              <dd>{r.model ? `${r.model.remote ? "Remote" : "Local"}: ${r.model.name}` : "None: no model was configured"}</dd>
            </dl>
          </div>
          {changes.length === 0 ? (
            <div className="card empty" style={{ marginTop: 16 }}>
              <p>No security-relevant changes.</p>
            </div>
          ) : (
            <>
              <div className="card counts" style={{ marginTop: 16 }} aria-label="Changes by kind">
                <span className="count">
                  <b>{changes.length}</b> {changes.length === 1 ? "change" : "changes"}
                </span>
                {counts.map(([kind, n]) => (
                  <span key={kind} className="count">
                    <b>{n}</b> {kindLabel(kind).toLowerCase()}
                  </span>
                ))}
              </div>
              <ol className="card rows" aria-label="Changes, most severe first">
                {changes.map((c) => (
                  <ChangeRow key={c.n} change={c} hadModel={r.model !== null} />
                ))}
              </ol>
            </>
          )}
        </>
      )}
    </>
  );
}
