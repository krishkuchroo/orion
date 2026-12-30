import { useState, type FormEvent } from "react";
import { Problem } from "../components/Problem";
import { api, ApiError } from "../lib/api";
import { count, engineLabel, languageLabel, VERDICT_LABEL, VERDICT_ORDER, when } from "../lib/format";
import { build, go } from "../lib/router";
import { useApp } from "../lib/store";
import type { Inspect, RunRow } from "../lib/types";

const ENGINES: { id: string; what: string }[] = [
  { id: "claude", what: "Finds leads, then a separate verifier checks each one. Uses your Claude subscription." },
  { id: "lm", what: "Runs on this machine with the local scan model. Nothing leaves the machine." },
];

function countsLine(r: RunRow): string {
  if (r.status === "running") return "Scanning";
  if (!r.has_verdicts) return r.status === "complete" ? "No verdicts recorded" : `Did not finish (${r.status})`;
  const parts = VERDICT_ORDER.filter((d) => (r.counts[d] ?? 0) > 0).map((d) => `${r.counts[d]} ${VERDICT_LABEL[d].toLowerCase()}`);
  return parts.length ? parts.join(" · ") : "No findings";
}

/** Home: connect a repo and start a scan, with the recent runs below. */
export function Connect() {
  const { runs, runsError, active, loadRuns } = useApp();
  const [input, setInput] = useState("");
  const [info, setInfo] = useState<Inspect | null>(null);
  const [checking, setChecking] = useState(false);
  const [engine, setEngine] = useState<string | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [starting, setStarting] = useState(false);

  async function check(e?: FormEvent) {
    e?.preventDefault();
    const text = input.trim();
    if (!text) return;
    setChecking(true);
    setError(null);
    try {
      const out = await api.inspect(text);
      setInfo(out);
      const usable = ENGINES.find((x) => out.kind === "git" || out.engines?.[x.id]?.available);
      setEngine(usable?.id ?? null);
    } catch (err) {
      setInfo(null);
      setError(err instanceof ApiError ? err : new ApiError(0, String(err)));
    } finally {
      setChecking(false);
    }
  }

  async function start() {
    if (!info || !engine || active) return;
    setStarting(true);
    setError(null);
    try {
      const out = await api.startScan(info.kind === "git" ? { git_url: info.url, engine } : { repo: info.path, engine });
      await loadRuns();
      go({ name: "scan", run: out.run_id });
    } catch (err) {
      setError(err instanceof ApiError ? err : new ApiError(0, String(err)));
    } finally {
      setStarting(false);
    }
  }

  const ready = info && (info.kind === "git" || info.exists);
  const blocked = active ? "A scan is already running. Wait for it to finish, or stop it, before starting another." : null;
  const language = languageLabel(info?.language);

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Scan a repo</h1>
          <p className="lede">Point Orion at a folder on this machine or a git address.</p>
        </div>
      </div>
      <div className="card pad">
        <form className="field" onSubmit={check}>
          <label htmlFor="repo">Folder path or git URL</label>
          <div className="input-row">
            <input
              id="repo"
              className="input mono"
              value={input}
              placeholder="~/code/my-app or https://github.com/org/repo.git"
              autoComplete="off"
              spellCheck={false}
              onChange={(e) => {
                setInput(e.target.value);
                setInfo(null);
              }}
            />
            <button type="submit" className="btn" disabled={!input.trim() || checking}>
              {checking ? "Checking" : "Check"}
            </button>
          </div>
          {info?.kind === "git" && <p className="help">A git address. It is cloned when the scan starts, and the language is detected then.</p>}
          {info?.kind === "path" && !info.exists && (
            <p className="help" role="alert" style={{ color: "var(--confirm)" }}>
              No folder at that path.
            </p>
          )}
          {info?.kind === "path" && info.exists && (
            <p className="help" data-testid="detected">
              Detected: <b>{language ?? "no known language"}</b>
              {info.markers?.length ? ` (${info.markers.map((m) => m.marker).join(", ")})` : ""} &middot; {count(info.file_count)}
              {info.file_count_capped ? " or more" : ""} source files
            </p>
          )}
          {info?.ambiguous && (
            <p className="help" style={{ color: "var(--unclear)" }}>
              More than one language marker was found. Orion will scan it as {language ?? "the first one"}.
            </p>
          )}
        </form>

        {ready && (
          <>
            <div className="section">
              <p className="field-label" id="engine-label">
                How to scan
              </p>
              <div className="options" role="radiogroup" aria-labelledby="engine-label">
                {ENGINES.map((x) => {
                  const state = info!.engines?.[x.id];
                  const off = info!.kind === "path" && !state?.available;
                  return (
                    <label key={x.id} className={`option${off ? " off" : ""}`}>
                      <input type="radio" name="engine" value={x.id} checked={engine === x.id} disabled={off} onChange={() => setEngine(x.id)} />
                      <span>
                        <b>{engineLabel(x.id)}</b>
                        {off ? `Not available: ${state?.reason ?? "the server did not say why"}` : x.what}
                      </span>
                    </label>
                  );
                })}
              </div>
            </div>
            <div className="section">
              <button className="btn primary" onClick={start} disabled={Boolean(blocked) || !engine || starting} aria-describedby={blocked ? "start-why" : undefined}>
                {starting ? "Starting" : "Start scan"}
              </button>
              {blocked && (
                <p className="help" id="start-why">
                  {blocked} <a href={build({ name: "scan", run: active!.run_id })}>Open the running scan</a>
                </p>
              )}
              {!blocked && !engine && <p className="help">No way to scan this repo is available right now.</p>}
            </div>
          </>
        )}
        {error && (
          <div style={{ marginTop: 16 }}>
            <Problem error={error} what="That did not work." />
          </div>
        )}
      </div>

      <section className="section">
        <h2>Runs</h2>
        {runsError && <Problem error={new ApiError(0, runsError)} what="The runs could not be listed." onRetry={() => void loadRuns()} />}
        {runs === null && !runsError && <p className="loading">Loading runs</p>}
        {runs && runs.length === 0 && <p className="muted">No runs yet. Scan a repo to make the first one.</p>}
        {runs && runs.length > 0 && (
          <ul className="card rows" aria-label="Runs">
            {runs.map((r) => (
              <li key={r.id}>
                <a className="row plain" href={build(r.status === "running" ? { name: "scan", run: r.id } : { name: "findings", run: r.id })}>
                  <span style={{ minWidth: 0 }}>
                    <span className="row-title clip" title={r.repo ?? r.name}>
                      {r.name}
                    </span>
                    <span className="row-meta muted small">
                      {[languageLabel(r.language) ?? "Language not recorded", engineLabel(r.engine), when(r.finished ?? r.started) ?? "Time not recorded", r.example ? "example" : null]
                        .filter(Boolean)
                        .join(" · ")}
                    </span>
                  </span>
                  <span className="muted" style={{ whiteSpace: "nowrap" }}>
                    {countsLine(r)}
                  </span>
                </a>
              </li>
            ))}
          </ul>
        )}
      </section>
    </>
  );
}
