import { useEffect, useReducer, useState } from "react";
import { Icon } from "../components/Icon";
import { PhaseProgress } from "../components/PhaseProgress";
import { Problem } from "../components/Problem";
import { api, ApiError, sse } from "../lib/api";
import { build } from "../lib/router";
import { end, initialScan, overall, reduce, type ScanState } from "../lib/scan";
import { useApp } from "../lib/store";
import type { ProgressEvent, RunDetail, StreamEvent } from "../lib/types";

type Action = { type: "progress"; ev: ProgressEvent } | { type: "end"; status: string } | { type: "reset" };

function step(state: { scan: ScanState; log: string[] }, a: Action) {
  if (a.type === "reset") return { scan: initialScan(), log: [] };
  if (a.type === "end") return { ...state, scan: end(state.scan, a.status) };
  const line = [a.ev.phase, a.ev.event, a.ev.detail].filter(Boolean).join("  ");
  return { scan: reduce(state.scan, a.ev), log: [...state.log, line].slice(-200) };
}

const HEAD: Record<string, string> = {
  waiting: "Waiting for the scan to start",
  running: "Scan in progress",
  done: "Scan finished",
  failed: "Scan failed",
  stopped: "Stopped",
};

/** Follow one scan: its phases as they happen, its warnings, a way to stop it, and where to go when it ends. */
export function Scan({ run, detail }: { run: string; detail: RunDetail | null }) {
  const { active, loadRuns, loadRun } = useApp();
  const [{ scan, log }, dispatch] = useReducer(step, { scan: initialScan(), log: [] });
  const [error, setError] = useState<ApiError | null>(null);
  const [confirming, setConfirming] = useState(false);
  const [stopping, setStopping] = useState(false);
  const [stopped, setStopped] = useState(false);
  const [round, setRound] = useState(0);

  useEffect(() => {
    dispatch({ type: "reset" });
    setError(null);
    const control = new AbortController();
    const onEvent = (ev: StreamEvent) => {
      if (ev.event === "progress") dispatch({ type: "progress", ev: ev.data.event as ProgressEvent });
      else if (ev.event === "end") {
        dispatch({ type: "end", status: String(ev.data.status) });
        void loadRuns();
        void loadRun(run);
      }
    };
    sse(api.eventsUrl(run), onEvent, { signal: control.signal }).catch((e) => {
      if (!control.signal.aborted) setError(e instanceof ApiError ? e : new ApiError(0, String(e)));
    });
    return () => control.abort();
  }, [run, round, loadRuns, loadRun]);

  const isActive = active?.run_id === run;
  const state = stopped ? "stopped" : overall(scan);
  const live = isActive && state !== "stopped" && state !== "done" && state !== "failed";

  async function stop() {
    setStopping(true);
    try {
      const out = await api.stopScan(run);
      // `stopped: false` means there was nothing left to stop: the scan had already ended by itself.
      setStopped(out?.stopped !== false);
      setConfirming(false);
      await loadRuns();
      setRound((r) => r + 1);
    } catch (e) {
      setError(e instanceof ApiError ? e : new ApiError(0, String(e)));
    } finally {
      setStopping(false);
    }
  }

  return (
    <>
      <a className="back" href={build({ name: "home" })}>
        <Icon name="left" size={14} />
        All runs
      </a>
      <div className="page-head">
        <div>
          <h1 data-testid="scan-state">
            {HEAD[state]}
            {detail?.name ? `: ${detail.name}` : ""}
          </h1>
          {detail?.repo && <p className="lede wrap mono">{detail.repo}</p>}
        </div>
        {state === "done" && (
          <a className="btn primary" href={build({ name: "findings", run })}>
            See findings
          </a>
        )}
      </div>
      {error && <Problem error={error} what="The scan's progress could not be followed." onRetry={() => setRound((r) => r + 1)} />}
      <PhaseProgress scan={scan} />
      {scan.warnings.map((w, i) => (
        <div key={i} className="notice warn" role="status" style={{ marginTop: 16 }}>
          <div>
            <p>
              <b>Warning.</b> The scan itself did not fail.
            </p>
            <p className="wrap">{w}</p>
          </div>
        </div>
      ))}
      {detail?.error && state !== "running" && (
        <div className="notice error" role="alert" style={{ marginTop: 16 }}>
          <span className="wrap">{detail.error}</span>
        </div>
      )}
      {live && (
        <div style={{ marginTop: 16 }}>
          {confirming ? (
            <div className="confirm-bar" role="group" aria-label="Stop this scan?">
              <span>Stop this scan? What it has found so far is kept.</span>
              <button className="btn danger" onClick={stop} disabled={stopping}>
                {stopping ? "Stopping" : "Yes, stop it"}
              </button>
              <button className="btn" onClick={() => setConfirming(false)}>
                Keep running
              </button>
            </div>
          ) : (
            <button className="btn danger" onClick={() => setConfirming(true)}>
              Stop scan
            </button>
          )}
        </div>
      )}
      {log.length > 0 && (
        <details className="more" style={{ marginTop: 24 }}>
          <summary>Log</summary>
          <div className="card log" tabIndex={0} aria-label="Scan log">
            {log.map((line, i) => (
              <div key={i}>{line}</div>
            ))}
          </div>
        </details>
      )}
    </>
  );
}
