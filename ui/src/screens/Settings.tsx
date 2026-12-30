import { START_NEO4J } from "../components/Problem";
import { api } from "../lib/api";
import type { Check, ModelState } from "../lib/types";
import { useLoad } from "../lib/useLoad";

const VARS: [string, string][] = [
  ["ORION_LLM_PATH", "Folder of a local model."],
  ["ORION_LLM_BASE_URL", "Address of an OpenAI-compatible server. Code from the repo is then sent to it."],
  ["ORION_LLM_MODEL", "Model name on that server."],
  ["ORION_LLM_API_KEY", "The key for that server. Read from the environment only: Orion never shows or stores it, and there is no field for it here."],
];

function HealthRow({ name, check, okText, badText, fix }: { name: string; check: Check | undefined; okText: string; badText: string; fix?: string }) {
  return (
    <li>
      <div className="row plain">
        <span style={{ minWidth: 0 }}>
          <span className="row-title">{name}</span>
          <span className="row-meta muted small wrap">
            {check?.detail ?? "not reported"}
            {check && !check.ok && fix && (
              <>
                {" "}
                Start it with <code>{fix}</code>
              </>
            )}
          </span>
        </span>
        {check ? <span className={`tag ${check.ok ? "ok" : "high"}`}>{check.ok ? okText : badText}</span> : <span className="tag">Not reported</span>}
      </div>
    </li>
  );
}

function ModelCard({ model }: { model: ModelState }) {
  const named = Boolean(model.name);
  const remote = named && model.remote === true;
  const local = named && model.remote === false;
  return (
    <dl className="kv" style={{ marginTop: 16 }}>
      <dt>Active model</dt>
      <dd>{named ? <b className="wrap">{model.name}</b> : "Not reported by this server"}</dd>
      <dt>Where it runs</dt>
      <dd data-testid="where">
        {!named ? (
          "Not reported"
        ) : remote ? (
          <>
            <span className="tag medium">Remote</span> Code from the repo is sent to <b className="wrap">{model.host ?? "a remote server (host not reported)"}</b>.
          </>
        ) : local ? (
          <>
            <span className="tag ok">Local</span> On this machine. Code from the repo is not sent anywhere.
          </>
        ) : (
          "Not reported"
        )}
      </dd>
      {!remote && (
        <>
          <dt>Path</dt>
          <dd className="mono">{model.path ?? "not reported"}</dd>
        </>
      )}
      <dt>State</dt>
      <dd>
        {model.error ? `Failed to load: ${model.error}` : model.busy ? "Answering a question" : model.loaded ? "Loaded" : remote ? "Ready" : "Not loaded. It loads on the first question."}
        {model.exists === false && !remote ? " No model was found at that path." : ""}
      </dd>
    </dl>
  );
}

export function Settings() {
  const model = useLoad(() => api.model(), []);
  const health = useLoad(() => api.health(), []);
  const h = health.data;
  return (
    <>
      <div className="page-head">
        <h1>Settings</h1>
      </div>
      <section className="card pad" aria-labelledby="model-h">
        <h2 id="model-h">Model</h2>
        {model.loading && !model.data && <p className="loading">Loading</p>}
        {model.error && <p className="muted" style={{ marginTop: 8 }}>The server did not report a model: {model.error.detail}</p>}
        {model.data && <ModelCard model={model.data} />}
      </section>
      <details className="card pad more" style={{ marginTop: 16 }}>
        <summary>
          <h2 id="change-h" style={{ display: "inline" }}>
            Change the model
          </h2>
        </summary>
        <p className="muted">
          Set these in the environment, or in <code>~/.config/orion/orion.toml</code>, and restart <code>orion ui</code>.
        </p>
        <dl className="kv" style={{ marginTop: 16 }}>
          {VARS.map(([name, what]) => (
            <div key={name} style={{ display: "contents" }}>
              <dt>
                <code>{name}</code>
              </dt>
              <dd>{what}</dd>
            </div>
          ))}
        </dl>
      </details>
      <section className="card" style={{ marginTop: 16 }} aria-labelledby="needs-h">
        <h2 id="needs-h" style={{ padding: "24px 24px 8px" }}>
          What Orion needs
        </h2>
        {health.loading && !h && <p className="loading" style={{ padding: "0 24px 24px" }}>Checking</p>}
        {health.error && <p className="muted" style={{ padding: "0 24px 24px" }}>The checks could not be run: {health.error.detail}</p>}
        {h && (
          <ul className="rows">
            <HealthRow name="Graph database (Neo4j)" check={h.neo4j} okText="Running" badText="Not running" fix={START_NEO4J} />
            <HealthRow name="Joern" check={h.joern} okText="Found" badText="Not found" />
            <HealthRow name="Claude CLI" check={h.claude_cli} okText="Found" badText="Not found" />
            <HealthRow name="Model for questions" check={h.models?.chat} okText="Ready" badText="Not ready" />
            <HealthRow name="Local scan model" check={h.models?.scan} okText="Found" badText="Not found" />
          </ul>
        )}
      </section>
    </>
  );
}
