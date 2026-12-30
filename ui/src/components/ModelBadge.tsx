import { build } from "../lib/router";
import type { ModelState } from "../lib/types";

/** What is really loaded, by the name the server reports. No name: say so, never a product name. */
export function modelLabel(model: ModelState | null): string {
  if (!model || !model.name) return "Model: not reported";
  if (model.remote === true) return `Remote: ${model.name}`;
  if (model.remote === false) return `Local: ${model.name}`;
  return `Model: ${model.name}`; // the server did not say where it runs, so neither do we
}

export function ModelBadge({ model }: { model: ModelState | null }) {
  const label = modelLabel(model);
  const remote = Boolean(model?.name && model.remote === true);
  return (
    <a className={`model-badge${remote ? " remote" : ""}`} href={build({ name: "settings" })} title={`${label}. Open settings`}>
      <span className="dot" aria-hidden="true" />
      <span>{label}</span>
    </a>
  );
}
