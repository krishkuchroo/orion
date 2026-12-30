import { build } from "../lib/router";
import type { ModelState } from "../lib/types";

/** What is really loaded, by the name the server reports. No name: say so, never a product name. */
export function modelLabel(model: ModelState | null): string {
  if (!model || !model.name) return "Model: not reported";
  return `${model.remote ? "Remote" : "Local"}: ${model.name}`;
}

export function ModelBadge({ model }: { model: ModelState | null }) {
  const label = modelLabel(model);
  const remote = Boolean(model?.name && model.remote);
  return (
    <a className={`model-badge${remote ? " remote" : ""}`} href={build({ name: "settings" })} title={`${label}. Open settings`}>
      <span>{label}</span>
    </a>
  );
}
