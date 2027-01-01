import { stepResult, stepTitle } from "../lib/chat";
import type { ChatStep } from "../lib/types";

function detail(step: ChatStep): string {
  const lines: string[] = [];
  const tool = step.tool ?? step.kind;
  if (step.query) lines.push(step.query);
  else if (step.args && Object.keys(step.args).length) lines.push(`${tool}(${Object.entries(step.args).map(([k, v]) => `${k}=${JSON.stringify(v)}`).join(", ")})`);
  else lines.push(tool);
  if (step.error) lines.push(`error: ${step.error}`);
  if (Array.isArray(step.rows) && step.rows.length) {
    lines.push("");
    for (const row of step.rows.slice(0, 8)) lines.push(typeof row === "string" ? row : JSON.stringify(row));
    if (step.rows.length > 8) lines.push(`… ${step.rows.length - 8} more`);
  }
  return lines.join("\n");
}

/** One step of an answer, collapsed to a single line; opening it shows the lookup and what came back. */
export function StepLine({ step }: { step: ChatStep }) {
  const result = stepResult(step);
  return (
    <li className="step-line">
      <details>
        <summary>
          <span className="what">{stepTitle(step)}</span>
          {result && <span className="took">{result}</span>}
        </summary>
        <div className="step-detail">
          <pre>{detail(step)}</pre>
        </div>
      </details>
    </li>
  );
}
