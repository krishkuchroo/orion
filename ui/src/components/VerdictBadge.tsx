import { verdictLabel } from "../lib/format";

export function VerdictBadge({ decision }: { decision: string }) {
  return <span className={`verdict ${decision}`}>{verdictLabel(decision)}</span>;
}
