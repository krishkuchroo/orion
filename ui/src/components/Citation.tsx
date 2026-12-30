import { location } from "../lib/format";
import type { Citation as Cite } from "../lib/types";

/** A place an answer relies on. Checked against what the lookups showed: an unchecked one is marked and is not a link. */
export function Citation({ cite, onOpen }: { cite: Cite; onOpen: (file: string, line: number | null) => void }) {
  const text = location(cite) ?? cite.raw ?? "unknown place";
  if (cite.grounded && cite.file) {
    return (
      <button type="button" className="chip" title={`${text}. Show the code`} onClick={() => onOpen(cite.file!, cite.line)}>
        {text}
      </button>
    );
  }
  return (
    <span className="chip unverified" title="No lookup in this conversation showed this place, so it may be wrong.">
      {text} <em>not verified</em>
    </span>
  );
}
