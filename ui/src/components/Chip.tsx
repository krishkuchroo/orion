import type { ReactNode } from "react";

/** A `file:line` chip. The full text is always on hover, because a long path is cut with an ellipsis. */
export function Chip({ text, href, onClick, children }: { text: string; href?: string; onClick?: () => void; children?: ReactNode }) {
  if (href) {
    return (
      <a className="chip" href={href} title={text}>
        {children ?? text}
      </a>
    );
  }
  if (onClick) {
    return (
      <button type="button" className="chip" title={text} onClick={onClick}>
        {children ?? text}
      </button>
    );
  }
  return (
    <span className="chip" title={text}>
      {children ?? text}
    </span>
  );
}
