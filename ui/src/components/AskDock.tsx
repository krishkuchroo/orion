import { useEffect, useRef, useState, type FormEvent } from "react";
import { api } from "../lib/api";
import { build, go } from "../lib/router";
import { useApp } from "../lib/store";
import { useLoad } from "../lib/useLoad";
import { Icon } from "./Icon";

/**
 * The Ask box, docked at the bottom of every screen. Typing a question (or picking a suggested one)
 * opens the Ask screen and asks it there. On a finding it asks about that finding.
 */
export function AskDock({ run, runName, finding }: { run: string | null; runName: string | null; finding?: number }) {
  const [text, setText] = useState("");
  const box = useRef<HTMLInputElement>(null);
  const suggestions = useLoad(() => (run ? api.suggestions(run, finding) : Promise.resolve(null)), [run, finding]);

  useEffect(() => {
    // "/" puts the cursor in the Ask box from anywhere that is not already a text field.
    const onKey = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement | null;
      if (e.key !== "/" || e.metaKey || e.ctrlKey || e.altKey || (t && /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName))) return;
      e.preventDefault();
      box.current?.focus();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  function ask(question: string) {
    const q = question.trim();
    if (!run || !q) return;
    useApp.setState({ pending: { run, text: q, finding } });
    setText("");
    go({ name: "ask", run, finding });
  }

  function submit(e: FormEvent) {
    e.preventDefault();
    ask(text);
  }

  const about = finding !== undefined ? `Finding ${finding}` : (runName ?? "This repo");
  const picks = (suggestions.data?.suggestions ?? []).slice(0, 3);

  return (
    <div className="dock" role="region" aria-label="Ask">
      <form className="dock-in" onSubmit={submit}>
        <div className="dock-row">
          <span className="dock-ctx" title={about}>
            <Icon name="ask" />
            {run ? about : "Ask"}
          </span>
          <label className="visually-hidden" htmlFor="dock-question">
            Your question
          </label>
          <input
            id="dock-question"
            ref={box}
            className="dock-input"
            value={text}
            disabled={!run}
            autoComplete="off"
            placeholder={!run ? "Open a run to ask about it" : finding !== undefined ? "Ask about this finding" : "Ask about this repo"}
            onChange={(e) => setText(e.target.value)}
          />
          {run ? (
            <button type="submit" className="btn primary" disabled={!text.trim()}>
              <Icon name="send" />
              Ask
            </button>
          ) : (
            <a className="btn" href={build({ name: "home" })}>
              See runs
            </a>
          )}
        </div>
        {picks.length > 0 && (
          <ul className="sugg" aria-label="Suggested questions">
            {picks.map((s) => (
              <li key={s} style={{ minWidth: 0 }}>
                <button type="button" className="suggestion" title={s} onClick={() => ask(s)}>
                  {s}
                </button>
              </li>
            ))}
          </ul>
        )}
      </form>
    </div>
  );
}
