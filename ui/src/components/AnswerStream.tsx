import type { OpenAnswer } from "../lib/chat";
import { Citation } from "./Citation";
import { StepLine } from "./StepLine";

interface Props {
  answer: OpenAnswer;
  streaming: boolean;
  onOpen: (file: string, line: number | null) => void;
  onRetry?: () => void;
}

/** One answer: its steps (one line each), the text as it arrives, then the places it relies on. */
export function AnswerStream({ answer, streaming, onOpen, onRetry }: Props) {
  const cites = answer.citations ?? [];
  const waiting = streaming && !answer.text;
  return (
    <div className="card answer" aria-live="polite" aria-busy={streaming}>
      <ol className="answer-steps" aria-label="Steps">{answer.steps.map((s, i) => <StepLine key={`${s.n}-${i}`} step={s} />)}</ol>
      <div className="answer-text">
        {answer.text}
        {waiting && <span className="muted">{answer.steps.length ? "Working on the answer" : "Looking things up"}</span>}
        {streaming && <span className="cursor" aria-hidden="true" />}
        {!streaming && !answer.text && !answer.error && <span className="muted">No answer was given.</span>}
      </div>
      {answer.stopped && !answer.error && (
        <div className="answer-foot">
          <span className="muted">Stopped before it finished.</span>
          {onRetry && (
            <button className="btn small" onClick={onRetry}>
              Try again
            </button>
          )}
        </div>
      )}
      {answer.error && (
        <div className="notice error" role="alert" style={{ margin: 16 }}>
          <div>
            <p>
              <b>The answer was cut short.</b> {answer.text ? "What arrived is shown above." : ""}
            </p>
            <p className="wrap">{answer.error}</p>
          </div>
          {onRetry && (
            <button className="btn small" onClick={onRetry}>
              Try again
            </button>
          )}
        </div>
      )}
      {cites.length > 0 && (
        <div className="answer-foot">
          <span className="muted small">Based on</span>
          {cites.map((c, i) => (
            <Citation key={i} cite={c} onOpen={onOpen} />
          ))}
        </div>
      )}
    </div>
  );
}
