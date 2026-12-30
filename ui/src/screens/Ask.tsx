import { useEffect, useReducer, useRef, useState, type FormEvent } from "react";
import { AnswerStream } from "../components/AnswerStream";
import { CodeWindow } from "../components/CodeWindow";
import { Icon } from "../components/Icon";
import { Problem, Unavailable } from "../components/Problem";
import { api, ApiError, sse } from "../lib/api";
import { initialChat, reduce, type OpenAnswer } from "../lib/chat";
import { go } from "../lib/router";
import { useApp } from "../lib/store";
import type { ChatTurn, RunDetail, StreamEvent } from "../lib/types";
import { useLoad } from "../lib/useLoad";

interface Turn {
  question: string;
  answer: OpenAnswer;
}

const newSession = () => `s${Date.now().toString(36)}${Math.random().toString(36).slice(2, 8)}`;

function fromHistory(turns: ChatTurn[]): Turn[] {
  const out: Turn[] = [];
  for (const t of turns) {
    if (t.role === "user") out.push({ question: t.text, answer: { text: "", steps: [], citations: [], final: true, error: null, stopped: false } });
    else if (out.length) {
      out[out.length - 1].answer = { text: t.text, steps: t.steps ?? [], citations: t.citations ?? [], final: true, error: t.error ?? null, stopped: Boolean(t.stopped) };
    }
  }
  return out;
}

type Action = { type: "event"; ev: StreamEvent } | { type: "reset" };

export function Ask({ run, detail, finding }: { run: string; detail: RunDetail | null; finding?: number }) {
  const [session, setSession] = useState(newSession);
  const [turns, setTurns] = useState<Turn[]>([]);
  const [question, setQuestion] = useState("");
  const [asked, setAsked] = useState<string | null>(null); // the question being answered now
  const [chat, dispatch] = useReducer((s: typeof initialChat, a: Action) => (a.type === "reset" ? initialChat : reduce(s, a.ev)), initialChat);
  const [notices, setNotices] = useState<string[]>([]);
  const [code, setCode] = useState<{ file: string; line: number | null } | null>(null);
  const [openError, setOpenError] = useState<ApiError | null>(null);
  const abort = useRef<AbortController | null>(null);
  const box = useRef<HTMLTextAreaElement>(null);
  const current = useRef(run);
  current.current = run;

  const pinned = useLoad(() => (finding === undefined ? Promise.resolve(null) : api.finding(run, finding)), [run, finding]);
  const suggestions = useLoad(() => api.suggestions(run, finding), [run, finding]);
  const sessions = useLoad(() => api.sessions(run), [run]);

  useEffect(() => () => abort.current?.abort(), []);
  useEffect(() => {
    // a different run: start clean
    abort.current?.abort();
    setTurns([]);
    setAsked(null);
    setNotices([]);
    setCode(null);
    setOpenError(null);
    setSession(newSession());
    dispatch({ type: "reset" });
  }, [run]);

  const cap = detail?.capabilities.chat;
  const blocked = cap && !cap.ok ? (cap.detail ?? "Chat is not available for this run.") : null;
  const streaming = asked !== null && !chat.done;

  // A finished stream becomes a turn. It keeps its place in the list, so nothing on screen is rebuilt.
  useEffect(() => {
    if (asked !== null && chat.done && chat.answer) {
      setTurns((old) => [...old, { question: asked, answer: chat.answer! }]);
      setAsked(null);
      dispatch({ type: "reset" });
    }
  }, [asked, chat.done, chat.answer]);

  async function ask(text: string) {
    const message = text.trim();
    if (!message || streaming || blocked) return;
    setQuestion("");
    setAsked(message);
    setCode(null);
    dispatch({ type: "reset" });
    dispatch({ type: "event", ev: { event: "start", data: { session } } });
    const control = new AbortController();
    abort.current = control;
    let finished = false; // the server said `done` or `error` itself
    try {
      const onEvent = (ev: StreamEvent) => {
        if (ev.event === "done" || ev.event === "error") finished = true;
        // A notice (a remote model, trimmed history) stays above the conversation, shown once.
        const note = ev.event === "notice" && typeof ev.data?.text === "string" ? (ev.data.text as string) : null;
        if (note) setNotices((old) => (old.includes(note) ? old : [...old, note]));
        dispatch({ type: "event", ev });
      };
      await sse(api.chatUrl(run), onEvent, {
        method: "POST",
        body: { session, message, finding: finding ?? null },
        signal: control.signal,
      });
      if (finished) return;
      // The stream closed without the server ending the answer: we stopped it, or the connection dropped.
      if (control.signal.aborted) dispatch({ type: "event", ev: { event: "done", data: { stopped: true } } });
      else dispatch({ type: "event", ev: { event: "error", data: { text: "The connection closed before the answer finished." } } });
    } catch (e) {
      if (control.signal.aborted) {
        dispatch({ type: "event", ev: { event: "done", data: { stopped: true } } });
        return;
      }
      const detailText = e instanceof ApiError ? e.detail : String(e);
      dispatch({ type: "event", ev: { event: "error", data: { text: detailText } } });
    }
  }

  // A question typed into the Ask box on another screen is asked here, once.
  const pending = useApp((s) => s.pending);
  useEffect(() => {
    if (!pending || pending.run !== run) return;
    const timer = setTimeout(() => {
      useApp.setState({ pending: null });
      void ask(pending.text);
    }, 0);
    return () => clearTimeout(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pending, run]);

  // Asking again keeps the answer that failed where it is and adds the new one below it.
  function retry(index: number) {
    if (streaming || blocked) return;
    void ask(turns[index].question);
  }

  async function openSession(id: string) {
    setOpenError(null);
    try {
      const h = await api.session(run, id);
      if (current.current !== run) return; // the run changed while this was loading
      setSession(id);
      setTurns(fromHistory(h.turns));
      setNotices([]);
    } catch (e) {
      if (current.current === run) setOpenError(e instanceof ApiError ? e : new ApiError(0, String(e)));
    }
  }

  function submit(e: FormEvent) {
    e.preventDefault();
    void ask(question);
  }

  function startOver() {
    abort.current?.abort();
    setTurns([]);
    setAsked(null);
    setNotices([]);
    setOpenError(null);
    setSession(newSession());
    dispatch({ type: "reset" });
    box.current?.focus();
  }

  const blankAnswer: OpenAnswer = { text: "", steps: [], citations: null, final: false, error: null, stopped: false };
  const shown: Turn[] = asked === null ? turns : [...turns, { question: asked, answer: chat.answer ?? blankAnswer }];
  const earlier = (sessions.data?.sessions ?? []).filter((s) => s.id !== session);
  const empty = turns.length === 0 && asked === null;
  const picks = suggestions.data?.suggestions ?? [];
  const title = pinned.data?.title;

  return (
    <div className="ask">
      <div className="page-head" style={{ marginBottom: 0 }}>
        <h1>Ask</h1>
        {!empty && (
          <button className="btn" onClick={startOver}>
            <Icon name="plus" />
            New conversation
          </button>
        )}
      </div>
      {blocked && <Unavailable what="Questions cannot be answered right now." reason={blocked} />}
      {openError && <Problem error={openError} what="That conversation could not be opened." />}
      {notices.map((n) => (
        <div key={n} className="notice warn" role="status">
          <span>{n}</span>
        </div>
      ))}
      {empty && !blocked && <p className="muted">Ask about {detail?.name ?? "this repo"} in plain words. Answers name the places they rely on.</p>}
      {shown.length > 0 && (
        <ol className="stack" aria-label="Conversation">
          {shown.map((t, i) => {
            const live = asked !== null && i === turns.length;
            return (
              <li className="turn" key={i}>
                <p className="turn-q">{t.question}</p>
                {live && chat.loadingModel && (
                  <p className="muted" role="status">
                    Loading the model
                  </p>
                )}
                <AnswerStream
                  answer={t.answer}
                  streaming={live && streaming}
                  onOpen={(file, line) => setCode({ file, line })}
                  onRetry={!live && !streaming && !blocked && (t.answer.error || t.answer.stopped) ? () => retry(i) : undefined}
                />
              </li>
            );
          })}
        </ol>
      )}
      {code && (
        <div>
          <p style={{ marginBottom: 8 }}>
            <button className="btn quiet small" onClick={() => setCode(null)}>
              Close the code
            </button>
          </p>
          <CodeWindow run={run} file={code.file} line={code.line} />
        </div>
      )}
      {empty && earlier.length > 0 && (
        <details className="more">
          <summary>Earlier conversations</summary>
          <ul className="card rows" style={{ marginTop: 8 }}>
            {earlier.map((s) => (
              <li key={s.id}>
                <button type="button" className="flow-pick" style={{ gridTemplateColumns: "minmax(0, 1fr) auto" }} onClick={() => void openSession(s.id)}>
                  <span className="clip">{s.first ?? "(no question recorded)"}</span>
                  <span className="muted small">{s.turns} messages</span>
                </button>
              </li>
            ))}
          </ul>
        </details>
      )}
      <div className="ask-bottom">
        {finding !== undefined && (
          <p className="notice" style={{ marginBottom: 10, alignItems: "center" }}>
            <span className="clip" title={title}>
              About finding {finding}
              {title ? `: ${title}` : ""}
            </span>
            <button className="btn quiet small" onClick={() => go({ name: "ask", run })}>
              Ask about the whole repo
            </button>
          </p>
        )}
        <form className="card ask-box" onSubmit={submit}>
          <label className="visually-hidden" htmlFor="question">
            Your question
          </label>
          <textarea
            id="question"
            ref={box}
            value={question}
            rows={1}
            disabled={Boolean(blocked)}
            placeholder={finding !== undefined ? `Ask about finding ${finding}` : `Ask about ${detail?.name ?? "this repo"}`}
            onChange={(e) => setQuestion(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && !e.shiftKey) {
                e.preventDefault();
                void ask(question);
              }
            }}
          />
          <div className="ask-actions">
            <span className="muted small">Enter to ask</span>
            {streaming ? (
              <button type="button" className="btn" onClick={() => abort.current?.abort()}>
                Stop
              </button>
            ) : (
              <button type="submit" className="btn primary" disabled={Boolean(blocked) || !question.trim()}>
                <Icon name="send" />
                Ask
              </button>
            )}
          </div>
        </form>
        {empty && !blocked && picks.length > 0 && (
          <ul className="suggestions" style={{ marginTop: 12 }} aria-label="Suggested questions">
            {picks.map((s) => (
              <li key={s} style={{ minWidth: 0 }}>
                <button type="button" className="suggestion" onClick={() => void ask(s)}>
                  {s}
                </button>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}
