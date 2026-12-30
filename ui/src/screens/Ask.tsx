import { useEffect, useReducer, useRef, useState, type FormEvent } from "react";
import { AnswerStream } from "../components/AnswerStream";
import { CodeWindow } from "../components/CodeWindow";
import { Unavailable } from "../components/Problem";
import { api, ApiError, sse } from "../lib/api";
import { initialChat, reduce, type OpenAnswer } from "../lib/chat";
import { build, go } from "../lib/router";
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
  const abort = useRef<AbortController | null>(null);
  const box = useRef<HTMLTextAreaElement>(null);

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
    try {
      const onEvent = (ev: StreamEvent) => {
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
      // The stream ended. If the server never said `done` (or we stopped it), close the answer here.
      dispatch({ type: "event", ev: { event: "done", data: { stopped: control.signal.aborted } } });
    } catch (e) {
      const detailText = e instanceof ApiError ? e.detail : String(e);
      dispatch({ type: "event", ev: { event: "error", data: { text: detailText } } });
    }
  }

  function retry(index: number) {
    const q = turns[index].question;
    setTurns((old) => old.filter((_, i) => i !== index));
    void ask(q);
  }

  async function openSession(id: string) {
    try {
      const h = await api.session(run, id);
      setSession(id);
      setTurns(fromHistory(h.turns));
      setNotices([]);
    } catch {
      /* the list stays; nothing else to do */
    }
  }

  function submit(e: FormEvent) {
    e.preventDefault();
    void ask(question);
  }

  const blankAnswer: OpenAnswer = { text: "", steps: [], citations: null, final: false, error: null, stopped: false };
  const shown: Turn[] = asked === null ? turns : [...turns, { question: asked, answer: chat.answer ?? blankAnswer }];
  const earlier = (sessions.data?.sessions ?? []).filter((s) => s.id !== session);
  const empty = turns.length === 0 && asked === null;

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Ask</h1>
          <p className="lede">Ask about this repo in plain words. Answers come from the graph and the code, and name the places they rely on.</p>
        </div>
        {!empty && (
          <button
            className="btn"
            onClick={() => {
              abort.current?.abort();
              setTurns([]);
              setAsked(null);
              setNotices([]);
              setSession(newSession());
              dispatch({ type: "reset" });
            }}
          >
            New conversation
          </button>
        )}
      </div>
      <div className="ask">
        {blocked && <Unavailable what="Questions cannot be answered right now." reason={blocked} />}
        {notices.map((n) => (
          <div key={n} className="notice warn" role="status">
            <span>{n}</span>
          </div>
        ))}
        {shown.map((t, i) => {
          const live = asked !== null && i === turns.length;
          return (
            <div className="turn" key={i}>
              <p className="turn-q">{t.question}</p>
              {live && chat.loadingModel && (
                <p className="muted" role="status" style={{ marginTop: 8 }}>
                  Loading the model
                </p>
              )}
              <AnswerStream
                answer={t.answer}
                streaming={live && streaming}
                onOpen={(file, line) => setCode({ file, line })}
                onRetry={!live && (t.answer.error || t.answer.stopped) ? () => retry(i) : undefined}
              />
            </div>
          );
        })}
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
        <div>
          {finding !== undefined && (
            <p className="notice" style={{ marginBottom: 12 }}>
              <span className="wrap">
                About finding {finding}
                {pinned.data ? `: ${pinned.data.title.length > 120 ? pinned.data.title.slice(0, 120) + "…" : pinned.data.title}` : ""}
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
              <span className="muted small">Enter to ask, Shift+Enter for a new line.</span>
              {streaming ? (
                <button type="button" className="btn" onClick={() => abort.current?.abort()}>
                  Stop
                </button>
              ) : (
                <button type="submit" className="btn primary" disabled={Boolean(blocked) || !question.trim()}>
                  Ask
                </button>
              )}
            </div>
          </form>
          {empty && !blocked && (suggestions.data?.suggestions.length ?? 0) > 0 && (
            <ul className="suggestions" style={{ marginTop: 16 }} aria-label="Suggested questions">
              {suggestions.data!.suggestions.map((s) => (
                <li key={s}>
                  <button type="button" className="suggestion" onClick={() => void ask(s)}>
                    {s}
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>
        {empty && earlier.length > 0 && (
          <section>
            <h2 style={{ marginBottom: 12 }}>Earlier conversations</h2>
            <ul className="card rows">
              {earlier.map((s) => (
                <li key={s.id}>
                  <button type="button" className="flow-pick" onClick={() => void openSession(s.id)}>
                    <span className="ends clip">{s.first ?? "(no question recorded)"}</span>
                    <span className="muted small">{s.turns} messages</span>
                  </button>
                </li>
              ))}
            </ul>
          </section>
        )}
        <p className="muted small">
          <a href={build({ name: "settings" })}>Which model answers?</a>
        </p>
      </div>
    </>
  );
}
