"""Ask a fixed set of questions about one scan through the chat runner, and write what happened.

Every question gets a fresh session and the model's cache is reset first. Nothing is retried and nothing is graded:
`summary.md` has, per question, the steps used, the seconds, whether every citation was grounded, and an empty
`correct` column for a person to fill from the question's `expect`. It is a check, not an accuracy claim.

    NEO4J_URI=bolt://localhost:7689 ORION_LLM_PATH=<model folder> ./.venv/bin/python scripts/ask_check.py \\
        --run .orion/runs/<scan_id>/<timestamp> --questions docs/notes/ask-check/questions.json \\
        --out docs/notes/ask-check/<date>

Writes in `<out>/`: `summary.md`, `results.json`, and one transcript per question in `chat/<id>.jsonl`. Refuses to
write over an earlier run. It loads the configured model: do not run it with Joern or another model in memory.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from orion.agent import chat, sessions, tools  # noqa: E402

READY_MADE = tuple(t for t in tools.ALL if t != "run_cypher")


def load_questions(path: str) -> dict:
    """The question file, checked: {"status", "repo", "questions": [{"id", "text", "expect", "tool"}]}."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("questions"), list) or not data["questions"]:
        raise ValueError(f"{path}: needs a list of questions")
    seen = set()
    for q in data["questions"]:
        if not isinstance(q, dict) or not all(isinstance(q.get(k), str) and q[k].strip() for k in ("id", "text", "expect", "tool")):
            raise ValueError(f"{path}: every question needs id, text, expect and tool")
        if q["id"] in seen:
            raise ValueError(f"{path}: the id {q['id']} is used twice")
        sessions.ChatSession(".", q["id"])        # the id names the transcript file
        seen.add(q["id"])
    return data


def grounded_text(citations: list[dict]) -> str:
    if not citations:
        return "none cited"
    loose = sum(not c.get("grounded") for c in citations)
    return "yes" if not loose else f"no ({loose} of {len(citations)} not shown)"


def row_of(question: dict, turn: dict, seconds: float) -> dict:
    """What `summary.md` and `results.json` say about one question, from the saved assistant turn."""
    steps = turn.get("steps") or []
    return {"id": question["id"], "tool": question["tool"], "text": question["text"],
            "ended": "stopped" if turn.get("stopped") else "error" if turn.get("error") else "answer",
            "steps": len(steps), "tools": [s.get("kind") for s in steps],
            "tool_errors": sum(s.get("error") is not None for s in steps), "seconds": round(seconds, 1),
            "citations": turn.get("citations") or [], "grounded": grounded_text(turn.get("citations") or []),
            "answer": turn.get("text") or "", "error": turn.get("error"), "usage": turn.get("usage")}


def summary(info: dict, rows: list[dict]) -> str:
    out = [f"# Question check on {info['repo']} ({info['date']})", "",
           f"{len(rows)} questions, one run each, through `orion.agent.chat` (`scripts/ask_check.py`). "
           "A check, not an accuracy claim: the `correct` column is filled in by a person.", "",
           f"- Model: {info['model']}", f"- Scan: `{info['scan_id']}`",
           f"- Questions: `{info['questions']}` (status: {info['status']})", "",
           "| question | meant for | tools used | steps | tool errors | seconds | ended | every citation grounded | correct |",
           "|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        out.append(f"| {r['id']} | {r['tool']} | {', '.join(str(t) for t in r['tools']) or 'none'} | {r['steps']} | "
                   f"{r['tool_errors']} | {r['seconds']} | {r['ended']} | {r['grounded']} |  |")
    return "\n".join([*out, ""])


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--run", required=True, help="a run folder with a run.json (scan id and repo)")
    ap.add_argument("--questions", required=True)
    ap.add_argument("--out", required=True, help="a new folder for the summary and the transcripts")
    ap.add_argument("--model-label", help="which model this is, for the summary (default: the model's own name)")
    args = ap.parse_args()
    out = Path(args.out)
    if out.exists():
        ap.error(f"{out} is already there")
    try:
        questions = load_questions(args.questions)
        run = json.loads((Path(args.run) / "run.json").read_text(encoding="utf-8"))
        scan_id, repo = run["scan_id"], run.get("repo") or ""
    except (OSError, ValueError, KeyError, TypeError) as exc:
        ap.error(str(exc))
    repo = os.path.abspath(repo) if repo and os.path.isdir(repo) else ""

    from orion.agent.config import load_config
    from orion.agent.models import open_model
    from orion.graphdb import GraphDB
    from orion.ui import repo as repo_files

    known_files = set(repo_files.source_files(repo)) if repo else None
    ctx = tools.ToolContext(db=GraphDB(), scan_id=scan_id, repo_path=repo)
    model = open_model(load_config(), repo_path=repo or None)
    info = {"date": time.strftime("%Y-%m-%d"), "repo": questions.get("repo", ""), "scan_id": scan_id,
            "model": args.model_label or chat.model_info(model)["name"], "questions": args.questions,
            "status": questions.get("status", "")}
    out.mkdir(parents=True)
    rows: list[dict] = []
    try:
        for q in questions["questions"]:
            if callable(getattr(model, "reset_cache", None)):
                model.reset_cache()
            session = sessions.ChatSession(str(out), q["id"])
            started = time.perf_counter()
            chat.answer(model, ctx, session, q["text"], None, lambda kind, payload: None, lambda: False,
                        known_files=known_files)
            rows.append(row_of(q, session.turns()[-1], time.perf_counter() - started))
            (out / "results.json").write_text(json.dumps({**info, "runs": rows}, indent=1, ensure_ascii=False) + "\n")
            (out / "summary.md").write_text(summary(info, rows))
            print(json.dumps({k: rows[-1][k] for k in ("id", "ended", "steps", "seconds", "grounded")}), flush=True)
    finally:
        if callable(getattr(model, "unload", None)):
            model.unload()
    return 0


if __name__ == "__main__":
    sys.exit(main())
