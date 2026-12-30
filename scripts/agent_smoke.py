"""Smoke run of the agent loop with a real local model: five fixed questions about one NodeGoat scan.

It shows that the loop runs end to end, and what the model did. It is not a quality gate, and nothing is retried: one
run per question, whatever comes out. The model is loaded once, from ORION_LLM_PATH, through `open_model`; each question
starts from an empty prompt cache and the same seed.

    NEO4J_URI=bolt://localhost:7689 ORION_LLM_PATH=<model folder> ./.venv/bin/python scripts/agent_smoke.py \\
        --scan-id <scan_id> --repo fixtures/NodeGoat --out docs/notes/agent-smoke-<date> --model-label "<which model>"

Writes `<out>.md` (the table), and in `<out>/`: `steps.jsonl` (the tool steps), `replies.jsonl` (the model's raw replies)
and `results.json`. Refuses to write over an earlier run. Do not run it with Joern or another model in memory.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from orion.agent import citations, loop, tools  # noqa: E402
from orion.agent.config import load_config  # noqa: E402
from orion.agent.models import open_model  # noqa: E402
from orion.agent.prompts import system_prompt  # noqa: E402
from orion.graphdb import GraphDB  # noqa: E402

TASK = ("Answer the user's question about this repository in a few sentences of plain prose. Cite each place in the "
        "code as file:line.")
QUESTIONS = (
    ("overview", "What does this app expose to the outside?"),
    ("lookup", "Where is validateLogin defined, and what does it do?"),
    ("unguarded", "Which routes have no known guard?"),
    ("flow", "Explain flow F0: where does its input come from, what dangerous call does it reach, and is it sanitized?"),
    ("read_code", "Read lines 50 to 100 of app/data/allocations-dao.js. What does that code do, and is it safe?"),
)


class Recorder:
    """The model, with every raw reply kept."""

    def __init__(self, model):
        self._model, self.replies = model, []

    def __getattr__(self, name):
        return getattr(self._model, name)

    def generate(self, messages, **kwargs):
        started = time.perf_counter()
        out = self._model.generate(messages, **kwargs)
        self.replies.append({"text": out.text, "prompt_tokens": out.prompt_tokens,
                             "completion_tokens": out.completion_tokens, "cached_tokens": out.cached_tokens,
                             "wall_s": round(time.perf_counter() - started, 2)})
        return out


def how_it_ended(r: loop.LoopResult, budget: loop.Budget) -> str:
    if r.stopped:
        return "stopped"
    if r.error:
        return "budget" if "tool budget" in r.error else "missteps" if "unusable replies" in r.error else "error"
    return "answer after the budget" if len(r.steps) >= budget.max_steps else "answer"


def ask(model, ctx, known_files: set[str], key: str, question: str, mx) -> tuple[dict, list[dict], list[dict]]:
    """(the measurements, the steps for the log, the raw replies)."""
    recorder, budget = Recorder(model), loop.Budget()
    model.reset_cache()
    mx.reset_peak_memory()
    messages = [{"role": "system", "content": system_prompt(tools.ALL, TASK)}, {"role": "user", "content": question}]
    started = time.perf_counter()
    r = loop.run(recorder, ctx, messages, budget=budget)
    seconds = time.perf_counter() - started
    cited = citations.check_citations(r.answer or "", r.seen_text, known_files)
    row = {"question": key, "text": question, "ended": how_it_ended(r, budget), "error": r.error, "answer": r.answer,
           "steps": len(r.steps), "tools": [s["tool"] for s in r.steps],
           "tool_errors": sum(s["error"] is not None for s in r.steps),
           "missteps": len(recorder.replies) - len(r.steps) - (r.answer is not None),
           "citations": cited, "grounded": sum(c["grounded"] for c in cited),
           "ungrounded": sum(not c["grounded"] for c in cited), "usage": r.usage, "seconds": round(seconds, 1),
           "mlx_peak_mb": round(mx.get_peak_memory() / 2**20)}
    return (row, [{"question": key, **loop.step_to_json(s)} for s in r.steps],
            [{"question": key, "n": n, **reply} for n, reply in enumerate(recorder.replies, 1)])


def table(info: dict, rows: list[dict]) -> str:
    out = [f"# Agent smoke run on NodeGoat ({info['date']})", "",
           "Five fixed questions, one run each, through `orion.agent.loop` with the default budget "
           "(`scripts/agent_smoke.py`). Not a quality gate.", "",
           f"- Model: {info['model']}", f"- Sampling: {info['sampling']}, seed {info['seed']}",
           f"- Context cap: {info['context_cap']} tokens; the model's own reply limit: {info['max_tokens']}",
           f"- Scan: `{info['scan_id']}`",
           f"- Model load: {info['load_s']} s, MLX peak {info['load_peak_mb']} MB", "",
           "| question | ended | steps | tools called | tool errors | missteps | citations grounded / ungrounded | "
           "prompt tokens (cached) | reply tokens | seconds | MLX peak MB |",
           "|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        u = r["usage"]
        out.append(f"| {r['question']} | {r['ended']} | {r['steps']} | {', '.join(r['tools']) or 'none'} | "
                   f"{r['tool_errors']} | {r['missteps']} | {r['grounded']} / {r['ungrounded']} | "
                   f"{u['prompt_tokens']} ({u['cached_tokens']}) | {u['completion_tokens']} | {r['seconds']} | "
                   f"{r['mlx_peak_mb']} |")
    return "\n".join([*out, "", "Prompt tokens are summed over the calls of a question; each call sends the whole prompt "
                      "again, and the cached part of it is not computed again.", ""])


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--scan-id", required=True)
    ap.add_argument("--repo", required=True)
    ap.add_argument("--out", required=True, help="folder for the logs; the table goes to <out>.md")
    ap.add_argument("--model-label", required=True, help="which model this is, for the table")
    args = ap.parse_args()
    out, note = Path(args.out), Path(args.out + ".md")
    if out.exists() or note.exists():
        ap.error(f"{out} or {note} is already there")
    cfg = load_config()
    if cfg.provider != "local":
        ap.error("this measures a local MLX model; unset ORION_LLM_PROVIDER")

    ctx = tools.ToolContext(GraphDB(), args.scan_id, os.path.abspath(args.repo))
    files = ctx.db.run_cypher(args.scan_id, "MATCH (f:CpgFile {scan_id:$scan_id}) RETURN f.file_path AS file", limit=100_000)
    if not files.get("rows"):
        ap.error(f"no files in scan {args.scan_id}: {files.get('error', 'is it in this Neo4j?')}")
    known_files = {r["file"] for r in files["rows"]}

    import mlx.core as mx
    started = time.perf_counter()
    model = open_model(cfg, repo_path=ctx.repo_path)
    info = {"date": time.strftime("%Y-%m-%d"), "model": args.model_label, "sampling": model.sampling, "seed": model.seed,
            "context_cap": model.context_cap, "max_tokens": model.max_tokens, "scan_id": args.scan_id,
            "load_s": round(time.perf_counter() - started, 1), "load_peak_mb": round(mx.get_peak_memory() / 2**20)}
    print("loaded", json.dumps(info), flush=True)

    out.mkdir(parents=True)
    rows: list[dict] = []
    for key, question in QUESTIONS:
        row, steps, replies = ask(model, ctx, known_files, key, question, mx)
        rows.append(row)
        for name, lines in (("steps.jsonl", steps), ("replies.jsonl", replies)):
            with open(out / name, "a", encoding="utf-8") as f:
                f.writelines(json.dumps(line, ensure_ascii=False) + "\n" for line in lines)
        (out / "results.json").write_text(json.dumps({**info, "questions": rows}, indent=1, ensure_ascii=False) + "\n")
        note.write_text(table(info, rows))
        print(json.dumps({k: v for k, v in row.items() if k != "text"}, ensure_ascii=False), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
