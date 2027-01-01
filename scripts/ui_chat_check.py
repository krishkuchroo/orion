"""THROWAWAY spike: can orion-lm / orion-lm-base hold an Interrogate-style chat?

Same 5 questions to one model (argv[1]) over the kubernetes apiserver scan. The model may reply with one
JSON tool action (run_cypher / read_code, the trained format) or with a plain-prose answer. Unconstrained
decoding. Every number written is measured; nothing is estimated.
"""
import json
import re
import sys
import time

from orion.graphdb import GraphDB
from orion.lm import format as fmt
from orion.lm import model as lm_model
from orion.lm import tools

SCAN = "b04d0891350f5826b6f57432c2c92a4229a1ff22"
REPO = "fixtures/kubernetes/staging/src/k8s.io/apiserver"
MAX_TOOLS = 6

SYSTEM = (
    "You are Orion, a code-security analyst. A user is asking you about a repository that Orion has "
    "scanned into a code graph in Neo4j. Answer their question truthfully, using the graph and the source.\n\n"
    "GRAPH SCHEMA\n" + fmt.schema_card_text() + "\n\n"
    "HOW TO REPLY\n"
    "To look something up, reply with exactly one JSON object and nothing else:\n"
    '  {"action":"run_cypher","query":"<read-only Cypher; every node pattern carries {scan_id:$scan_id}>"}\n'
    '  {"action":"read_code","file":"<repo-relative path>","start":<int>,"end":<int>}\n'
    "The result arrives in the next turn as RESULT: ... (or ERROR: ...).\n"
    "When you know the answer, reply in plain English (not JSON). Cite every code location as file:line. "
    "Only state what a RESULT showed you; if you could not find out, say so."
)

FLOW = (
    "CONTEXT (the finding being discussed): candidate flow F3, sink_category=code_exec\n"
    "  [source] pkg/admission/testing/celtest/admission_test.go:694 in celtest.AdmissionPolicy.<init>\n"
    "  [step] pkg/admission/testing/celtest/evaluator.go:397 in celtest.Evaluator.preparePolicyEvaluation: "
    "e.preparePolicyEvaluation(policy, input)\n"
    "  [step] pkg/admission/testing/celtest/evaluator.go:407: state.compiler.CompileCondition(accessors, "
    "state.decls, e.expressionMode())\n"
    "  [sink] pkg/admission/testing/celtest/evaluator.go:408: conditionEvaluator.CompilationErrors()\n\n"
)

QUESTIONS = [
    FLOW + "How does input reach the sink at pkg/admission/testing/celtest/evaluator.go:408?",
    "Is the call on line 407 of pkg/admission/testing/celtest/evaluator.go reachable from an entry point?",
    "Show me every caller of preparePolicyEvaluation.",
    "How many candidate flows does this scan have, and in which sink categories?",
    FLOW + "Read the code around the sink and tell me in a few sentences whether this is a real, "
           "exploitable vulnerability and why.",
]

CITE = re.compile(r"[\w./-]+\.(?:go|py|js|ts|java):\d+")


def ask(m, db, question):
    messages = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": question}]
    steps, seen_text = [], question
    m.reset_cache()
    t_q = time.perf_counter()
    answer = None
    for _ in range(MAX_TOOLS + 1):
        if len([s for s in steps if s["kind"] in ("run_cypher", "read_code")]) >= MAX_TOOLS:
            messages.append({"role": "user", "content": "Tool budget reached. Answer now in plain English."})
        t0 = time.perf_counter()
        try:
            res = m.generate(messages, constrain=False)
        except lm_model.ContextOverflow as exc:
            steps.append({"kind": "context_overflow", "error": str(exc)})
            break
        wall = time.perf_counter() - t0
        messages.append({"role": "assistant", "content": res.text})
        action = fmt.parse_action(res.text)
        if action is None:  # v2: also accept ONE action embedded in prose (the base model narrates first)
            i = res.text.rfind('{"action"')
            if i >= 0:
                try:
                    action, _ = json.JSONDecoder().raw_decode(res.text[i:])
                except ValueError:
                    action = None
        base = {"wall_s": round(wall, 2), "prompt_tokens": res.prompt_tokens,
                "completion_tokens": res.completion_tokens, "cached_tokens": res.cached_tokens}
        if action is None or action.get("action") not in ("run_cypher", "read_code"):
            kind = "answer" if action is None else f"unexpected_action:{action.get('action')}"
            steps.append({"kind": kind, "text": res.text, **base})
            answer = res.text
            break
        if action["action"] == "run_cypher":
            result = tools.run_cypher(db, SCAN, str(action.get("query") or ""), limit=15)
            steps.append({"kind": "run_cypher", "query": action.get("query"), "error": result.get("error"),
                          "row_count": result.get("row_count"), **base})
        else:
            result = tools.read_code(REPO, action.get("file"), action.get("start"), action.get("end"))
            steps.append({"kind": "read_code", "file": action.get("file"), "start": action.get("start"),
                          "end": action.get("end"), "error": result.get("error"), **base})
        msg = fmt.tool_result_message(action, result)
        seen_text += "\n" + msg["content"]
        messages.append(msg)
    cites = CITE.findall(answer or "")
    # A citation is "grounded" when its file AND line number both appeared in the question or a RESULT.
    grounded = [c for c in cites if c.rsplit(":", 1)[0].split("/")[-1] in seen_text
                and re.search(rf"\b{c.rsplit(':', 1)[1]}\b", seen_text)]
    return {"question": question, "steps": steps, "answer": answer, "citations": cites,
            "grounded_citations": grounded, "wall_s": round(time.perf_counter() - t_q, 2)}


def main():
    path, out = sys.argv[1], sys.argv[2]
    t0 = time.perf_counter()
    m = lm_model.load(path, constrain=False, max_tokens=700, context_cap=8000)
    load_s = round(time.perf_counter() - t0, 2)
    db = GraphDB()
    results = []
    try:
        for q in QUESTIONS:
            r = ask(m, db, q)
            results.append(r)
            print(f"--- {r['wall_s']}s, {len(r['steps'])} steps\nQ: {q[-110:]}\n"
                  + "\n".join(f"  [{s['kind']}] {s.get('query') or s.get('file') or ''} "
                              f"{'ERR ' + str(s['error'])[:160] if s.get('error') else ''}"
                              f"{' rows=' + str(s['row_count']) if s.get('row_count') is not None else ''}"
                              for s in r["steps"])
                  + f"\nA: {r['answer']}\n", flush=True)
    finally:
        db.close()
    json.dump({"model": path, "load_s": load_s, "results": results}, open(out, "w"), indent=2, default=str)


if __name__ == "__main__":
    main()
