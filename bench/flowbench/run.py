"""Flow benchmark: does the graph hold the flows and guards a person sees? (`python -m bench.flowbench.run`)

Builds each small case into Neo4j as its own scan, reads the graph the way an agent does (`orion.agent.tools`),
compares it with the hand-written `expected.json`, and deletes the scan. Exit code 0 always: this measures.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import tempfile
from collections import Counter
from datetime import date
from pathlib import Path

from orion import config, graph_build
from orion.agent import tools
from orion.graphdb import GraphDB

CASES = Path(__file__).resolve().parent / "cases"
MEASURED = CASES.parent / "measured.json"
LANGS = ("js", "python", "java")
PATTERNS = ("direct", "through_helper", "through_callback", "sanitized", "constant_input", "guarded_route",
            "unguarded_route")
_ALL = 1000


def expected(lang: str, pattern: str) -> dict:
    return json.loads((CASES / lang / pattern / "expected.json").read_text())


# ─────────────────────────────── what the graph has ───────────────────────────────
def _tool(ctx: tools.ToolContext, tool: str, **args) -> list[dict]:
    out = tools.call(ctx, tool, {**args, "limit": _ALL})
    problem = out.get("error") or out.get("warning") or (out["truncated"] and "more rows than the limit")
    if problem:
        raise RuntimeError(f"{tool}: {problem}")
    return out["rows"]


def _cypher(ctx: tools.ToolContext, query: str) -> list[dict]:
    out = ctx.db.run_cypher(ctx.scan_id, query, limit=10**6)
    if "error" in out:
        raise RuntimeError(out["error"])
    return out["rows"]


def _guards(ctx: tools.ToolContext, function: str) -> list[str]:
    """`guarded` of every route or entry point whose handler has this name; [] when there is none."""
    full = {r["function"] for r in _tool(ctx, "find_function", name=function) if r["name"] == function}
    return [r["guarded"] for r in _tool(ctx, "entry_points") if r["function"] in full]


def read_graph(ctx: tools.ToolContext, functions: list[str]) -> dict:
    """The facts `compare` needs, with file paths relative to the repo. `flows_to` is only for reading failures."""
    roots = [os.path.realpath(ctx.repo_path) + "/", os.path.abspath(ctx.repo_path) + "/"]

    def rel(path: str | None) -> str | None:
        for root in roots:
            path = path and path.removeprefix(root)
        return path

    # With the taint layer a source is where input is read (`reads_input`, on a call or a parameter); without it,
    # the call the old flows start at (`is_source`).
    layer = _cypher(ctx, "MATCH (r:Repo {scan_id:$scan_id}) RETURN coalesce(r.taint_layer, false) AS taint")
    if layer and layer[0]["taint"]:
        sources = _cypher(ctx, "MATCH (c:CpgCall {scan_id:$scan_id}) WHERE c.reads_input RETURN DISTINCT "
                               "c.file_path AS file, c.line AS line, c.code AS code ORDER BY file, line, code")
        sources += _cypher(ctx, "MATCH (m:CpgMethod {scan_id:$scan_id})-[:HAS_PARAM]->(p:CpgParameter {scan_id:$scan_id}) "
                                "WHERE p.reads_input RETURN DISTINCT m.file_path AS file, p.line AS line, "
                                "p.name AS code ORDER BY file, line, code")
    else:
        sources = _cypher(ctx, "MATCH (c:CpgCall {scan_id:$scan_id}) WHERE c.is_source RETURN DISTINCT "
                               "c.file_path AS file, c.line AS line, c.code AS code ORDER BY file, line, code")
    return {
        "sources": [{**r, "file": rel(r["file"])} for r in sources],
        "sinks": [{"file": rel(r["file"]), "line": r["line"], "category": r["category"], "match": r["match"],
                   "code": r["code"]} for r in _tool(ctx, "sinks", match="any")],
        "flows": [{"source_line": r["source"]["line"], "sink_line": r["sink"]["line"], "category": r["category"],
                   "sanitized": r["sanitized"]} for r in _tool(ctx, "flows")],
        "entry_points": {f: _guards(ctx, f) for f in functions},
        "flows_to": _cypher(ctx, "MATCH (a:CpgCall {scan_id:$scan_id})-[r:FLOWS_TO]->(b:CpgCall {scan_id:$scan_id}) "
                                 "RETURN DISTINCT a.line AS source_line, b.line AS sink_line, "
                                 "r.provenance AS provenance ORDER BY source_line, sink_line, provenance"),
    }


def measure(lang: str, pattern: str) -> tuple[dict | None, str | None]:
    """(the graph's facts, None), or (None, why there are none). Builds a copy of the case, so the scan never sees
    its `expected.json`, and always deletes the scan."""
    scan_id = f"flowbench-{lang}-{pattern}"
    db = GraphDB()
    temp_before = tempfile.tempdir
    try:
        with tempfile.TemporaryDirectory(prefix="orion_flowbench_") as tmp:
            repo = Path(tmp) / f"{lang}-{pattern}"
            shutil.copytree(CASES / lang / pattern, repo, ignore=shutil.ignore_patterns("expected.json"))
            tempfile.tempdir = tmp      # the build leaves its cpg.bin in a temp folder: keep it in ours
            try:
                # What `orion scan` does, without the text index.
                graph_build.build(str(repo), stream=True, scan_id=scan_id)
                functions = [e["function"] for e in expected(lang, pattern)["entry_points"]]
                return read_graph(tools.ToolContext(db, scan_id, str(repo)), functions), None
            except Exception as exc:  # noqa: BLE001 -- one case that fails must not stop the others
                return None, f"{type(exc).__name__}: {exc}"
            finally:
                tempfile.tempdir = temp_before
    finally:
        try:
            db.clear_scan(scan_id)
        except Exception as exc:  # noqa: BLE001 -- say so and go on; the next run of this case replaces the scan
            print(f"the scan {scan_id} was not deleted: {type(exc).__name__}: {exc}")
        finally:
            db.close()


# ─────────────────────────────── scoring ───────────────────────────────
def _guard_verdict(want: str, got: list[str]) -> str:
    if not got:
        return "handler_not_found"
    if set(got) == {want}:
        return "right"
    wrong = [g for g in got if g not in (want, "unknown")]
    return f"wrong_{wrong[0]}" if wrong else "unknown"


def compare(want: dict, facts: dict | None) -> list[dict]:
    """One check per expectation: {"kind", "verdict", "expected", "got"}. No facts means the case did not build."""
    out: list[dict] = []

    def add(kind: str, verdict: str, text: str, got) -> None:
        out.append({"kind": kind, "verdict": "not_built" if facts is None else verdict, "expected": text, "got": got})

    have = facts or {"sources": [], "sinks": [], "flows": [], "entry_points": {}}
    for s in want["sources"]:
        at = {f["line"] for f in have["sources"] if f["file"] == s["file"]}
        first_call = s.get("first_call_line") in at         # the first call that takes the input: Orion marks calls
        add("source", "right" if s["line"] in at else "right_first_call" if first_call else
            "other_source_line" if have["sources"] else "missing", f"source at line {s['line']}",
            f"sources at lines {sorted({f['line'] for f in have['sources']})}")
    for s in want["sinks"]:
        here = sorted({(f["category"], f["match"]) for f in have["sinks"]
                       if (f["file"], f["line"]) == (s["file"], s["line"])})
        add("sink", "right" if s["category"] in {c for c, _ in here} else "wrong_category" if here else "missing",
            f"{s['category']} sink at line {s['line']}",
            f"at that line: {', '.join(f'{c} (match {m})' for c, m in here) or 'no sink'}")
    for f in want["flows"]:
        into = [g for g in have["flows"] if g["sink_line"] == f["sink_line"]]
        exact = [g for g in into if g["source_line"] == f["source_line"]]
        first_call = [g for g in into if g["source_line"] == f.get("source_first_call_line")]
        got = f"flows into that sink start at lines {sorted({g['source_line'] for g in into})}"
        text = f"{f['expect']} from line {f['source_line']} to line {f['sink_line']}"
        if f["expect"] == "no_flow":        # nothing untrusted reaches this sink, so any flow into it is false
            add("flow", "false_flow" if into else "right", text, got)
        else:
            add("flow", "right" if exact else "right_first_call" if first_call else
                "other_source_line" if into else "missing", text, got)
        if "sanitized" in f:
            marks = {g["sanitized"] for g in exact or first_call or into}
            add("sanitized", "not_measured" if not marks else "right" if marks == {f["sanitized"]} else "wrong",
                f"sanitized {str(f['sanitized']).lower()} on that flow", f"sanitized: {sorted(marks)}")
    for e in want["entry_points"]:
        got = have["entry_points"].get(e["function"], [])
        add("guard", _guard_verdict(e["guarded"], got), f"{e['function']} guarded {e['guarded']}",
            f"guarded: {got}" if got else "handler not found")
    return out


def passed(checks: list[dict], *, either_start: bool = False, ignore_source_line: bool = False) -> bool:
    """Every expectation holds. `sanitized` is reported on its own and does not count. `either_start` also accepts a
    source, or the start of a flow, at the first call that takes the input (Krish's rule, 2026-12-30: both starts
    count). `ignore_source_line` accepts one on any line at all."""
    good = ("right",) + (("right_first_call",) if either_start or ignore_source_line else ()) \
        + (("other_source_line",) if ignore_source_line else ())
    return all(c["verdict"] in good for c in checks if c["kind"] != "sanitized")


# ─────────────────────────────── the pinned outcome ───────────────────────────────
def outcome(checks: list[dict]) -> dict:
    """What measured.json keeps of a case: whether it passes, and each expectation's verdict."""
    return {"passed": passed(checks), "passed_either_start": passed(checks, either_start=True), "expectations": {
        c["expected"]: {"held": c["verdict"] == "right", "verdict": c["verdict"]} for c in checks}}


def measured() -> dict:
    return json.loads(MEASURED.read_text())


def write_measured(results: list[dict]) -> str:
    """Pin `results`, a run of every case, as the outcome tests/test_flowbench_measured.py expects. Returns what to
    tell the user. A run with a case that did not build is not an outcome, and pins nothing."""
    broken = [f"{r['lang']}/{r['pattern']}" for r in results if r["error"]]
    if broken:
        return f"{MEASURED.name} not written: {', '.join(broken)} did not build"
    MEASURED.write_text(json.dumps({
        "measured_on": date.today().isoformat(), "orion_commit": graph_build._commit_sha(str(CASES)),
        "cases": {f"{r['lang']}/{r['pattern']}": outcome(r["checks"]) for r in results}}, indent=2) + "\n")
    return f"wrote {MEASURED}"


# ─────────────────────────────── the report ───────────────────────────────
def report(results: list[dict]) -> str:
    langs = [lang for lang in LANGS if any(r["lang"] == lang for r in results)]
    by_case = {(r["lang"], r["pattern"]): r for r in results}
    lines = []
    for title, loose in (("passes, strict: the source is the line that reads the input", {}),
                         ("passes, either start: that line or the first call that takes the input",
                          {"either_start": True}),
                         ("after the fact: passes when the line of the source is ignored (see the README)",
                          {"ignore_source_line": True})):
        lines += [title, f"{'pattern':<17} {'passes':>7}  " + " ".join(f"{lang:>7}" for lang in langs)]
        totals = Counter()
        for pattern in PATTERNS:
            ok = {lang: passed(by_case[lang, pattern]["checks"], **loose) for lang in langs}
            totals.update(ok)
            lines.append(f"{pattern:<17} {f'{sum(ok.values())}/{len(langs)}':>7}  "
                         + " ".join(f"{'pass' if ok[lang] else 'FAIL':>7}" for lang in langs))
        lines += [f"{'all':<17} {f'{totals.total()}/{len(results)}':>7}  "
                  + " ".join(f"{f'{totals[lang]}/{len(PATTERNS)}':>7}" for lang in langs), ""]

    tally = Counter((r["lang"], c["kind"], c["verdict"]) for r in results for c in r["checks"])
    lines.append("checks, one per expectation")
    for lang in langs:
        for kind in ("source", "sink", "flow", "sanitized", "guard"):
            counts = {v: n for (l, k, v), n in sorted(tally.items()) if (l, k) == (lang, kind)}
            lines.append(f"  {lang:<7} {kind:<10} " + ", ".join(f"{v} {n}" for v, n in counts.items()))
    total = Counter(c["verdict"] for r in results for c in r["checks"] if c["kind"] == "guard")
    lines += ["", f"guards: wrong-true {total['wrong_true']}, wrong-false {total['wrong_false']}, "
                  f"unknown where answered {total['unknown']}, handler not found {total['handler_not_found']}"]

    lines += ["", "failures"]
    for r in results:
        bad = [c for c in r["checks"] if c["verdict"] != "right"]
        if r["error"]:
            lines.append(f"  {r['lang']} {r['pattern']}: not built: {r['error']}")
        elif bad:
            lines.append(f"  {r['lang']} {r['pattern']}")
            lines += [f"    {c['kind']} {c['verdict']}: expected {c['expected']}; {c['got']}" for c in bad]
    return "\n".join(lines)


def _database_problem() -> str | None:
    try:
        db = GraphDB()
        try:
            db.ping()
        finally:
            db.close()
    except Exception as exc:  # noqa: BLE001 -- any reason will do
        return f"{type(exc).__name__}: {exc}"
    return None


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--lang", choices=LANGS, help="only this language")
    parser.add_argument("--json", metavar="OUT", help="also write every check and fact to this file")
    parser.add_argument("--write-measured", action="store_true",
                        help=f"pin this run's outcome in {MEASURED.name}, on purpose: a slow test compares with it")
    args = parser.parse_args()
    if args.lang and args.write_measured:
        parser.error("--write-measured needs every language: leave out --lang")
    if problem := _database_problem():
        print(f"nothing measured: no Neo4j at {config.NEO4J_URI} ({problem})")
        return
    results = []
    for lang in (args.lang,) if args.lang else LANGS:
        for pattern in PATTERNS:
            facts, error = measure(lang, pattern)
            checks = compare(expected(lang, pattern), facts)
            results.append({"lang": lang, "pattern": pattern, "passed": passed(checks), "error": error,
                            "checks": checks, "facts": facts})
            print(f"{lang} {pattern}: {'not built' if error else 'pass' if passed(checks) else 'fail'}", flush=True)
            if args.json:       # after every case, so a run that dies keeps what it measured
                Path(args.json).write_text(json.dumps(results, indent=2) + "\n")
    print("\n" + report(results))
    if args.write_measured:
        print("\n" + write_measured(results))


if __name__ == "__main__":
    main()
