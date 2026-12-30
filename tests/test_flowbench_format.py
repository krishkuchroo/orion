"""The flow benchmark's format and scoring. No Joern, no Neo4j, no model."""
from __future__ import annotations

import json

import pytest

from bench.flowbench import run
from orion.graph import joern_adapter, pathfind, profiles

SOURCE = {"js": ".js", "python": ".py", "java": ".java"}
FRONTEND = {"js": "jssrc", "python": "pythonsrc", "java": "javasrc"}
PACK = {"js": "express", "python": "flask", "java": "spring"}
ROUTE_PATTERNS = {"guarded_route": "true", "unguarded_route": "false"}
CASES = [(lang, pattern) for lang in run.LANGS for pattern in run.PATTERNS]


def test_all_21_cases_and_no_others():
    assert set(run.PATTERNS) == {"direct", "through_helper", "through_callback", "sanitized", "constant_input",
                                 "guarded_route", "unguarded_route"}
    found = {(p.parent.parent.name, p.parent.name) for p in run.CASES.glob("*/*/expected.json")}
    assert found == set(CASES) and len(found) == 21


@pytest.mark.parametrize("lang,pattern", CASES)
def test_format(lang, pattern):
    folder = run.CASES / lang / pattern
    data = json.loads((folder / "expected.json").read_text())
    # `note` is the one key the brief's schema does not have: why the answer is what it is.
    assert set(data) == {"status", "pattern", "note", "sources", "sinks", "flows", "entry_points"}
    assert data["status"] == "draft" and data["pattern"] == pattern and data["note"]

    code = [p for p in folder.iterdir() if p.suffix == SOURCE[lang]]
    assert len(code) == 1       # flows name lines, not files, so a case has one source file
    lines = code[0].read_text().splitlines()
    assert len(lines) < 40

    def real(line):
        return type(line) is int and 1 <= line <= len(lines) and any(c.isalnum() for c in lines[line - 1])

    for s in data["sources"]:
        # `first_call_line` is optional: the line of the first call that takes the input, read from the source.
        assert set(s) - {"first_call_line"} == {"file", "line"} and s["file"] == code[0].name and real(s["line"]), s
        assert real(s.get("first_call_line", s["line"])), s
    for s in data["sinks"]:
        assert set(s) == {"file", "line", "category"} and s["file"] == code[0].name and real(s["line"]), s
        assert s["category"] in pathfind._SINK_SEVERITY
    for f in data["flows"]:
        # `sanitized` is optional: whether a known sanitizer is on the path. It is reported apart from the pass rate.
        assert set(f) - {"sanitized", "source_first_call_line"} == {"source_line", "sink_line", "expect"}, f
        assert f.get("source_first_call_line") in {s.get("first_call_line") for s in data["sources"]}, f
        assert f["expect"] in ("flow", "no_flow") and type(f.get("sanitized", True)) is bool
        assert f["source_line"] in {s["line"] for s in data["sources"]}
        assert f["sink_line"] in {s["line"] for s in data["sinks"]}
    for e in data["entry_points"]:
        assert set(e) == {"function", "guarded"} and e["guarded"] in ("true", "false", "unknown")
        assert e["function"] in code[0].read_text()

    if pattern in ROUTE_PATTERNS:
        assert [e["guarded"] for e in data["entry_points"]] == [ROUTE_PATTERNS[pattern]] and not data["flows"]
    else:
        assert [f["expect"] for f in data["flows"]] == ["no_flow" if pattern == "constant_input" else "flow"]
        assert data["flows"][0].get("sanitized") is (True if pattern == "sanitized" else None)


@pytest.mark.parametrize("lang,pattern", CASES)
def test_marker_picks_the_language_and_pack(lang, pattern):
    folder = run.CASES / lang / pattern
    assert [m[1] for m in joern_adapter.detect_language_markers(folder)] == [FRONTEND[lang]]
    assert [p.name for p in profiles.detect_packs(folder)] == [PACK[lang]]


def test_readme_says_draft():
    assert "draft until Krish reviews" in (run.CASES.parent / "README.md").read_text()


# ─────────────────────────────── scoring ───────────────────────────────
def _expected(**over):
    return {"sources": [{"file": "a.js", "line": 3}], "sinks": [{"file": "a.js", "line": 5, "category": "sql"}],
            "flows": [{"source_line": 3, "sink_line": 5, "expect": "flow"}], "entry_points": [], **over}


def _facts(**over):
    return {"sources": [{"file": "a.js", "line": 3}],
            "sinks": [{"file": "a.js", "line": 5, "category": "sql", "match": "name"}],
            "flows": [{"source_line": 3, "sink_line": 5, "sanitized": False}], "entry_points": {}, **over}


def _verdicts(expected, facts):
    return [(c["kind"], c["verdict"]) for c in run.compare(expected, facts)]


def test_everything_right_passes():
    checks = run.compare(_expected(), _facts())
    assert [c["verdict"] for c in checks] == ["right"] * 3 and run.passed(checks)


def test_a_missing_fact_or_another_category_fails():
    assert _verdicts(_expected(), _facts(sources=[], sinks=[], flows=[])) == [
        ("source", "missing"), ("sink", "missing"), ("flow", "missing")]
    other = [{"file": "a.js", "line": 5, "category": "log", "match": "text"}]
    checks = run.compare(_expected(), _facts(sinks=other))
    assert checks[1]["verdict"] == "wrong_category" and not run.passed(checks)


def test_a_flow_from_another_line_fails_under_its_own_verdict():
    facts = _facts(flows=[{"source_line": 5, "sink_line": 5, "sanitized": False}])
    assert _verdicts(_expected(), facts)[2] == ("flow", "other_source_line")


def test_no_flow_fails_when_any_flow_ends_at_the_sink():
    expected = _expected(flows=[{"source_line": 3, "sink_line": 5, "expect": "no_flow"}])
    assert _verdicts(expected, _facts(flows=[]))[2] == ("flow", "right")
    facts = _facts(flows=[{"source_line": 5, "sink_line": 5, "sanitized": False}])
    assert _verdicts(expected, facts)[2] == ("flow", "false_flow")


def test_sanitized_is_reported_and_does_not_count():
    expected = _expected(flows=[{"source_line": 3, "sink_line": 5, "expect": "flow", "sanitized": True}])
    checks = run.compare(expected, _facts())
    assert (checks[3]["kind"], checks[3]["verdict"]) == ("sanitized", "wrong") and run.passed(checks)
    assert _verdicts(expected, _facts(flows=[]))[3] == ("sanitized", "not_measured")


@pytest.mark.parametrize("want,got,verdict", [
    ("true", ["true"], "right"), ("false", ["false"], "right"),
    ("true", ["unknown"], "unknown"), ("false", ["unknown"], "unknown"),
    ("true", ["false"], "wrong_false"), ("false", ["true"], "wrong_true"),
    ("true", ["true", "false"], "wrong_false"), ("true", ["true", "unknown"], "unknown"),
    ("unknown", ["true"], "wrong_true"), ("true", [], "handler_not_found")])
def test_guard_verdicts(want, got, verdict):
    expected = _expected(sources=[], sinks=[], flows=[], entry_points=[{"function": "h", "guarded": want}])
    checks = run.compare(expected, _facts(entry_points={"h": got}))
    assert [c["verdict"] for c in checks] == [verdict] and run.passed(checks) is (verdict == "right")


def test_a_case_that_did_not_build_fails_every_check():
    checks = run.compare(_expected(), None)
    assert {c["verdict"] for c in checks} == {"not_built"} and not run.passed(checks)


def test_a_case_can_pass_apart_from_where_the_source_is_marked():
    facts = _facts(sources=[{"file": "a.js", "line": 5}],
                   flows=[{"source_line": 5, "sink_line": 5, "sanitized": False}])
    checks = run.compare(_expected(), facts)
    assert not run.passed(checks) and run.passed(checks, ignore_source_line=True)
    checks = run.compare(_expected(), {**facts, "sources": []})
    assert not run.passed(checks, ignore_source_line=True)      # no source at all is still a failure
    checks = run.compare(_expected(), {**facts, "flows": []})
    assert not run.passed(checks, ignore_source_line=True)


def test_either_start_accepts_the_first_call_and_nothing_else():
    expected = _expected(sources=[{"file": "a.js", "line": 3, "first_call_line": 4}],
                         flows=[{"source_line": 3, "sink_line": 5, "expect": "flow", "source_first_call_line": 4}])
    at_call = _facts(sources=[{"file": "a.js", "line": 4}], flows=[{"source_line": 4, "sink_line": 5, "sanitized": False}])
    checks = run.compare(expected, at_call)
    assert [(c["kind"], c["verdict"]) for c in checks] == [("source", "right_first_call"), ("sink", "right"),
                                                            ("flow", "right_first_call")]
    assert not run.passed(checks) and run.passed(checks, either_start=True)
    assert run.outcome(checks)["passed"] is False and run.outcome(checks)["passed_either_start"] is True
    assert run.passed(run.compare(expected, _facts()), either_start=True)          # the reading line still counts
    elsewhere = _facts(sources=[{"file": "a.js", "line": 5}], flows=[{"source_line": 5, "sink_line": 5, "sanitized": False}])
    checks = run.compare(expected, elsewhere)
    assert not run.passed(checks, either_start=True) and run.passed(checks, ignore_source_line=True)
    assert not run.passed(run.compare(_expected(), at_call), either_start=True)    # a case with no first-call line


# ─────────────────────────────── reading the graph ───────────────────────────────
def test_read_graph_finds_the_handler_by_name_and_makes_paths_relative(monkeypatch, tmp_path):
    rows = {
        "find_function": [{"function": "a.js::program:list", "name": "list"},
                          {"function": "a.js::program:listAll", "name": "listAll"}],
        "entry_points": [{"function": "a.js::program:list", "guarded": "true"},
                         {"function": "a.js::program:listAll", "guarded": "false"},
                         {"function": None, "guarded": "unknown"}],
        "sinks": [{"file": f"{tmp_path}/a.js", "line": 5, "category": "sql", "match": "name", "code": "q()"}],
        "flows": [{"source": {"line": 3}, "sink": {"line": 5}, "category": "sql", "sanitized": False}]}

    def call(ctx, name, args):
        assert set(args) <= set(run.tools.REGISTRY[name].params)
        return {"rows": rows[name], "truncated": False}

    class DB:
        def run_cypher(self, scan_id, query, limit):
            return {"rows": []}

    monkeypatch.setattr(run.tools, "call", call)
    facts = run.read_graph(run.tools.ToolContext(DB(), "s", str(tmp_path)), ["list", "gone"])
    assert facts["entry_points"] == {"list": ["true"], "gone": []}
    assert facts["sinks"][0]["file"] == "a.js"
    assert facts["flows"] == [{"source_line": 3, "sink_line": 5, "category": "sql", "sanitized": False}]


def test_the_report_counts_wrong_guards_apart():
    guard = _expected(sources=[], sinks=[], flows=[], entry_points=[{"function": "h", "guarded": "false"}])
    results = [{"lang": "js", "pattern": p, "error": None,
                "checks": run.compare(guard, _facts(entry_points={"h": ["true"]}))
                if p == "unguarded_route" else run.compare(_expected(), _facts())} for p in run.PATTERNS]
    text = run.report(results)
    assert "wrong-true 1, wrong-false 0" in text and "6/7" in text
    assert "expected h guarded false; guarded: ['true']" in text


# ─────────────────────────────── the pinned outcome ───────────────────────────────
def test_measured_has_every_case_and_expectation_and_no_others():
    measured = run.measured()
    assert set(measured) == {"measured_on", "orion_commit", "cases"}
    assert set(measured["cases"]) == {f"{lang}/{pattern}" for lang, pattern in CASES}
    for lang, pattern in CASES:
        case = measured["cases"][f"{lang}/{pattern}"]
        checks = run.compare(run.expected(lang, pattern), None)
        assert set(case) == {"passed", "passed_either_start", "expectations"}
        assert list(case["expectations"]) == [c["expected"] for c in checks]
        for c, e in zip(checks, case["expectations"].values()):
            assert set(e) == {"held", "verdict"} and e["held"] is (e["verdict"] == "right")
            assert e["verdict"] != "not_built"
            c["verdict"] = e["verdict"]
        assert case["passed"] is run.passed(checks)
        assert case["passed_either_start"] is run.passed(checks, either_start=True)


def _results(facts, error=None):
    checks = run.compare(_expected(), facts)
    return [{"lang": "js", "pattern": "direct", "error": error, "checks": checks, "facts": facts}]


def test_write_measured_pins_a_full_run_and_refuses_one_that_did_not_build(monkeypatch, tmp_path):
    monkeypatch.setattr(run, "MEASURED", tmp_path / "measured.json")
    assert "not written" in run.write_measured(_results(None, "no Joern"))
    assert not run.MEASURED.exists()
    run.write_measured(_results(_facts(flows=[])))
    assert run.measured()["cases"] == {"js/direct": {"passed": False, "passed_either_start": False, "expectations": {
        "source at line 3": {"held": True, "verdict": "right"},
        "sql sink at line 5": {"held": True, "verdict": "right"},
        "flow from line 3 to line 5": {"held": False, "verdict": "missing"}}}}


def test_write_measured_needs_every_language(monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["run", "--lang", "js", "--write-measured"])
    with pytest.raises(SystemExit):
        run.main()
    assert "leave out --lang" in capsys.readouterr().err
