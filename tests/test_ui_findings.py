"""Findings view models: CLI-identical ranking, and locations taken only from text that names a real file."""
import dataclasses
import json
import os
import re

from orion import report
from orion.contracts import Lead, Verdict
from orion.ui import findings

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APISERVER = json.load(open(os.path.join(ROOT, "examples", "apiserver", "verdicts.json")))
KNOWN = {"pkg/server/egressselector/egress_selector.go", "pkg/server/secure_serving.go",
         "pkg/authentication/token/tokenfile/tokenfile.go", "pkg/cel/library/regex.go",
         "pkg/a/util.go", "pkg/b/util.go"}


def _v(index, decision, centrality=0.0, **lead):
    base = dict(index=index, shape="A", text=f"lead {index}", evidence="", confidence="LOW")
    base.update(lead)
    return dataclasses.asdict(Verdict(Lead(**base), decision, "why", "seen", centrality))


def test_rank_matches_report_render():
    vs = [_v(0, "REJECT"), _v(1, "CONFIRM", 0.1), _v(2, "ERROR"), _v(3, "CONFIRM", 0.9), _v(4, "INCONCLUSIVE")]
    objs = [Verdict(Lead(**v["lead"]), v["decision"], v["reason"], v["evidence"], v["sink_centrality"]) for v in vs]
    cli_order = [int(m) for m in re.findall(r"^\[\w+\] lead (\d+) ", report.render(objs), re.M)]
    assert [v["lead"]["index"] for v in findings.rank(vs)] == cli_order == [3, 1, 4, 0, 2]


def test_locations_from_real_apiserver_lead():
    locs = findings.extract_locations(APISERVER[0]["lead"]["text"], KNOWN)
    assert {"file": "pkg/server/egressselector/egress_selector.go", "line": 300} in [
        {"file": l["file"], "line": l["line"]} for l in locs]
    assert any(l["file"] == "pkg/server/secure_serving.go" and l["line"] == 46 for l in locs)


def test_repo_prefix_is_stripped_to_a_known_file():
    text = "fixtures/kubernetes/staging/src/k8s.io/apiserver/pkg/authentication/token/tokenfile/tokenfile.go:93-98 (x)"
    assert findings.extract_locations(text, KNOWN) == [
        {"file": "pkg/authentication/token/tokenfile/tokenfile.go", "line": 93, "end_line": 98,
         "raw": "fixtures/kubernetes/staging/src/k8s.io/apiserver/pkg/authentication/token/tokenfile/tokenfile.go:93-98"}]


def test_unknown_file_dropped():
    assert findings.extract_locations("see src/nope/missing.go:12 for details", KNOWN) == []


def test_slash_separated_lines():
    locs = findings.extract_locations("regex.go:116/127/130 `test -e`", KNOWN)
    assert [(l["file"], l["line"]) for l in locs] == [("pkg/cel/library/regex.go", n) for n in (116, 127, 130)]


def test_line_words_after_file():
    locs = findings.extract_locations("secure_serving.go line 46 pins it; regex.go (lines 148 and 172) call", KNOWN)
    assert [(l["file"], l["line"]) for l in locs] == [
        ("pkg/server/secure_serving.go", 46), ("pkg/cel/library/regex.go", 148), ("pkg/cel/library/regex.go", 172)]


def test_file_without_line_kept_with_none():
    assert findings.extract_locations("defined in pkg/server/secure_serving.go somewhere", KNOWN) == [
        {"file": "pkg/server/secure_serving.go", "line": None, "raw": "pkg/server/secure_serving.go"}]


def test_ambiguous_basename_dropped():
    assert findings.extract_locations("util.go:10", KNOWN) == []


def test_known_files_none_keeps_nothing():
    assert findings.extract_locations("pkg/server/secure_serving.go:46", None) == []


def test_duplicates_collapsed():
    locs = findings.extract_locations("regex.go:148 and again regex.go:148", KNOWN)
    assert len(locs) == 1


def test_extract_cypher():
    text = ("Query: MATCH (c:CpgCall {scan_id}) WHERE c.name = 'ConstantTimeCompare' -> row_count: 0. "
            "Then `MATCH (d:Dependency {scan_id:$scan_id}) RETURN d.name, d.version ORDER BY name` returned 3. "
            "MATCH (x) RETURN x -- returned one")
    assert findings.extract_cypher(text) == [
        "MATCH (c:CpgCall {scan_id}) WHERE c.name = 'ConstantTimeCompare'",
        "MATCH (d:Dependency {scan_id:$scan_id}) RETURN d.name, d.version ORDER BY name",
        "MATCH (x) RETURN x"]


def test_lm_lead_uses_structured_fields():
    v = _v(0, "INCONCLUSIVE", shape="LM", file="app/a.py", line=12, function="f", cwe="CWE-89",
           source_uid="a" * 40, sink_uid="b" * 40, path=[{"file": "app/a.py", "line": 3, "role": "source"}])
    v["reason"] = "unverified (engine=lm)"   # what cli.lm_verdicts writes: no verifier ran
    view = findings.to_view(v, 1, set())
    assert (view["file"], view["line"], view["cwe"], view["function"]) == ("app/a.py", 12, "CWE-89", "f")
    assert view["anchored"] is True and view["verified"] is False and view["n"] == 1 and view["index"] == 0


def test_claude_lead_falls_back_to_first_location():
    view = findings.to_view(APISERVER[0], 1, KNOWN)
    assert view["file"] == "pkg/server/egressselector/egress_selector.go" and view["line"] == 300
    assert view["anchored"] is False and view["cwe"] is None and view["verified"] is True
    assert view["decision"] == "CONFIRM" and view["reason"] == APISERVER[0]["reason"]
    assert view["cypher"] and view["cypher"][0].startswith("MATCH (c:CpgCall")
    assert len(view["title"]) <= 140


def test_error_verdict_view():
    v = _v(2, "ERROR")
    v["reason"] = "verifier call failed: claude -p exited 1"
    view = findings.to_view(v, 3, set())
    assert view["decision"] == "ERROR" and view["reason"].startswith("verifier call failed") and view["verified"] is False


def test_views_are_ranked_and_numbered():
    views = findings.views(APISERVER, KNOWN)
    assert [v["n"] for v in views] == list(range(1, 9))
    assert [v["decision"] for v in views] == ["CONFIRM"] * 5 + ["REJECT"] * 3


def test_malformed_verdict_does_not_crash():
    views = findings.views([{"decision": "CONFIRM"}, {"lead": "x", "decision": None}], set())
    assert len(views) == 2 and views[0]["claim"] == ""
