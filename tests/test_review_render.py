"""JSON, Markdown and SARIF reports (review/render.py)."""
from __future__ import annotations

import json

from orion.review import render
from orion.review.diff import KINDS, Change, ReviewDiff

META = {"id": "20261230T101500Z-1a2b3c4", "repo": "name",
        "base": {"ref": "main", "commit": "a" * 40, "scan_id": "sb"},
        "head": {"ref": "feature", "commit": "b" * 40, "scan_id": "sh"},
        "created": "2026-12-30T10:15:00+00:00", "model": None,
        "build": {"mode": "per_file", "files_parsed": 3, "files_cached": 120, "seconds": 12.4,
                  "fallback_reason": None}}
FLOW = {"flow_id": "F3", "sink_uid": "u", "steps": [{"i": 0}]}
CHANGES = [
    Change("new_flow", "high", "routes/x.js", 42, "command: routes/x.js:40 -> routes/x.js:42", "new path", FLOW, None),
    Change("unguarded_entry_point", "high", "/routes/x.js", 12, "GET /run|now", "no known guard", {"kind": "route"}, None),
    Change("new_flow", "medium", "routes/y.js", 7, "log: a -> b", "new path", FLOW, None),
    Change("new_sink", "low", "lib/z.js", 0, "sql sink: q(`x`)", "new call", {"uid": "s"}, None),
]
DIFF = ReviewDiff(CHANGES, {"unguarded_entry_point": 1, "new_flow": 2, "new_sink": 1})
EMPTY = ReviewDiff([], {})


def test_json_has_every_key_of_the_contract():
    out = render.to_json(DIFF, META)
    assert set(out) >= {"id", "repo", "base", "head", "created", "model", "build", "counts", "changes"}
    assert set(out["base"]) == {"ref", "commit", "scan_id"} and out["model"] is None
    assert set(out["build"]) == {"mode", "files_parsed", "files_cached", "seconds", "fallback_reason"}
    assert out["counts"] == DIFF.counts and [c["n"] for c in out["changes"]] == [1, 2, 3, 4]
    assert set(out["changes"][0]) == {"n", "kind", "severity", "file", "line", "title", "detail", "explanation",
                                      "flow"}
    assert out["changes"][0]["flow"]["flow_id"] == "F3" and out["changes"][1]["flow"] is None
    json.dumps(out)


def test_sarif_shape():
    out = render.to_sarif(DIFF, META)
    assert out["version"] == "2.1.0"
    run = out["runs"][0]
    assert run["tool"]["driver"]["name"] == "Orion"
    assert [r["id"] for r in run["tool"]["driver"]["rules"]] == ["orion/unguarded-entry-point", "orion/new-flow",
                                                                 "orion/new-sink"]
    assert [r["level"] for r in run["results"]] == ["error", "error", "warning", "note"]
    for r in run["results"]:
        assert len(r["locations"]) == 1
        where = r["locations"][0]["physicalLocation"]
        assert not where["artifactLocation"]["uri"].startswith("/") and where["region"]["startLine"] >= 1
        assert run["tool"]["driver"]["rules"][r["ruleIndex"]]["id"] == r["ruleId"]
    json.dumps(out)


def test_sarif_has_a_rule_for_each_kind():
    every = ReviewDiff([Change(k, "low", "a.js", 1, "t", "d", None, None) for k in KINDS], {})
    rules = render.to_sarif(every, META)["runs"][0]["tool"]["driver"]["rules"]
    assert [r["id"] for r in rules] == ["orion/" + k.replace("_", "-") for k in KINDS]


def test_markdown_for_zero_changes_is_one_line():
    assert render.to_markdown(EMPTY, META) == "Orion found no security-relevant changes between main and feature."


def test_markdown_has_a_summary_a_table_and_a_section_per_high_change():
    text = render.to_markdown(DIFF, META)
    lines = text.split("\n")
    assert lines[0].startswith("Orion found 4 security-relevant changes between main and feature")
    assert sum(1 for line in lines if line.startswith("| ") and line[2].isdigit()) == 4
    assert sum(1 for line in lines if line.startswith("### ")) == 2
    assert "GET /run\\|now" in text and "q(\\`x\\`)" in text       # repo text cannot break the table


def test_markdown_shows_an_explanation_and_warnings():
    changes = [Change("new_flow", "high", "a.js", 1, "t", "d", FLOW, None, explanation="Because <b>x</b>.")]
    text = render.to_markdown(ReviewDiff(changes, {"new_flow": 1}, ["more than 1000 flows"]), META)
    assert "Because \\<b\\>x\\</b\\>." in text and "- more than 1000 flows" in text
    only_warning = render.to_markdown(ReviewDiff([], {}, ["w"]), META)
    assert "no security-relevant changes" not in only_warning and "- w" in only_warning


def test_markdown_names_a_commit_when_there_is_no_ref():
    meta = {**META, "base": {"ref": None, "commit": "abc1234", "scan_id": "s"}}
    assert "between abc1234 and feature" in render.to_markdown(EMPTY, meta)
