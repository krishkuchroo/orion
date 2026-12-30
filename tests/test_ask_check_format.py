"""The question check (scripts/ask_check.py): the draft question file and the summary it writes. No model runs."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

from orion.agent import tools

ROOT = Path(__file__).resolve().parents[1]
QUESTIONS = ROOT / "docs" / "notes" / "ask-check" / "questions.json"
spec = importlib.util.spec_from_file_location("ask_check", ROOT / "scripts" / "ask_check.py")
ask_check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ask_check)


def test_the_question_file_is_a_draft_of_twelve_that_covers_every_ready_made_tool():
    data = ask_check.load_questions(str(QUESTIONS))
    assert data["status"] == "draft" and data["repo"] == "NodeGoat" and len(data["questions"]) == 12
    assert {q["tool"] for q in data["questions"]} == set(tools.ALL) - {"run_cypher"}
    assert len({q["id"] for q in data["questions"]}) == 12


@pytest.mark.parametrize("bad", [
    {"questions": []}, {"questions": [{"id": "a", "text": "t", "expect": "", "tool": "flows"}]},
    {"questions": [{"id": "a b", "text": "t", "expect": "e", "tool": "flows"}]},
    {"questions": [{"id": "a", "text": "t", "expect": "e", "tool": "flows"}] * 2}])
def test_a_broken_question_file_is_refused(tmp_path, bad):
    (tmp_path / "q.json").write_text(json.dumps(bad))
    with pytest.raises(ValueError):
        ask_check.load_questions(str(tmp_path / "q.json"))


def test_the_summary_leaves_correct_empty_and_reports_what_was_saved():
    q = {"id": "q1", "tool": "callers", "text": "who?", "expect": "x"}
    turn = {"text": "a.js:1 and b.js:2", "steps": [{"kind": "callers", "error": None}, {"kind": "read_code", "error": "no"}],
            "citations": [{"file": "a.js", "line": 1, "grounded": True}, {"file": "b.js", "line": 2, "grounded": False}],
            "stopped": False, "error": None, "usage": {"calls": 3}}
    row = ask_check.row_of(q, turn, 12.34)
    assert (row["steps"], row["tool_errors"], row["seconds"], row["ended"]) == (2, 1, 12.3, "answer")
    assert row["grounded"] == "no (1 of 2 not shown)" and ask_check.grounded_text([]) == "none cited"
    failed = ask_check.row_of(q, {"text": "", "steps": [], "citations": [], "error": "The model failed"}, 1)
    text = ask_check.summary({"repo": "NodeGoat", "date": "2026-12-30", "model": "m", "scan_id": "s",
                              "questions": "q.json", "status": "draft"}, [row, failed])
    lines = text.splitlines()
    assert lines[-1] == "| q1 | callers | none | 0 | 0 | 1 | error | none cited |  |"
    assert lines[-2] == "| q1 | callers | callers, read_code | 2 | 1 | 12.3 | answer | no (1 of 2 not shown) |  |"
    assert "status: draft" in text and "not an accuracy claim" in text
