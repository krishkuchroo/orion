"""Matching calls across two scans (review/identity.py)."""
from __future__ import annotations

import pytest

from orion.graph import diffmap
from orion.review import identity
from tests.test_diffmap import ADD_3_LINES_AFTER_LINE_10_IN_A_JS, DELETE_LINE_7, RENAME_A_TO_B


def call(uid, file, line, name, code=None, column=1):
    return {"uid": uid, "file": file, "line": line, "column": column, "name": name, "code": code or f"{name}()"}


def test_an_unchanged_call_matches():
    assert identity.match_calls([call("b1", "a.js", 4, "exec")], [call("h1", "a.js", 4, "exec")], []) == {"b1": "h1"}


def test_a_call_below_an_insertion_matches_at_its_shifted_line():
    hunks = diffmap.parse_u0(ADD_3_LINES_AFTER_LINE_10_IN_A_JS)
    head = [call("h1", "a.js", 23, "exec"), call("h2", "a.js", 20, "exec")]
    assert identity.match_calls([call("b1", "a.js", 20, "exec")], head, hunks) == {"b1": "h1"}


def test_a_call_in_a_renamed_file_matches():
    hunks = diffmap.parse_u0(RENAME_A_TO_B)
    assert identity.match_calls([call("b1", "a.js", 7, "exec")], [call("h1", "b.js", 7, "exec")], hunks) == {"b1": "h1"}


def test_a_deleted_call_is_unmatched():
    hunks = diffmap.parse_u0(DELETE_LINE_7)
    assert identity.match_calls([call("b1", "a.js", 7, "exec")], [call("h1", "a.js", 9, "exec")], hunks) == {}


def test_a_different_name_does_not_match():
    assert identity.match_calls([call("b1", "a.js", 4, "exec")], [call("h1", "a.js", 4, "eval")], []) == {}


def test_two_calls_on_one_line_pair_up_by_code():
    base = [call("b1", "a.js", 4, "get", "a.get(1)", 3), call("b2", "a.js", 4, "get", "b.get(2)", 20)]
    head = [call("h2", "a.js", 4, "get", "b.get(2)", 3), call("h1", "a.js", 4, "get", "a.get(1)", 20)]
    assert identity.match_calls(base, head, []) == {"b1": "h1", "b2": "h2"}


def test_same_code_pairs_up_by_column_and_each_head_call_once():
    base = [call("b1", "a.js", 4, "f", "f()", 3), call("b2", "a.js", 4, "f", "f()", 9), call("b3", "a.js", 4, "f", "f()", 15)]
    head = [call("h2", "a.js", 4, "f", "f()", 9), call("h1", "a.js", 4, "f", "f()", 3)]
    out = identity.match_calls(base, head, [])
    assert out["b1"] == "h1" and out["b2"] == "h2" and len(out) == 2


def test_a_call_on_a_rewritten_line_is_found_in_the_lines_that_replaced_it():
    hunks = [{"file": "a.js", "old_file": "a.js", "old_start": 5, "old_end": 5, "new_start": 5, "new_end": 7}]
    head = [call("h1", "a.js", 6, "exec", "exec(cmd, cb)"), call("h9", "a.js", 30, "exec")]
    assert identity.match_calls([call("b1", "a.js", 5, "exec", "exec(cmd)")], head, hunks) == {"b1": "h1"}


def test_function_key_survives_a_rename():
    hunks = diffmap.parse_u0(RENAME_A_TO_B)
    base = {"file": "a.js", "function": "a.js::program:login"}
    head = {"file": "b.js", "function": "b.js::program:login"}
    assert identity.function_key(base, hunks) == identity.function_key(head) == ("b.js", "::program:login")
    assert identity.function_key({"file": "x.py", "function": None}) == ("x.py", "")


class _Db:
    def __init__(self, n, error=None):
        self.n, self.error, self.queries = n, error, []

    def run_cypher(self, scan_id, query, limit=50, **_):
        self.queries.append(query)
        if self.error:
            return {"error": self.error}
        skip = int(query.split("SKIP ")[1].split()[0])
        rows = [call(f"u{i}", "a.js", i, "f") for i in range(skip, min(self.n, skip + limit))]
        return {"row_count": len(rows), "rows": rows}


def test_call_rows_reads_every_page():
    db = _Db(2300)
    assert len(identity.call_rows(db, "s")) == 2300 and len(db.queries) == 3
    assert all("{scan_id:$scan_id}" in q for q in db.queries)


def test_call_rows_raises_when_the_database_refuses():
    with pytest.raises(RuntimeError, match="boom"):
        identity.call_rows(_Db(5, error="boom"), "s")
