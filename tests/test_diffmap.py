"""Diff parsing and line mapping inside orion (graph/diffmap.py)."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from orion.graph import diffmap

ROOT = str(Path(__file__).resolve().parent.parent)
MODULES = ("orion.graph.diffmap, orion.graph.cache, orion.graph.incremental, orion.review.identity, "
           "orion.review.diff, orion.review.render, orion.review.explain, orion.review.run")

SAMPLE_DIFF = """diff --git a/a.js b/a.js
index 111..222 100644
--- a/a.js
+++ b/a.js
@@ -3 +3,2 @@ function x() {
-  old();
+  one();
+  two();
@@ -10,0 +12,3 @@
+a
+b
+c
@@ -20,2 +24,0 @@
--- not a header
-gone
diff --git a/new file.py b/new file.py
new file mode 100644
--- /dev/null
+++ b/new file.py\t
@@ -0,0 +1,2 @@
+x
+y
diff --git a/dead.js b/dead.js
deleted file mode 100644
--- a/dead.js
+++ /dev/null
@@ -1,2 +0,0 @@
-x
-y
diff --git a/old.js b/moved.js
similarity index 90%
rename from old.js
rename to moved.js
--- a/old.js
+++ b/moved.js
@@ -5 +5 @@
-a
+b
"""

ADD_3_LINES_AFTER_LINE_10_IN_A_JS = """diff --git a/a.js b/a.js
--- a/a.js
+++ b/a.js
@@ -10,0 +11,3 @@
+one
+two
+three
"""

RENAME_A_TO_B = """diff --git a/a.js b/b.js
similarity index 100%
rename from a.js
rename to b.js
"""

DELETE_LINE_7 = """diff --git a/a.js b/a.js
--- a/a.js
+++ b/a.js
@@ -7 +6,0 @@
-gone
"""


def test_parse_matches_the_training_parser_on_the_same_diff():
    from train import diffs                      # tests may import train; orion may not
    assert diffmap.parse_u0(SAMPLE_DIFF) == diffs.parse_u0(SAMPLE_DIFF)
    assert len(diffmap.parse_u0(SAMPLE_DIFF)) == 6


def test_map_line_shifts_past_an_insertion():
    hunks = diffmap.parse_u0(ADD_3_LINES_AFTER_LINE_10_IN_A_JS)
    assert diffmap.map_line(hunks, "a.js", 5) == ("a.js", 5)
    assert diffmap.map_line(hunks, "a.js", 10) == ("a.js", 10)
    assert diffmap.map_line(hunks, "a.js", 11) == ("a.js", 14)
    assert diffmap.map_line(hunks, "a.js", 20) == ("a.js", 23)


def test_map_line_follows_a_rename():
    assert diffmap.map_line(diffmap.parse_u0(RENAME_A_TO_B), "a.js", 7) == ("b.js", 7)


def test_map_line_follows_a_rename_with_edits():
    hunks = diffmap.parse_u0(SAMPLE_DIFF)
    assert diffmap.map_line(hunks, "old.js", 9) == ("moved.js", 9)
    assert diffmap.map_line(hunks, "old.js", 5) == ("moved.js", 5)      # one line replaced by one line


def test_map_line_of_a_deleted_line_is_none():
    hunks = diffmap.parse_u0(DELETE_LINE_7)
    assert diffmap.map_line(hunks, "a.js", 7) == (None, None)
    assert diffmap.map_line(hunks, "a.js", 8) == ("a.js", 7)
    assert diffmap.map_line(hunks, "a.js", 6) == ("a.js", 6)


def test_map_line_in_a_deleted_file_is_none():
    assert diffmap.map_line(diffmap.parse_u0(SAMPLE_DIFF), "dead.js", 1) == (None, None)


def test_map_line_through_several_hunks():
    hunks = diffmap.parse_u0(SAMPLE_DIFF)
    assert diffmap.map_line(hunks, "a.js", 2) == ("a.js", 2)
    assert diffmap.map_line(hunks, "a.js", 3) == (None, None)           # one line replaced by two
    assert diffmap.map_line(hunks, "a.js", 4) == ("a.js", 5)
    assert diffmap.map_line(hunks, "a.js", 11) == ("a.js", 15)
    assert diffmap.map_line(hunks, "a.js", 22) == ("a.js", 24)
    assert diffmap.map_line(hunks, "untouched.js", 9) == ("untouched.js", 9)


def test_git_diff_runs_git_with_fixed_prefixes():
    seen = []
    assert diffmap.git_diff_u0("/r", "a1", "b2", run=lambda cmd: seen.append(cmd) or "out") == "out"
    assert seen[0][:5] == ["git", "-C", "/r", "diff", "-U0"] and seen[0][-2:] == ["a1", "b2"]
    assert "--find-renames" in seen[0]


def test_orion_does_not_import_train_or_eval():
    code = (f"import sys, {MODULES};"
            "bad = [m for m in sys.modules if m.split('.')[0] in ('train', 'eval')];"
            "print(bad); sys.exit(1 if bad else 0)")
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=ROOT,
                       env={**os.environ, "PYTHONPATH": ROOT})
    assert r.returncode == 0, r.stdout + r.stderr
