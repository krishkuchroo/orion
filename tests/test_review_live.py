"""`orion review` end to end on a small Express app (slow: runs Joern twice and writes two scans to Neo4j).

Run it on purpose, with the database up:
    ORION_LIVE_NEO4J=1 ./.venv/bin/python -m pytest tests/test_review_live.py -q -m slow
"""
from __future__ import annotations

import json

import pytest

from orion import cli
from tests.review_helpers import git

APP = """const express = require('express');
const app = express();

function isLoggedIn(req, res, next) {
  if (req.session && req.session.user) { return next(); }
  res.redirect('/login');
}

app.get('/profile', isLoggedIn, function (req, res) {
  res.send('profile');
});

require('./routes/run')(app);
app.listen(3000);
"""
RUN_BEFORE = """module.exports = function (app) {
};
"""
RUN_AFTER = """const child_process = require('child_process');

module.exports = function (app) {
  app.get('/run', function (req, res) {
    child_process.exec(req.query.cmd, function (err, out) {
      res.send(out);
    });
  });
};
"""
EXEC_LINE = 5


@pytest.mark.slow
def test_a_new_unguarded_command_route_is_reported(tmp_path, monkeypatch, live_neo4j_writes):
    repo = tmp_path / "app"
    (repo / "routes").mkdir(parents=True)
    git(repo, "init", "-q", "-b", "main")
    (repo / "package.json").write_text('{"name": "app", "dependencies": {"express": "4.18.0"}}\n')
    (repo / "app.js").write_text(APP)
    (repo / "routes" / "run.js").write_text(RUN_BEFORE)
    git(repo, "add", "."), git(repo, "commit", "-qm", "base")
    (repo / "routes" / "run.js").write_text(RUN_AFTER)
    git(repo, "commit", "-qam", "add /run")
    monkeypatch.setenv("ORION_CACHE_DIR", str(tmp_path / "cache"))
    out_dir = tmp_path / "out"

    assert cli.main(["review", "--repo", str(repo), "--base", "HEAD~1", "--head", "HEAD", "--no-model",
                     "--out", str(out_dir)]) == 0

    review = json.loads((out_dir / "review.json").read_text())
    flows = [c for c in review["changes"] if c["kind"] == "new_flow"]
    assert len(flows) == 1, review["changes"]
    assert (flows[0]["severity"], flows[0]["file"], flows[0]["line"]) == ("high", "routes/run.js", EXEC_LINE)
    entries = [c for c in review["changes"] if c["kind"] in ("unguarded_entry_point", "new_entry_point")]
    assert len(entries) == 1 and "/run" in entries[0]["title"], review["changes"]
    assert review["model"] is None and (out_dir / "report.md").exists() and (out_dir / "review.sarif").exists()
    # the same review again gates on the flow
    assert cli.main(["review", "--repo", str(repo), "--base", "HEAD~1", "--head", "HEAD", "--no-model",
                     "--out", str(tmp_path / "out2"), "--fail-on", "new_flow"]) == 3
