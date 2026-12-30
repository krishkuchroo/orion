"""The overlay's zoom levels: Repo, Folder, file and function counts that roll up.

No JVM, no Neo4j: the envelope is hand-built and normalized by the real `normalize`.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from orion.graph import joern_adapter, overlay, pathfind, profiles, schema
from tests.test_overlay_roles import SID, Env

COUNTS = ("n_functions", "n_entry_points", "n_unguarded", "n_guard_unknown", "n_sources", "n_sinks", "n_flows")


def _env() -> Env:
    """server.js (repo root), app/routes/index.js, app/data/dao.js, and lib/empty.js with no code."""
    e = Env()
    for i, path in enumerate(("server.js", "app/routes/index.js", "app/data/dao.js", "lib/empty.js")):
        e.nodes.append({"label": "FILE", "id": 500 + i, "props": {"NAME": path}})
    e.method("s::main", "main", "server.js", 1, 9)                              # id 1
    e.method("r::show", "show", "app/routes/index.js", 1, 9)                    # id 2
    e.method("r::open", "open", "app/routes/index.js", 10, 19)                  # id 3
    e.method("d::find", "find", "app/data/dao.js", 1, 9, entry=False)           # id 4
    e.nodes.append({"label": "METHOD", "id": 90, "props": {
        "FULL_NAME": "ext:eval", "NAME": "eval", "IS_EXTERNAL": True, "FILENAME": "<empty>"}})
    e.call("get", 'app.get("/x", isLoggedIn, ctl.show)', "server.js", 2)
    e.call("get", 'app.get("/y", ctl.open)', "server.js", 3)
    frob = e.call("frob", "frob(req.body.x)", "app/routes/index.js", 4)
    log = e.call("log", "console.log(y)", "app/routes/index.js", 5)
    ev = e.call("eval", "eval(z)", "app/data/dao.js", 4)
    e.call("exec", "child.exec(q)", "app/data/dao.js", 30)                      # in no function
    wrap = e.call("wrap", "wrap(eval(z))", "app/data/dao.js", 4)                # a sink by its text only
    for method, call in ((2, frob), (2, log), (4, ev), (4, wrap)):
        e.edges.append({"label": "CONTAINS", "out": method, "in": call})
    e.flow(frob, frob, 1, "inferred")
    e.flow(frob, ev, 1, "proven")
    return e


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "shop"
    root.mkdir()
    (root / "package.json").write_text(json.dumps({"dependencies": {"express": "4"}}))
    return root


def _inputs(e):
    envelope = e.build()
    batch = joern_adapter.normalize(envelope, SID)
    pathfind.pathfind(batch, profiles.EXPRESS)
    return batch, envelope


def _plan(repo, e=None):
    return overlay.build_plan(*_inputs(e or _env()), profiles.EXPRESS, str(repo))


def _levels(plan, batch):
    """(repo row, folder path -> row, file path -> row, method full name -> row)"""
    paths = {p["uid"]: p["file_path"] for label, p in batch.nodes if label == "CpgFile"}
    return (next(p for label, p in plan.nodes if label == "Repo"),
            {p["path"]: p for label, p in plan.nodes if label == "Folder"},
            {paths[r["uid"]]: r for r in plan.file_props},
            {r["full_name"]: r for r in plan.method_props})


def _counts(row):
    return tuple(row[k] for k in COUNTS)


def test_counts_roll_up(repo):
    batch, envelope = _inputs(_env())
    top, folders, files, _ = _levels(overlay.build_plan(batch, envelope, profiles.EXPRESS, str(repo)), batch)
    for key in COUNTS:
        assert top[key] == sum(f[key] for f in files.values()), key
        # The repo is also the sum of the folders it holds directly, and a folder of its own children.
        assert top[key] == sum(folders[p][key] for p in ("", "app", "lib")), key
        assert folders["app"][key] == folders["app/data"][key] + folders["app/routes"][key], key
    assert top["name"] == "shop"
    n_flows = sum(label == "CandidateFlow" for label, _ in batch.nodes)
    assert n_flows and top["n_flows"] == n_flows
    # functions, entry points, unguarded, unknown, sources, sinks, flows
    assert _counts(files["server.js"])[:6] == (1, 1, 0, 1, 0, 0)
    assert _counts(files["app/routes/index.js"])[:6] == (2, 2, 1, 0, 1, 1)
    assert _counts(files["app/data/dao.js"])[:6] == (1, 0, 0, 0, 0, 2)      # the text-only sink is left out
    assert _counts(files["lib/empty.js"]) == (0,) * 7
    assert _counts(top)[:6] == (4, 3, 1, 1, 1, 3)


def test_sink_counts_are_sorted_json_of_name_matched_sinks(repo):
    batch, envelope = _inputs(_env())
    top, folders, files, methods = _levels(
        overlay.build_plan(batch, envelope, profiles.EXPRESS, str(repo)), batch)
    assert top["sink_counts"] == '{"code_exec": 2, "log": 1}'
    assert files["app/data/dao.js"]["sink_counts"] == '{"code_exec": 2}'
    assert folders["lib"]["sink_counts"] == "{}"
    assert methods["d::find"]["sink_counts"] == '{"code_exec": 1}'


def test_a_flow_counts_at_the_file_of_its_sink(repo):
    batch, envelope = _inputs(_env())
    _, _, files, methods = _levels(overlay.build_plan(batch, envelope, profiles.EXPRESS, str(repo)), batch)
    file_of = {p["uid"]: p["file_path"] for label, p in batch.nodes if label == "CpgCall"}
    sinks = [file_of[p["sink_uid"]] for label, p in batch.nodes if label == "CandidateFlow"]
    assert "app/data/dao.js" in sinks
    assert {path: row["n_flows"] for path, row in files.items()} == {path: sinks.count(path) for path in files}
    assert methods["d::find"]["n_flows"] == sinks.count("app/data/dao.js")


def test_method_counts(repo):
    batch, envelope = _inputs(_env())
    *_, methods = _levels(overlay.build_plan(batch, envelope, profiles.EXPRESS, str(repo)), batch)
    assert _counts(methods["r::show"])[:6] == (1, 1, 0, 0, 1, 1)
    assert _counts(methods["r::open"]) == (1, 1, 1, 0, 0, 0, 0)
    assert _counts(methods["d::find"])[:6] == (1, 0, 0, 0, 0, 1)    # `exec` is in the file, in no function
    assert methods["r::show"]["line_end"] == 9
    # Library functions are not the repo's code: no counts, so nothing can sum them by accident.
    assert methods["ext:eval"] == {"full_name": "ext:eval", "line_end": None}


def test_summary_uses_the_template(repo):
    assert overlay.SUMMARY_TEMPLATE == (
        "{n_functions} functions, {n_entry_points} entry points ({n_unguarded} unguarded, "
        "{n_guard_unknown} unknown), {n_sinks} sinks, {n_flows} flows")
    batch, envelope = _inputs(_env())
    top, folders, files, methods = _levels(
        overlay.build_plan(batch, envelope, profiles.EXPRESS, str(repo)), batch)
    rows = [top, *folders.values(), *files.values(), *(m for m in methods.values() if "summary" in m)]
    assert len(rows) == 1 + 5 + 4 + 4
    for row in rows:
        clause = overlay.ROUTES_CLAUSE.format(**row) if row["n_routes"] else ""
        assert row["summary"] == overlay.SUMMARY_TEMPLATE.format(**row) + clause
    assert files["lib/empty.js"]["summary"] == "0 functions, 0 entry points (0 unguarded, 0 unknown), 0 sinks, 0 flows"


def test_contains_edges_form_one_tree(repo):
    batch, envelope = _inputs(_env())
    plan = overlay.build_plan(batch, envelope, profiles.EXPRESS, str(repo))
    top, folders, _, _ = _levels(plan, batch)
    name = {top["uid"]: "REPO", **{f["uid"]: p + "/" for p, f in folders.items()},
            **{p["uid"]: p["file_path"] for label, p in batch.nodes if label == "CpgFile"}}
    edges = [e for e in plan.edges if e[0] == "CONTAINS"]
    assert sorted((e[1], name[e[2]["uid"]], e[3], name[e[4]["uid"]]) for e in edges) == [
        ("Folder", "/", "CpgFile", "server.js"),                # a root file hangs off the Folder with path ""
        ("Folder", "app/", "Folder", "app/data/"),
        ("Folder", "app/", "Folder", "app/routes/"),
        ("Folder", "app/data/", "CpgFile", "app/data/dao.js"),
        ("Folder", "app/routes/", "CpgFile", "app/routes/index.js"),
        ("Folder", "lib/", "CpgFile", "lib/empty.js"),
        ("Repo", "REPO", "Folder", "/"), ("Repo", "REPO", "Folder", "app/"), ("Repo", "REPO", "Folder", "lib/")]
    assert all(e[2]["scan_id"] == e[4]["scan_id"] == e[5]["scan_id"] == SID for e in edges)
    assert top["uid"] == schema.synthesize_uid(SID, "REPO", "", 0, 0, "")
    assert folders["app"]["uid"] == schema.synthesize_uid(SID, "FOLDER", "app", 0, 0, "app")


def test_no_root_folder_without_root_files_and_absolute_paths_become_relative(repo):
    e = Env()
    path = f"{repo.resolve()}/src/a.js"
    e.nodes.append({"label": "FILE", "id": 500, "props": {"NAME": path}})
    e.method("a::f", "f", path)
    link = repo.parent / "link"
    link.symlink_to(repo)
    for given in (repo, link):      # the build resolves the repo path before it runs Joern
        plan = _plan(given, e)
        assert [p["path"] for label, p in plan.nodes if label == "Folder"] == ["src"]
        assert plan.file_props[0]["n_functions"] == 1


def test_an_empty_scan_still_has_a_repo(repo):
    plan = overlay.build_plan(schema.Batch(SID), {"nodes": [], "edges": []}, profiles.GENERIC, f"{repo}/")
    assert [label for label, _ in plan.nodes] == ["Repo"] and plan.edges == []
    assert plan.nodes[0][1]["name"] == "shop"


def test_plan_is_deterministic(repo):
    batch, envelope = _inputs(_env())
    plan = overlay.build_plan(batch, envelope, profiles.EXPRESS, str(repo))
    assert plan == overlay.build_plan(batch, envelope, profiles.EXPRESS, str(repo))
    assert [r["uid"] for r in plan.file_props] == sorted(r["uid"] for r in plan.file_props)
    assert [r["full_name"] for r in plan.method_props] == sorted(r["full_name"] for r in plan.method_props)

    # Listing the inputs the other way round changes nothing either.
    batch.nodes.reverse()
    batch.edges.reverse()
    flipped = {**envelope, "nodes": envelope["nodes"][::-1], "edges": envelope["edges"][::-1]}
    assert plan == overlay.build_plan(batch, flipped, profiles.EXPRESS, str(repo))


def test_plan_does_not_depend_on_the_hash_seed(repo):
    code = ("import sys, tests.test_overlay_zoom as z, hashlib;"
            "print(hashlib.sha256(repr(z._plan(sys.argv[1])).encode()).hexdigest())")
    root = Path(__file__).resolve().parent.parent
    got = {subprocess.run([sys.executable, "-c", code, str(repo)], cwd=root, check=True, text=True,
                          capture_output=True, env={**os.environ, "PYTHONHASHSEED": seed}).stdout
           for seed in ("0", "1", "2")}
    assert len(got) == 1
