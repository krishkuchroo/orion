"""The overlay writer: what it adds to a persisted scan, what it takes away again, and what it hides.

The first half needs no database. The live half builds NodeGoat into a throwaway scan and is opt-in
(ORION_LIVE_NEO4J=1): counts are compared with what Neo4j holds, not with what the writer says.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from orion import config, graph_build, graphdb, mcp_server, strategies
from orion.graph import joern_adapter, overlay, overlay_store, pathfind, persist, profiles, scans, schema
from tests.test_overlay_roles import SID, Env
from tests.test_scan_record import repo  # noqa: F401 -- fixture: Express repo + tiny Joern envelope
from tests.test_schema_contract import _described

KEYS = {"method_props": ("CpgMethod", "full_name"), "call_props": ("CpgCall", "uid"),
        "file_props": ("CpgFile", "uid"), "entry_props": ("EntryPoint", "uid"),
        "flow_props": ("CandidateFlow", "uid")}


# ─────────────────────────────── no database ───────────────────────────────
def _node_row(label, prop):
    return {"nodeType": f":`{label}`", "nodeLabels": [label], "propertyName": prop,
            "propertyTypes": ["String"], "mandatory": False}


def _rel_row(rtype, prop):
    return {"relType": f":`{rtype}`", "propertyName": prop, "propertyTypes": ["String"], "mandatory": False}


class _FakeSession:
    def __init__(self, nodes, rels):
        self.rows = {"CALL db.schema.nodeTypeProperties()": nodes, "CALL db.schema.relTypeProperties()": rels}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def run(self, cypher):
        return self.rows[cypher]


def _fake_schema(nodes, rels) -> dict:
    db = graphdb.GraphDB.__new__(graphdb.GraphDB)       # no driver: only the filter is under test
    db._driver = type("Driver", (), {"session": lambda self, **k: _FakeSession(nodes, rels)})()
    return db.schema()


def test_schema_hides_the_overlay():
    base_nodes = [_node_row("CpgCall", "code"), _node_row("CandidateFlow", "sink_category"),
                  _node_row("CpgMethod", "line"), _node_row("Chunk", "text")]
    base_rels = [_rel_row("FLOWS_TO", "arg_index"), _rel_row("CONTAINS_CALL", "scan_id")]
    extra_nodes = [_node_row(label, "uid") for label in overlay_store.OVERLAY_LABELS]
    extra_nodes += [_node_row(label, p) for label, ps in overlay_store.OVERLAY_PROPS.items() for p in ps]
    extra_nodes.append(_node_row("OrionScan", "overlay"))
    extra_rels = [_rel_row(t, "scan_id") for t in overlay_store.OVERLAY_RELS]
    extra_rels += [_rel_row(t, p) for t, ps in overlay_store.OVERLAY_REL_PROPS.items() for p in ps]
    out = _fake_schema(extra_nodes[:9] + base_nodes + extra_nodes[9:], extra_rels[:3] + base_rels + extra_rels[3:])
    assert out == {"node_properties": base_nodes, "relationship_properties": base_rels}


def test_overlay_names():
    assert overlay_store.OVERLAY_LABELS == ("Guard", "Repo", "Folder", "Finding", "Route", "TaintFlow")
    assert overlay_store.OVERLAY_RELS == ("HAS_PARAM", "HAS_TEXT", "GUARDS", "STARTS_AT", "ENDS_AT", "STEP",
                                          "CONTAINS", "ABOUT", "AT", "HANDLED_BY", "TAINTS")
    assert overlay_store.OVERLAY_KEYS == {label: ("scan_id", "uid") for label in overlay_store.OVERLAY_LABELS}


def test_scan_labels_cover_the_overlay():
    assert set(overlay_store.OVERLAY_LABELS) <= set(scans.SCAN_LABELS)


def test_overlay_names_are_new():
    """Hiding or clearing an overlay name must never touch a name the graph already uses."""
    nodes, edges = _described(strategies.SCHEMA)
    assert not set(overlay_store.OVERLAY_LABELS) & (set(nodes) | {"Chunk", "OrionScan"})
    assert not set(overlay_store.OVERLAY_RELS) & {rtype for _, rtype, _ in edges}
    for label, props in overlay_store.OVERLAY_PROPS.items():
        assert not set(props) & (nodes[label] | {"executed", "hit_count"}), label
    assert not set(overlay_store.OVERLAY_REL_PROPS["FLOWS_TO"]) & {"arg_index", "scan_id"}


def _small_plan(repo: Path, sid: str = SID):
    """(batch, plan): a guarded route whose handler reaches eval, through a flow with no argument index."""
    (repo / "package.json").write_text(json.dumps({"dependencies": {"express": "4"}}))
    e = Env()
    e.method("a.js::show", "show", "a.js", 1, 9)
    e.param("a.js::show", "req")
    src = e.call("frob", "frob(req.body.x)", "a.js", 2)
    mid = e.call("escape", "escape(y)", "a.js", 3)
    sink = e.call("eval", "eval(z)", "a.js", 4)
    e.flow(src, src, 1, "inferred")
    e.flow(src, mid, 1, "proven")
    e.flow(mid, sink, None, "proven")
    for c in (src, mid, sink):
        e.edges.append({"label": "CONTAINS", "out": 1, "in": c, "out_label": "METHOD", "in_label": "CALL"})
    e.call("get", 'app.get("/x", isLoggedIn, ctl.show)', "r.js", 1)
    envelope = e.build()
    envelope["nodes"] += [{"label": "FILE", "id": 9000 + i, "props": {"NAME": n}} for i, n in enumerate(("a.js", "r.js"))]
    batch = joern_adapter.normalize(envelope, sid)
    pathfind.pathfind(batch, profiles.EXPRESS)
    return batch, overlay.build_plan(batch, envelope, profiles.EXPRESS, str(repo))


def test_every_property_the_plan_writes_is_listed(tmp_path):
    _, plan = _small_plan(tmp_path)
    for name, (label, key) in KEYS.items():
        rows = getattr(plan, name)
        assert rows, f"the fixture must produce {name}"
        assert set().union(*rows) - {key} == set(overlay_store.OVERLAY_PROPS[label]), label
    assert set().union(*plan.flows_to_props) - {"src", "dst", "arg_index"} == \
        set(overlay_store.OVERLAY_REL_PROPS["FLOWS_TO"])
    assert {label for label, _ in plan.nodes} <= set(overlay_store.OVERLAY_LABELS)
    assert {edge[0] for edge in plan.edges} <= set(overlay_store.OVERLAY_RELS)


def test_pair_text_matches_file_and_start_line():
    methods = [{"full_name": "b", "file": "x:1-2.js", "line": 5}, {"full_name": "a", "file": "x:1-2.js", "line": 5},
               {"full_name": "c", "file": "x:1-2.js", "line": 6}, {"full_name": "d", "file": "y.js", "line": 5},
               {"full_name": "e", "file": None, "line": None}]
    chunks = [{"id": "c2", "file": "x:1-2.js", "span": "x:1-2.js:5-44"}, {"id": "c1", "file": "x:1-2.js", "span": "x:1-2.js:5-44"},
              {"id": "c3", "file": "x:1-2.js", "span": "x:1-2.js:50-90"}, {"id": "bad", "file": "y.js", "span": "?"}]
    assert overlay_store._pair_text(methods, chunks) == [{"m": "a", "c": "c1"}, {"m": "b", "c": "c2"}]


# ─────────────────────────────── live: a small scan ───────────────────────────────
def _q(driver, cypher, **params):
    with driver.session(database=config.NEO4J_DATABASE) as s:
        return [dict(r) for r in s.run(cypher, **params)]


def _overlay_counts(driver, sid) -> dict:
    """Every overlay label and relationship type of the scan, as the database counts them."""
    out = {label: _q(driver, f"MATCH (n:`{label}` {{scan_id:$sid}}) RETURN count(n) AS n", sid=sid)[0]["n"]
           for label in overlay_store.OVERLAY_LABELS}
    for t in overlay_store.OVERLAY_RELS:
        out[t] = _q(driver, f"MATCH ({{scan_id:$sid}})-[r:`{t}`]->() RETURN count(r) AS n", sid=sid)[0]["n"]
    return out


def _everything(driver, sid):
    """Every node and relationship of the scan with all its properties, sorted."""
    nodes = _q(driver, "MATCH (n {scan_id:$sid}) RETURN labels(n) AS l, properties(n) AS p", sid=sid)
    rels = _q(driver, "MATCH (a {scan_id:$sid})-[r]->(b) RETURN type(r) AS t, coalesce(a.uid, a.full_name, a.name) AS a, "
                      "coalesce(b.uid, b.full_name, b.name, b.span) AS b, properties(r) AS p", sid=sid)
    return [sorted(json.dumps(r, sort_keys=True, default=str) for r in rows) for rows in (nodes, rels)]


@pytest.fixture
def small(live_neo4j_writes, neo4j_driver, scan_ids, tmp_path):
    sid = scan_ids()
    batch, plan = _small_plan(tmp_path, sid)
    persist.persist(batch)
    return sid, batch, plan


def test_write_reaches_flows_without_an_argument_index(small, neo4j_driver):
    sid, _, plan = small
    assert any(r["arg_index"] is None for r in plan.flows_to_props)
    out = overlay_store.write(plan)
    assert out["mismatches"] == []
    rows = _q(neo4j_driver, "MATCH (:CpgCall {scan_id:$sid})-[r:FLOWS_TO]->() RETURN r.arg_index AS i, "
                            "r.provenance AS p ORDER BY i, p", sid=sid)
    assert rows == [{"i": 1, "p": "inferred"}, {"i": 1, "p": "proven"}, {"i": None, "p": "proven"}]


def test_clear_restores_the_base_graph_and_keeps_findings(small, neo4j_driver):
    sid, _, plan = small
    before = _everything(neo4j_driver, sid)
    overlay_store.write(plan)
    assert _everything(neo4j_driver, sid) != before
    overlay_store.clear(sid)
    assert _everything(neo4j_driver, sid) == before
    _q(neo4j_driver, "MATCH (c:CpgCall {scan_id:$sid, name:'eval'}) "
                     "CREATE (:Finding {scan_id:$sid, uid:'f'})-[:AT {scan_id:$sid}]->(c)", sid=sid)
    overlay_store.write(plan)
    overlay_store.clear(sid)
    counts = _overlay_counts(neo4j_driver, sid)
    assert (counts["Finding"], counts["AT"]) == (1, 1)
    overlay_store.clear(sid, keep_findings=False)
    assert _everything(neo4j_driver, sid) == before


def test_a_key_that_matches_nothing_is_a_mismatch(small, monkeypatch):
    _, _, plan = small
    plan.call_props.append({"uid": "nowhere", "is_source": True})
    plan.edges.append(("GUARDS", "Guard", {"uid": "nobody", "scan_id": plan.scan_id},
                       "Route", {"uid": "nowhere", "scan_id": plan.scan_id}, {"scan_id": plan.scan_id}))
    with pytest.raises(persist.PersistMismatch, match="CpgCall"):
        overlay_store.write(plan)
    monkeypatch.setenv("ORION_PERSIST_STRICT", "0")
    out = overlay_store.write(plan)
    n, g = len(plan.call_props), sum(e[0] == "GUARDS" for e in plan.edges)
    assert out["mismatches"] == [f"props CpgCall: expected {n}, written {n - 1}",
                                 f"edges GUARDS: expected {g}, written {g - 1}"]


def test_a_call_visited_twice_keeps_both_steps(small, neo4j_driver):
    sid, _, plan = small
    step = next(e for e in plan.edges if e[0] == "STEP")
    plan.edges.append((*step[:5], {**step[5], "i": 99}))
    assert overlay_store.write(plan)["mismatches"] == []
    assert _overlay_counts(neo4j_driver, sid)["STEP"] == sum(e[0] == "STEP" for e in plan.edges)


def test_link_text_reports_a_shortfall(small, monkeypatch, caplog):
    sid, _, plan = small
    overlay_store.write(plan)
    monkeypatch.setattr(overlay_store, "_pair_text", lambda methods, chunks: [{"m": "a.js::show", "c": "4:gone:1"}])
    with pytest.raises(persist.PersistMismatch, match="HAS_TEXT"):
        overlay_store.link_text(sid)
    monkeypatch.setenv("ORION_PERSIST_STRICT", "0")
    found: list[str] = []
    assert overlay_store.link_text(sid, mismatches=found) == 0
    assert found == ["edges HAS_TEXT: expected 1, written 0"] and found[0] in caplog.text


def test_every_write_stays_inside_its_scan(live_neo4j_writes, neo4j_driver, scan_ids, tmp_path):
    """Two scans of the same code share every full_name. Nothing done to one may show in the other."""
    ours, theirs = scan_ids("ours"), scan_ids("theirs")
    plans = {}
    for sid in (ours, theirs):
        batch, plans[sid] = _small_plan(tmp_path, sid)
        persist.persist(batch)
        _q(neo4j_driver, "CREATE (:Chunk {scan_id:$sid, file:'a.js', span:'a.js:1-9', text:'t'})", sid=sid)
    bare = _everything(neo4j_driver, theirs)
    steps = [lambda: overlay_store.write(plans[ours]), lambda: overlay_store.link_text(ours),
             lambda: overlay_store.refresh_flows(ours), lambda: overlay_store.clear(ours, keep_findings=False)]
    for step in steps:
        step()
        assert _everything(neo4j_driver, theirs) == bare
    overlay_store.write(plans[theirs])
    overlay_store.link_text(theirs)
    laid = _everything(neo4j_driver, theirs)
    for step in steps:
        step()
        assert _everything(neo4j_driver, theirs) == laid


@pytest.mark.parametrize("how", ["overlay=False", "plan fails", "link fails"])
def test_a_rebuild_drops_the_old_overlay(live_neo4j_writes, neo4j_driver, scan_ids, repo, monkeypatch, how):  # noqa: F811
    sid = scan_ids()

    def rebuild(**kwargs):
        graph_build.build(repo, "jssrc", stream=False, scan_id=sid, **kwargs)

    rebuild(overlay=False)
    bare = _everything(neo4j_driver, sid)[0]
    rebuild()
    assert overlay_store.status(sid) == "complete" and _overlay_counts(neo4j_driver, sid)["Repo"] == 1
    _q(neo4j_driver, "CREATE (:Finding {scan_id:$sid, uid:'f'})", sid=sid)

    def boom(*args, **kwargs):
        raise RuntimeError("no plan")

    if how != "overlay=False":
        monkeypatch.setattr(*((overlay, "build_plan") if how == "plan fails" else (overlay_store, "link_text")), boom)
    rebuild(overlay=how != "overlay=False")
    counts = _overlay_counts(neo4j_driver, sid)
    assert counts == {**dict.fromkeys(counts, 0), "Finding": 1}
    strip = lambda rows: [r for r in rows if '"OrionScan"' not in r and '"Finding"' not in r]
    assert strip(_everything(neo4j_driver, sid)[0]) == strip(bare)
    assert overlay_store.status(sid) == ("missing" if how == "overlay=False" else "error: RuntimeError: no plan")


def test_scan_without_an_overlay_is_missing(live_neo4j_writes, scan_ids):
    sid = scan_ids()
    assert overlay_store.status(sid) == "missing"           # no record at all
    scans.mark_building(sid, commit="c", profile="express")
    scans.mark_complete(sid, {})
    assert overlay_store.status(sid) == "missing"           # built before overlays, or with overlay=False
    scans.mark_complete(sid, {}, overlay="complete")
    assert overlay_store.status(sid) == "complete"
    scans.mark_complete(sid, {})                            # says nothing about the overlay: keeps it
    assert overlay_store.status(sid) == "complete"
    scans.mark_building(sid, commit="c", profile="express")
    assert overlay_store.status(sid) == "missing"           # a rebuild wipes the base graph under it


# ─────────────────────────────── live: NodeGoat ───────────────────────────────
@pytest.fixture
def nodegoat(live_neo4j_writes, scan_ids, monkeypatch):
    """(scan_id, batch, plan) of a real NodeGoat build with its overlay written."""
    if not Path("fixtures/NodeGoat/cpg.bin").exists():
        pytest.skip("NodeGoat cpg.bin not present")
    seen = {}
    real = overlay.build_plan

    def spy(batch, *args):
        seen.update(batch=batch, plan=real(batch, *args))
        return seen["plan"]

    monkeypatch.setattr(overlay, "build_plan", spy)
    sid = scan_ids()
    graph_build.build("fixtures/NodeGoat", None, None, stream=True, scan_id=sid)
    return sid, seen["batch"], seen["plan"]


def test_nodegoat_overlay(nodegoat, neo4j_driver):
    sid, batch, plan = nodegoat
    assert overlay_store.status(sid) == "complete"
    assert persist.flows_count(sid) == 217
    assert _q(neo4j_driver, "MATCH ()-[r:FLOWS_TO {scan_id:$sid}]->() WHERE r.provenance IS NULL "
                            "RETURN count(r) AS n", sid=sid) == [{"n": 0}]
    built, state = _overlay_counts(neo4j_driver, sid), _everything(neo4j_driver, sid)
    assert built["STEP"] > 0 and built["Route"] > 0 and built["HAS_PARAM"] > 0

    first = overlay_store.write(plan)
    assert first["mismatches"] == [] and _overlay_counts(neo4j_driver, sid) == built
    assert overlay_store.write(plan) == first
    assert _everything(neo4j_driver, sid) == state

    persist.persist(batch)
    assert overlay_store.write(plan) == first
    assert _overlay_counts(neo4j_driver, sid) == built and _everything(neo4j_driver, sid) == state

    # A refresh from the graph gives exactly what the build gave.
    assert overlay_store.refresh_flows(sid)["mismatches"] == []
    assert _everything(neo4j_driver, sid) == state


def test_nodegoat_get_schema_does_not_change(live_neo4j_writes, scan_ids, monkeypatch):
    sid, seen = scan_ids(), {}
    real = joern_adapter.normalize

    def spy(envelope, *args, **kwargs):
        seen.update(envelope=envelope, batch=real(envelope, *args, **kwargs))
        return seen["batch"]

    monkeypatch.setattr(joern_adapter, "normalize", spy)
    graph_build.build("fixtures/NodeGoat", None, None, stream=True, scan_id=sid, overlay=False)
    assert overlay_store.status(sid) == "missing"
    before = json.dumps(mcp_server.get_schema_impl())
    profile = profiles.select_profile("fixtures/NodeGoat")
    overlay_store.write(overlay.build_plan(seen["batch"], seen["envelope"], profile, "fixtures/NodeGoat"))
    scans.mark_complete(sid, {}, overlay="complete")
    assert json.dumps(mcp_server.get_schema_impl()) == before


def test_link_text(small, neo4j_driver):
    sid, _, plan = small
    overlay_store.write(plan)
    assert overlay_store.link_text(sid) == 0                # never indexed
    _q(neo4j_driver, "UNWIND ['a.js:1-9', 'a.js:2-9'] AS span "
                     "CREATE (:Chunk {scan_id:$sid, file:'a.js', span:span, text:'t'})", sid=sid)
    for _ in range(2):                                      # a second run replaces, never doubles
        assert overlay_store.link_text(sid) == 1
        assert _q(neo4j_driver, "MATCH (m:CpgMethod {scan_id:$sid})-[r:HAS_TEXT]->(c:Chunk) "
                                "RETURN m.full_name AS m, c.span AS c, r.scan_id AS s", sid=sid) == [
            {"m": "a.js::show", "c": "a.js:1-9", "s": sid}]
