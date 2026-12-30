import json
import random
import resource
from collections import Counter, defaultdict
from itertools import islice
from pathlib import Path
import pytest
from orion.graph import stream_build as S
from orion.graph import taint_summary as T
from orion.graph import joern_adapter as J
from orion.graph import profiles
from tests.test_taint_summary import _export  # reuse exporter

def _read_segments(path: Path):
    recs = [json.loads(l) for l in path.read_text().splitlines()]
    preamble = [r for r in recs if r["seg"] == -1]
    perfunc = [r for r in recs if r["seg"] >= 0]
    return preamble, perfunc

def _consulted_cross_rd(g):
    """The part of _closure_edges' cross_rd the stitch actually consults: source keys owned by some
    method. Method-less-source keys are inert (never walked) and are NOT carried by the producer."""
    own = T.owner_map(g)
    raw, _ = T._closure_edges(g)
    return {src: set(dsts) for src, dsts in raw.items() if own.get(src) is not None}

def _prod_closure(perfunc):
    prod_cross, prod_targets = defaultdict(set), defaultdict(set)
    for seg in perfunc:
        for (o, i) in seg["cross_rd"]:
            prod_cross[o].add(i)
        for t in seg["closure_targets"]:
            prod_targets[seg["method_id"]].add(t)
    return {k: set(v) for k, v in prod_cross.items()}, dict(prod_targets)

@pytest.mark.slow
def test_producer_matches_python_partition(tmp_path):
    cpg = "fixtures/NodeGoat/cpg.bin"
    if not Path(cpg).exists():
        pytest.skip("NodeGoat cpg.bin not present")
    out = tmp_path / "segments.jsonl"
    n = S.run_producer(cpg, str(out))
    preamble, perfunc = _read_segments(out)
    assert len(preamble) == 1
    assert n == len(perfunc) == 281
    # Per-method vertex-id sets. The Python partition INCLUDES the METHOD vertex; so does the producer.
    g = _export(cpg)
    methods, _ = T.partition(g)
    py = {mid: {T._unwrap(v["id"]) for v in sub["vertices"]} for mid, sub in methods.items()}
    prod = {seg["method_id"]: {v["id"] for v in seg["vertices"]} for seg in perfunc}
    assert prod == py
    # Closure-edge parity gate (delta D.3.C): union over segments == the consulted closure seam.
    _, targets_by_method = T._closure_edges(g)
    prod_cross, prod_targets = _prod_closure(perfunc)
    assert prod_cross == _consulted_cross_rd(g)
    assert prod_targets == {m: set(v) for m, v in targets_by_method.items()}

@pytest.mark.slow
def test_producer_closure_parity_pygoat(tmp_path):
    cpg = "fixtures/pygoat/cpg.bin"
    if not Path(cpg).exists():
        pytest.skip("PyGoat cpg.bin not present")
    out = tmp_path / "segments.jsonl"
    S.run_producer(cpg, str(out))
    _, perfunc = _read_segments(out)
    g = _export(cpg)
    _, targets_by_method = T._closure_edges(g)
    prod_cross, prod_targets = _prod_closure(perfunc)
    assert prod_cross == _consulted_cross_rd(g)
    assert prod_targets == {m: set(v) for m, v in targets_by_method.items()}


# ─────────────────────────── Task 6: consumer pass-1 structural + property parity ───────────────────────────
def _struct_from_segments(seg_path: Path, profile):
    """Mirror collect_structural's projection over an already-produced segments file, exercising the
    real consumer helpers (_read_preamble/_iter_segments/_structural) without re-running the producer."""
    node_set, edge_ctr = set(), Counter()
    for f in S._read_preamble(str(seg_path))["files"]:
        node_set.add(("FILE", f["id"]))
    it = S._iter_segments(str(seg_path))
    while True:
        batch = list(islice(it, 64))
        if not batch:
            break
        for _, seg in batch:
            nodes, edges = S._structural(seg, profile)
            node_set.update((n["label"], n["id"]) for n in nodes)
            edge_ctr.update((e["label"], e["out"], e["in"]) for e in edges)
    return node_set, edge_ctr


# The property keys the summary/structural passes actually read (spec §5). NAME/FULL_NAME also cover
# IDENTIFIER.NAME and ANNOTATION.FULL_NAME/NAME (both eval repos have 0 ANNOTATION nodes, so that case
# is vacuously covered here; the universal check would catch any divergence on a repo that has them).
_PROP_KEYS = ("ARGUMENT_INDEX", "INDEX", "NAME", "FULL_NAME", "METHOD_FULL_NAME")


def _prod_prop(props: dict, key: str):
    """Read one producer-node property the same way joern_adapter._prop flattens a GraphSON one:
    absent -> None, a singleton list -> its element, else the raw scalar/list."""
    if key not in props:
        return None
    v = props[key]
    if isinstance(v, list):
        return v[0] if len(v) == 1 else (v or None)
    return v


@pytest.mark.slow
def test_stream_structural_parity(tmp_path):
    cpg = "fixtures/NodeGoat/cpg.bin"
    if not Path(cpg).exists():
        pytest.skip("NodeGoat cpg.bin not present")
    prof = profiles.select_profile("fixtures/NodeGoat")
    g = _export(cpg)
    legacy = J.project_graphson(g, profile=prof)
    legacy_nodes = {(n["label"], n["id"]) for n in legacy["nodes"]}
    # Structural edge multiset (excludes FLOWS_TO): CONTAINS_CALL + RESOLVES_TO + DEFINED_IN, by ids.
    legacy_struct = Counter((e["label"], e["out"], e["in"])
                            for e in legacy["edges"] if e["label"] != "FLOWS_TO")
    nodes, edges = S.collect_structural(str(cpg), tmp_path, prof)
    assert nodes == legacy_nodes
    assert edges == legacy_struct   # EXACT multiset (RESOLVES_TO now from call_edges, no subset)
    # Guard the fix specifically: RESOLVES_TO (raw label CALL) must be the FULL 2047, not the
    # taint-callsites subset (409). If this ever regresses to callsites, the count drops.
    assert sum(c for (lbl, _, _), c in edges.items() if lbl == "CALL") == 2047


@pytest.mark.slow
@pytest.mark.parametrize("repo", ["fixtures/NodeGoat", "fixtures/pygoat"])
def test_stream_structural_and_property_parity(tmp_path, repo):
    """Structural node+edge parity (both repos) AND property parity for every summary-read key.
    Runs the producer once per repo and drives the real consumer helpers on its output."""
    cpg = f"{repo}/cpg.bin"
    if not Path(cpg).exists():
        pytest.skip(f"{repo} cpg.bin not present")
    prof = profiles.select_profile(repo)
    out = tmp_path / "segments.jsonl"
    S.run_producer(cpg, str(out))
    g = _export(cpg)
    inner = g["@value"] if "@type" in g else g

    # --- structural node + edge multiset parity, EXACT ---
    legacy = J.project_graphson(g, profile=prof)
    legacy_nodes = {(n["label"], n["id"]) for n in legacy["nodes"]}
    legacy_struct = Counter((e["label"], e["out"], e["in"])
                            for e in legacy["edges"] if e["label"] != "FLOWS_TO")
    nodes, edges = _struct_from_segments(out, prof)
    assert nodes == legacy_nodes
    assert edges == legacy_struct

    # --- property parity: every producer node (preamble FILE + segment vertices) vs legacy _prop ---
    legacy_vert = {J._unwrap(v["id"]): v for v in inner["vertices"]}
    preamble, perfunc = _read_segments(out)
    prod_nodes = list(preamble[0]["files"])
    for seg in perfunc:
        prod_nodes.extend(seg["vertices"])
    for pn in prod_nodes:
        lv = legacy_vert.get(pn["id"])
        assert lv is not None, f"producer node {pn['id']} absent from legacy graph"
        props = pn.get("properties", {})
        for key in _PROP_KEYS:
            assert _prod_prop(props, key) == J._prop(lv, key), (pn["id"], pn["label"], key)


# ─────────────────────────── Task 7: two-pass envelope, FLOWS_TO == 217 end-to-end ───────────────────────────
@pytest.mark.slow
def test_stream_flows_parity(tmp_path):
    cpg = "fixtures/NodeGoat/cpg.bin"
    if not Path(cpg).exists():
        pytest.skip("NodeGoat cpg.bin not present")
    prof = profiles.select_profile("fixtures/NodeGoat")
    env = S.build_envelope(str(cpg), tmp_path, prof)
    flows = [e for e in env["edges"] if e["label"] == "FLOWS_TO"]
    assert len(flows) == 217
    # C.3 fix: entry_methods are full_names (not sorted summary ids) and match legacy exactly.
    legacy = J.project_graphson(_export(cpg), profile=prof)
    assert env["entry_methods"] == legacy["entry_methods"]


# PyGoat fixture pin (2026-10-18). The historical "1075 on PyGoat" (CLAUDE.md) was measured on a PyGoat
# commit nobody recorded, so it could not be reproduced. The fixture is now pinned to PYGOAT_COMMIT of
# https://github.com/adeyosemanputra/pygoat (cloned to fixtures/PyGoat; `cpg.bin` via
# `joern-parse --language pythonsrc`). On that commit the pre-hardening code (eval/orion-lm @ d20173a)
# measured 1075 FLOWS_TO by all four paths (collapse_flows oracle, summaries, legacy envelope, stream
# envelope) -- the same number, but THIS is the baseline of record because its commit is known.
PYGOAT = "fixtures/pygoat"
PYGOAT_COMMIT = "19d17cc8874861142b330636d068bbde54e86b85"
PYGOAT_FLOWS_TO = 1075


def pygoat_cpg_or_skip() -> str:
    """The pinned PyGoat cpg.bin, or skip if absent. A checkout at another commit FAILS: the
    PYGOAT_FLOWS_TO baseline only holds for PYGOAT_COMMIT."""
    import subprocess
    cpg = f"{PYGOAT}/cpg.bin"
    if not Path(cpg).exists():
        pytest.skip("PyGoat cpg.bin not present")
    head = subprocess.run(["git", "-C", PYGOAT, "rev-parse", "HEAD"],
                          capture_output=True, text=True).stdout.strip()
    assert head == PYGOAT_COMMIT, f"{PYGOAT} is at {head!r}; the baseline is pinned to {PYGOAT_COMMIT}"
    return cpg


@pytest.mark.slow
def test_stream_flows_parity_pygoat(tmp_path):
    cpg = pygoat_cpg_or_skip()
    prof = profiles.select_profile(PYGOAT)
    env = S.build_envelope(cpg, tmp_path, prof)
    assert sum(e["label"] == "FLOWS_TO" for e in env["edges"]) == PYGOAT_FLOWS_TO
    legacy = J.project_graphson(_export(cpg), profile=prof)
    assert sum(e["label"] == "FLOWS_TO" for e in legacy["edges"]) == PYGOAT_FLOWS_TO


# ─────────────────────────── Task 8: envelope + two-partition persist parity (delta D.3) ───────────────────────────
def _nodeset(env):
    return {(n["label"], n["id"], frozenset(n["props"].items())) for n in env["nodes"]}


def _edgemulti(env):
    return Counter((e["label"], e["out"], e["in"], e.get("arg_index"), e.get("provenance"))
                   for e in env["edges"])


@pytest.mark.slow
def test_stream_envelope_parity_nodegoat(tmp_path):
    cpg = "fixtures/NodeGoat/cpg.bin"
    if not Path(cpg).exists():
        pytest.skip("NodeGoat cpg.bin not present")
    from orion.graph import joern_adapter as J, profiles
    prof = profiles.select_profile("fixtures/NodeGoat")
    legacy = J.project_graphson(_export(cpg), profile=prof)
    stream = S.build_envelope(str(cpg), tmp_path, prof)
    # (A) full node set (labels+ids+props) and edge multiset (structural + FLOWS_TO w/ provenance)
    assert _nodeset(stream) == _nodeset(legacy)
    assert _edgemulti(stream) == _edgemulti(legacy)
    assert stream["entry_methods"] == legacy["entry_methods"]
    # (D) structural-edge counts explicitly (subsumed by A, asserted for a sharper failure message)
    def _struct(env):
        return Counter(e["label"] for e in env["edges"] if e["label"] != "FLOWS_TO")
    assert _struct(stream) == _struct(legacy)


@pytest.mark.slow
def test_stream_two_partition_persist_parity(live_neo4j_writes):   # writes two scans to the shared Neo4j
    cpg = "fixtures/NodeGoat/cpg.bin"
    if not Path(cpg).exists():
        pytest.skip("NodeGoat cpg.bin not present")
    from orion import graph_build
    from orion.graph import persist
    from neo4j import GraphDatabase
    from orion import config
    legacy_id = graph_build.build("fixtures/NodeGoat", None, None, stream=False, scan_id="parity-legacy")
    stream_id = graph_build.build("fixtures/NodeGoat", None, None, stream=True, scan_id="parity-stream")

    def _counts(sid):
        drv = GraphDatabase.driver(config.NEO4J_URI, auth=config.NEO4J_AUTH)
        try:
            with drv.session(database=config.NEO4J_DATABASE) as s:
                nodes = {r["l"]: r["n"] for r in s.run(
                    "MATCH (x {scan_id:$sid}) UNWIND labels(x) AS l RETURN l, count(*) AS n", sid=sid)}
                edges = {r["t"]: r["n"] for r in s.run(
                    "MATCH ({scan_id:$sid})-[r]->() RETURN type(r) AS t, count(r) AS n", sid=sid)}
            return nodes, edges
        finally:
            drv.close()

    assert persist.flows_count(stream_id) == persist.flows_count(legacy_id) == 217
    assert _counts(stream_id) == _counts(legacy_id)   # per-label node + per-type edge parity (incl. D)


@pytest.mark.slow
def test_stream_envelope_parity_pygoat(tmp_path):
    cpg = "fixtures/pygoat/cpg.bin"
    if not Path(cpg).exists():
        pytest.skip("PyGoat cpg.bin not present")
    from orion.graph import joern_adapter as J, profiles
    prof = profiles.select_profile("fixtures/pygoat")   # GENERIC: exercises entry_taint
    legacy = J.project_graphson(_export(cpg), profile=prof)
    stream = S.build_envelope(str(cpg), tmp_path, prof)
    assert _nodeset(stream) == _nodeset(legacy)
    assert _edgemulti(stream) == _edgemulti(legacy)
    assert stream["entry_methods"] == legacy["entry_methods"]


# ─────────────────────────── Task 9: resume from cursor + order-independence ───────────────────────────
@pytest.mark.slow
def test_resume_equals_uninterrupted(tmp_path):
    cpg = "fixtures/NodeGoat/cpg.bin"
    if not Path(cpg).exists():
        pytest.skip("NodeGoat cpg.bin not present")
    prof = profiles.select_profile("fixtures/NodeGoat")
    full = S.build_envelope(str(cpg), tmp_path / "a", prof)
    w = tmp_path / "b"
    with pytest.raises(S.SimulatedCrash):
        S.build_envelope(str(cpg), w, prof, simulate_crash_after=100)
    resumed = S.build_envelope(str(cpg), w, prof, resume=True)   # reuses segments.jsonl + cursor + tables
    fa = sorted((e["out"], e["in"], e["arg_index"]) for e in full["edges"] if e["label"] == "FLOWS_TO")
    fb = sorted((e["out"], e["in"], e["arg_index"]) for e in resumed["edges"] if e["label"] == "FLOWS_TO")
    assert fa == fb
    # Full-envelope parity: the atomic checkpoint (cursor folded into tables.json) must keep the whole
    # node set and the whole structural+FLOWS_TO edge multiset identical, not just FLOWS_TO. This is the
    # regression test for the torn-write bug: a non-atomic cursor-lags-tables checkpoint would re-consume
    # the last completed batch on resume and double-append its structural nodes/edges.
    assert _nodeset(full) == _nodeset(resumed)
    assert _edgemulti(full) == _edgemulti(resumed)


@pytest.mark.slow
def test_stream_order_independence(tmp_path):
    cpg = "fixtures/NodeGoat/cpg.bin"
    if not Path(cpg).exists():
        pytest.skip("NodeGoat cpg.bin not present")
    prof = profiles.select_profile("fixtures/NodeGoat")
    a, b = tmp_path / "a", tmp_path / "b"; b.mkdir(parents=True)
    base = S.build_envelope(str(cpg), a, prof)                   # produces a/segments.jsonl once
    lines = (a / "segments.jsonl").read_text().splitlines()
    preamble = [l for l in lines if json.loads(l)["seg"] == -1]
    perfunc = [l for l in lines if json.loads(l)["seg"] >= 0]
    random.Random(1).shuffle(perfunc)                            # random per-function ordering
    (b / "segments.jsonl").write_text("\n".join(preamble + perfunc) + "\n")
    shuffled = S.build_envelope(str(cpg), b, prof, resume=True)  # reuse shuffled file, no producer
    def fs(env):
        return {(e["out"], e["in"], e["arg_index"]) for e in env["edges"] if e["label"] == "FLOWS_TO"}
    assert fs(base) == fs(shuffled)                              # keyed by method_id, not seg order


# ─────────────────────────── Task 10: sharpemu scale smoke (peak-RSS bound + honest breakdown) ───────────────────────────
@pytest.mark.slow
def test_sharpemu_fits_memory(tmp_path):
    repo = "fixtures/sharpemu"
    if not Path(repo).exists():
        pytest.skip("sharpemu not cloned")
    from orion import graph_build
    stats_path = tmp_path / "mem.json"
    graph_build.build(repo, "csharpsrc", None, stream=True, queue_size=64,
                      mem_stats_path=str(stats_path))
    peak_mb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (1024 * 1024)  # bytes on macOS
    assert peak_mb < 6000, f"stream build peaked at {peak_mb:.0f} MB"
    br = json.loads(stats_path.read_text())
    for k in ("window_peak_mb", "accumulators_mb", "batch_mb", "driver_mb"):
        assert k in br, f"missing peak-RSS breakdown term: {k}"
    print("peak-RSS breakdown (MB):", br, "total getrusage:", round(peak_mb))


# ─────────────────────────── Envelope extras: callback sites, annotations, method end lines ───────────────────────────
@pytest.mark.slow
def test_stream_extras_parity(tmp_path):
    cpg = "fixtures/NodeGoat/cpg.bin"
    if not Path(cpg).exists():
        pytest.skip("NodeGoat cpg.bin not present")
    prof = profiles.select_profile("fixtures/NodeGoat")
    legacy = J.project_graphson(_export(cpg), profile=prof)
    stream = S.build_envelope(str(cpg), tmp_path, prof)

    def _line_ends(env):
        ends = defaultdict(list)
        for n in env["nodes"]:
            if n["label"] == "METHOD":
                ends[n["props"]["FULL_NAME"]].append(n["props"].get("LINE_NUMBER_END"))
        return {full: Counter(v) for full, v in ends.items()}

    assert legacy["callback_sites"]                              # not vacuous on NodeGoat
    assert any(set(c) != {None} for c in _line_ends(legacy).values())
    assert stream["callback_sites"] == legacy["callback_sites"]
    assert stream["method_annotations"] == legacy["method_annotations"]
    assert _line_ends(stream) == _line_ends(legacy)
