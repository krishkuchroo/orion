"""Streaming per-function build: producer (Joern) -> segments.jsonl -> bounded consumer.

Phase 2 replaces the whole-graph joern-export (one 85x pretty-JSON blob that OOMs on large repos)
with a per-function producer that streams one segment per cpg.method. `run_producer` shells the
flatgraph script `joern_scripts/emit_segments.sc`; each line of `segments.jsonl` is a self-contained
function slice (vertices incl. the METHOD, wholly-inside edges, callsites, and the cross-method
REACHING_DEF closure seam) whose union reproduces `taint_summary.partition` + `_closure_edges`
exactly. See docs/superpowers/specs/2026-07-23-streaming-graph-build-design.md."""
from __future__ import annotations
import json
import os
import subprocess
from collections import Counter, defaultdict
from itertools import islice
from pathlib import Path
from typing import Optional

from .joern_adapter import _joern_bin, _jvm_flags, _ensure_greadlink, project_graphson
from . import joern_adapter as J    # Task 7 reuses the split entry-point test (_entry_method_ids_from)
from . import taint_summary as T   # pass 2 threads summaries through this (T.build_summary / T.stitch)
from . import taintflow            # the add-only taint layer: reads the summaries, changes none of them

_SCRIPT = Path(__file__).parent / "joern_scripts" / "emit_segments.sc"

# Task 10 (delta consumer F5): a documented FIXED estimate for the Neo4j Python driver's resident
# overhead. It is NOT repo-scaled (the driver is created by persist.persist AFTER build_envelope
# returns, so it is never resident inside this function) -- it is folded into the breakdown only so
# the report accounts for it. Labeled an estimate, not a measurement.
_DRIVER_MB_ESTIMATE = 25.0


def _approx_bytes(obj) -> int:
    """Task 10 memory PROXY (not a true object-graph size): the JSON-encoding byte length of `obj`,
    with sets/other non-JSON values coerced via `list`, and a `repr()`-length fallback for structures
    JSON cannot key (e.g. tuple-keyed dicts, the `Summary` dataclass). Rough but honest and robust --
    it never raises -- and the breakdown labels every term a proxy. Used to size the held batch, the
    bounded decode window, and the cross-method accumulators so the O(repo) terms are MEASURED rather
    than assumed."""
    try:
        return len(json.dumps(obj, default=list).encode())
    except TypeError:
        return len(repr(obj).encode())


class SimulatedCrash(RuntimeError):
    """Test-only: raised by `build_envelope(simulate_crash_after=N)` to stop pass 1 after N
    per-function segments have been consumed AND their cursor+tables persisted, so a resume can
    replay from the durable state. Never raised in production (the parameter defaults to None)."""


def run_producer(cpg_bin: str, out_jsonl: str) -> int:
    """Run the flatgraph producer over `cpg_bin`, writing one segment per line to `out_jsonl`;
    return the per-function segment count (total lines minus the one seg=-1 preamble line).

    The script loads the CPG with `CpgLoader.load` (the stored graph, no overlay re-application),
    so its node/edge set matches the joern-export GraphSON the Python partition keys on. Any non-zero
    exit or a missing output file is surfaced as a RuntimeError with captured stdout+stderr -- never a
    silent empty/partial run."""
    env = _ensure_greadlink(dict(os.environ))
    joern = _joern_bin("joern")
    r = subprocess.run(
        [str(joern), *_jvm_flags(), "--script", str(_SCRIPT),
         "--param", f"cpgPath={cpg_bin}", "--param", f"outPath={out_jsonl}"],
        capture_output=True, text=True, env=env)
    if r.returncode != 0 or not Path(out_jsonl).exists():
        raise RuntimeError(f"segment producer failed (rc={r.returncode}):\n{r.stdout}\n{r.stderr}")
    with open(out_jsonl) as fh:
        total = sum(1 for _ in fh)
    return total - 1   # minus the one preamble line


# ─────────────────────── consumer pass 1: bounded-window structural projection ───────────────────────
def _read_preamble(path: str) -> dict:
    """Line 0 is always the seg=-1 preamble (the FILE nodes)."""
    with open(path) as fh:
        return json.loads(fh.readline())


def _iter_segments(path: str, start: int = 1):
    """Yield (line_index, record) for per-function records, skipping the line-0 preamble. `start`
    is the resume cursor (>= 1)."""
    with open(path) as fh:
        for i, line in enumerate(fh):
            if i == 0 or i < start:
                continue
            yield i, json.loads(line)


def _seg_to_graphson(seg: dict) -> dict:
    """One per-function segment -> the {vertices, edges} shape project_graphson/partition consume.
    The METHOD vertex is ALREADY inside seg['vertices'] (spec §5), so do NOT re-prepend it."""
    return {"vertices": seg["vertices"], "edges": seg["edges"]}


def _structural(seg: dict, profile) -> tuple[list, list]:
    """Structural nodes + edges for ONE per-function segment.

    CONTAINS_CALL comes from the slice's own intra CONTAINS edges. CALL (-> RESOLVES_TO) is
    reconstructed from `seg['call_edges']` -- EVERY CALL -> METHOD out-edge (operator calls and every
    callee of a multi-callee site), matching what legacy `project_graphson` persists (a RESOLVES_TO
    for EVERY CALL -> METHOD edge). It is NOT built from the taint `callsites` field, which carries
    only real calls with a single callee (a strict subset, short 1638 edges on NodeGoat).
    SOURCE_FILE (-> DEFINED_IN) is synthesized from source_file.file_id. FLOWS_TO is excluded
    (Task 7 adds it)."""
    return _structural_from(seg, project_graphson(_seg_to_graphson(seg), profile=profile))


def _structural_from(seg: dict, proj: dict) -> tuple[list, list]:
    """`_structural` over an already projected segment (pass 1 also reads the projection's extras)."""
    nodes = list(proj["nodes"])
    edges = [e for e in proj["edges"] if e["label"] == "CONTAINS"]     # intra CONTAINS_CALL
    for call_id, callee_id in seg["call_edges"]:
        edges.append({"label": "CALL", "out": call_id, "in": callee_id,
                      "out_label": "CALL", "in_label": "METHOD"})
    fid = seg["source_file"]["file_id"]
    if fid is not None:
        edges.append({"label": "SOURCE_FILE", "out": seg["method_id"], "in": fid,
                      "out_label": "METHOD", "in_label": "FILE"})
    return nodes, edges


def collect_structural(cpg_bin: str, work, profile, *, queue_size: int = 64):
    """Test-only pass-1 driver: run the producer, then project structural nodes/edges from the
    stream with a bounded window (<= queue_size segments decoded at once). Returns the structural
    node set `{(label, id)}` and the structural edge multiset `Counter((label, out, in))` over
    CONTAINS_CALL + RESOLVES_TO + DEFINED_IN (FLOWS_TO excluded, Task 7). Must equal legacy
    `project_graphson`'s node set and non-FLOWS_TO edge multiset EXACTLY."""
    work = Path(work); work.mkdir(parents=True, exist_ok=True)
    out = work / "segments.jsonl"
    run_producer(cpg_bin, str(out))
    node_set: set = set()
    edge_ctr: Counter = Counter()
    for f in _read_preamble(str(out))["files"]:
        node_set.add(("FILE", f["id"]))                    # FILE nodes come only from the preamble
    it = _iter_segments(str(out))
    while True:
        batch = list(islice(it, queue_size))               # bounded window: <= queue_size at once
        if not batch:
            break
        for _, seg in batch:
            nodes, edges = _structural(seg, profile)
            node_set.update((n["label"], n["id"]) for n in nodes)
            edge_ctr.update((e["label"], e["out"], e["in"]) for e in edges)
    return node_set, edge_ctr


# ─────────────────────── consumer pass 2: summary-stitch taint (FLOWS_TO) + full envelope ───────────────────────
def _method_fullname(seg: dict):
    """The FULL_NAME of a segment's own METHOD vertex (== joern_adapter._prop for a single-cardinality
    property: the producer serializes propertiesMap as a plain scalar, no GraphSON type-tag)."""
    mv = next(v for v in seg["vertices"] if v["id"] == seg["method_id"])
    return mv["properties"].get("FULL_NAME")


def _seg_cross_rd(seg: dict) -> dict:
    """One segment's cross-method REACHING_DEF source->targets map (the closure seam `build_summary`
    consults as `cross_rd`), rebuilt from the producer's flat `[[out,in],...]` pairs."""
    d = defaultdict(list)
    for (o, i) in seg["cross_rd"]:
        d[o].append(i)
    return dict(d)


# ─────────────────────── Task 9: durable resume (cursor + persisted pass-1 tables) ───────────────────────
def _read_cursor(work) -> int:
    """The pass-1 resume cursor: the line index of the NEXT unconsumed per-function record. Line 1 is
    the first per-function record (line 0 is the seg=-1 preamble), so the default is 1 (start fresh).
    The cursor lives INSIDE tables.json (a single atomic checkpoint), so it can never lag or lead the
    persisted tables. When no checkpoint exists yet, return the fresh default of 1."""
    p = Path(work) / "tables.json"
    if not p.exists():
        return 1
    return int(json.loads(p.read_text())["cursor"])


# The pass-1 state a resume reloads. `nodes`/`edges` are the structural batch built so far (Option-2
# holds it resident and persists ONCE at the end, so it must survive a crash to keep the envelope whole,
# not just its FLOWS_TO). The rest are the seven cross-method tables the brief calls out plus the two
# overlay extras (callback_sites, method_annotations). JSON coercions:
# set -> sorted list (callgraph and method_annotations values, called, has_param, callback_fulls) and
# int dict keys -> str
# (callee_edges, callgraph, method_fullname, method_vertices); both are reversed on reload so the
# rehydrated tables EQUAL the uninterrupted build's exactly.
def _write_tables(work, next_line, nodes, edges, callee_edges, callgraph, method_fullname,
                  method_vertices, called, has_param, callback_fulls,
                  callback_sites, method_annotations, annotation_text=None) -> None:
    # `next_line` (== last_line_index + 1) is folded INTO this payload so the cursor and the tables are
    # one file that always reflects the SAME set of completed batches: there is no window where a torn
    # write leaves the cursor pointing before or after the persisted nodes/edges. The write is atomic
    # (temp file in the same dir, then os.replace), so a crash mid-write leaves EITHER the old complete
    # file OR the new complete file, never a truncated one (no re-consumed batch double-appending
    # nodes/edges, no JSONDecodeError on resume).
    payload = {
        "cursor": next_line,
        "nodes": nodes,
        "edges": edges,
        "callee_edges": {str(k): v for k, v in callee_edges.items()},
        "callgraph": {str(k): sorted(v) for k, v in callgraph.items()},
        "method_fullname": {str(k): v for k, v in method_fullname.items()},
        "method_vertices": {str(k): v for k, v in method_vertices.items()},
        "called": sorted(called),
        "has_param": sorted(has_param),
        "callback_fulls": sorted(callback_fulls),
        "callback_sites": callback_sites,
        "method_annotations": {k: sorted(v) for k, v in method_annotations.items()},
        "method_annotation_text": annotation_text or {},
    }
    dest = Path(work) / "tables.json"
    tmp = Path(work) / "tables.json.tmp"
    tmp.write_text(json.dumps(payload))
    os.replace(tmp, dest)   # atomic rename on the same filesystem


def _read_tables(work) -> tuple:
    """Inverse of `_write_tables`: rehydrate the pass-1 state, restoring set types and int dict keys so
    continued accumulation MERGES additively (dict update / set union) with the pre-crash tables."""
    d = json.loads((Path(work) / "tables.json").read_text())
    callgraph = defaultdict(set)
    for k, v in d["callgraph"].items():
        callgraph[int(k)] = set(v)
    method_annotations = defaultdict(set)
    for k, v in d["method_annotations"].items():
        method_annotations[k] = set(v)
    return (
        d["nodes"], d["edges"],
        {int(k): v for k, v in d["callee_edges"].items()},
        callgraph,
        {int(k): v for k, v in d["method_fullname"].items()},
        {int(k): v for k, v in d["method_vertices"].items()},
        set(d["called"]), set(d["has_param"]), set(d["callback_fulls"]),
        d["callback_sites"], method_annotations,
    )


def _read_annotation_text(work) -> dict:
    """The annotation texts of a resumed build; {} for a checkpoint written before they were kept."""
    return json.loads((Path(work) / "tables.json").read_text()).get("method_annotation_text", {})


def build_envelope(cpg_bin: str, work, profile, *, queue_size: int = 64,
                   resume: bool = False, simulate_crash_after: Optional[int] = None,
                   mem_stats_path: Optional[str] = None, taint_out: Optional[dict] = None) -> dict:
    """Assemble the SAME `{"nodes","edges","entry_methods","callback_sites","method_annotations"}`
    envelope `project_graphson` returns for the whole graph, but from the per-function stream. Two
    passes over `segments.jsonl`:

      PASS 1 projects structural nodes/edges (Task 6) AND accumulates the cross-method tables the
        stitch needs — `callee_edges` (call id -> callee METHOD id, straight off each callsite's single
        taint callee), `callgraph`, `method_fullname` — plus the entry-point facts (`method_vertices`,
        `called`, `has_param`, `callback_fulls`). Entry ids are then reconstructed via the SAME tested
        `_entry_method_ids_from` the whole graph uses (delta C.3), and `entry_taint` restores the
        GENERIC entry-point-param taint sources.
      PASS 2 builds one `Summary` per segment WITH that segment's closure seam (`cross_rd`/
        `closure_targets`) and the reconstructed `entry_taint`, sets `callee_edges` on each so
        `_callee_map` resolves cross-function hops, then `stitch` produces FLOWS_TO.

    Never `build_summary(mid, ..., None)`: that drops the closure seam and yields 190, not 217.

    `mem_stats_path` (Task 10 diagnostic hook, delta consumer F5): when given, a JSON peak-RSS
    breakdown is written there near the end of the build -- `window_peak_mb` (max bounded decode
    window), `accumulators_mb` (cross-method tables + pass-2 summaries), `batch_mb` (the held
    normalized node/edge batch), `driver_mb` (a fixed Neo4j-driver estimate) -- so the O(repo) terms
    are MEASURED, not assumed. All four are rough-but-honest `_approx_bytes` proxies. When it is None
    (the production default and what every existing test exercises) NO measurement runs and behavior
    is byte-for-byte unchanged.

    `taint_out`, when given, receives `{"tables": {...}}`: where input is read and which calls a value reaches
    (graph/taintflow.py), for the overlay's taint layer. It is computed from the same segments and never
    touches the envelope or the summaries; None computes nothing."""
    work = Path(work); work.mkdir(parents=True, exist_ok=True)
    out = work / "segments.jsonl"
    if not (resume and out.exists()):
        run_producer(cpg_bin, str(out))
    src_names = profile.request_source_names if profile else T._REQUEST_PARAM_NAMES

    # ---- PASS 1: project structural (Task 6) + accumulate cross-method tables + entry facts ----
    nodes, edges = [], []                       # the normalized batch, held ONCE (Option 2 / §8)
    callee_edges: dict = {}                      # call_id -> callee METHOD id (== _attach_callees cmap)
    callgraph = defaultdict(set)                 # caller mid -> {callee mid}
    method_fullname: dict = {}                   # method_id -> FULL_NAME
    method_vertices: dict = {}                   # method_id -> its METHOD vertex (for the entry test)
    called: set = set(); has_param: set = set(); callback_fulls: set = set()
    callback_sites: list = []                    # overlay extra: real calls passing a function argument
    method_annotations = defaultdict(set)        # overlay extra: method FULL_NAME -> {annotation name}
    annotation_text: dict = {}                   # overlay extra: method FULL_NAME -> {annotation name: text}
    # Resume (Task 9): reload the durable cursor + pass-1 state and CONTINUE accumulating from there.
    # dict update / set union are additive, so continuing the merge from the reloaded tables yields the
    # same result as an uninterrupted run. A fresh run seeds the FILE nodes from the preamble; a resumed
    # run already carries them inside the reloaded `nodes`, so it must NOT re-seed them.
    start = 1
    if resume and out.exists() and (Path(work) / "tables.json").exists():
        start = _read_cursor(work)
        (nodes, edges, callee_edges, callgraph, method_fullname,
         method_vertices, called, has_param, callback_fulls,
         callback_sites, method_annotations) = _read_tables(work)
        annotation_text = _read_annotation_text(work)
    else:
        for f in _read_preamble(str(out))["files"]:
            nodes.append({"label": "FILE", "id": f["id"], "props": {"NAME": f["properties"].get("NAME")}})
    processed = 0                                # per-function segments consumed THIS run
    window_peak_bytes = 0                         # Task 10: max bounded-window bytes (measured iff mem_stats_path)
    it = _iter_segments(str(out), start)
    while True:
        batch = list(islice(it, queue_size))     # bounded window: <= queue_size decoded at once (§8)
        if not batch:
            break
        if mem_stats_path is not None:
            # PROXY for the resident decode-window term: the JSON size of the <=queue_size decoded
            # segments held at once (this `batch` IS the `list(islice(...))` window). Bounded by
            # queue_size, so this stays flat as the repo grows -- that is exactly the invariant we
            # want to see. Only computed when the diagnostic hook is on, so the None path is untouched.
            window_peak_bytes = max(window_peak_bytes, _approx_bytes(batch))
        for i, seg in batch:
            proj = project_graphson(_seg_to_graphson(seg), profile=profile)
            snodes, sedges = _structural_from(seg, proj)
            nodes.extend(snodes); edges.extend(sedges)
            callback_sites.extend(proj["callback_sites"])
            for full, names in proj["method_annotations"].items():
                method_annotations[full].update(names)
            for full, texts in proj["method_annotation_text"].items():
                annotation_text.setdefault(full, {}).update(texts)
            mid = seg["method_id"]
            method_fullname[mid] = _method_fullname(seg)
            method_vertices[mid] = next(v for v in seg["vertices"] if v["id"] == mid)
            # Cross-function callee map + call graph + the `called` set (entry detection), ALL from
            # `call_edges` -- EVERY CALL -> METHOD out-edge, last-write-wins. This is byte-identical to
            # the oracle's callee relation (collapse_flows' `callee[o] = i` and taint_summary._attach_callees'
            # cmap, both last-wins over ALL CALL edges). It is NOT the taint `callsites` subset, which
            # keeps only real calls with their FIRST callee: that drops the <operator>.* callee edges AND
            # mis-resolves a multi-callee real call to its first callee, so `stitch_target` hops to the
            # wrong param and OVER-produces `inferred` FLOWS_TO on a GENERIC repo (PyGoat: 1078 vs 1075).
            # `call_edges` last-wins reproduces the oracle cmap exactly (0 differing keys on both repos).
            #
            # ORDER (Task 8 Minor-1, tie-break of record): every CALL -> METHOD edge for a given call lives
            # in that call's OWNING segment, so `callee_edges` is order-independent ACROSS segments --
            # shuffling the per-function segment lines cannot change any key's value (proven by
            # test_stream_order_independence). WITHIN a segment, the last-wins over `seg['call_edges']` is
            # the deterministic tie-break: that list is emitted in whole-graph GraphSON edge order by the
            # producer (inherited from collapse_flows, which is equally order-dependent on the same order),
            # so it must stay producer-deterministic. Segment order is free; within-segment order is not.
            for _call_id, callee_id in seg["call_edges"]:
                if callee_id is not None:
                    callee_edges[_call_id] = callee_id     # last-wins == collapse_flows' callee[o] = i
                    callgraph[mid].add(callee_id)
                    called.add(callee_id)
            for v in seg["vertices"]:
                if v["label"] == "METHOD_REF":
                    mfn = v["properties"].get("METHOD_FULL_NAME")
                    if isinstance(mfn, str) and mfn:
                        callback_fulls.add(mfn)
            if any(e["label"] == "AST" and e["outVLabel"] == "METHOD"
                   and e["inVLabel"] == "METHOD_PARAMETER_IN" for e in seg["edges"]):
                has_param.add(mid)
        # Durable checkpoint at the bounded-window boundary (Task 9): persist the pass-1 tables AND the
        # cursor (next unconsumed line) as ONE atomic file, so cursor and tables always reflect the SAME
        # set of completed batches (a torn write can never re-consume a batch and double-append its
        # nodes/edges). A crash before the single end-of-build persist (Option 2) loses only the DB write;
        # resume replays pass 1 from here and re-runs the cheap, deterministic pass 2.
        last_line_index = batch[-1][0]
        processed += len(batch)
        _write_tables(work, last_line_index + 1, nodes, edges, callee_edges, callgraph,
                      method_fullname, method_vertices, called, has_param, callback_fulls,
                      callback_sites, method_annotations, annotation_text)
        if simulate_crash_after is not None and processed >= simulate_crash_after:
            raise SimulatedCrash(f"stop after {processed} segments (cursor at {last_line_index + 1})")

    # entry-point reconstruction (C.3), reusing the refactored tested logic
    entry_ids = J._entry_method_ids_from(method_vertices, called, has_param, callback_fulls)
    entry_methods = sorted({method_fullname[e] for e in entry_ids
                            if method_fullname.get(e) is not None})
    entry_taint = (frozenset(entry_ids)
                   if (profile is not None and profile.entrypoint_params_are_sources) else None)

    # ---- PASS 2: build_summary per segment WITH the closure seam + entry_taint ----
    summaries: dict = {}
    taint_parts: list = []
    for i, seg in _iter_segments(str(out), 1):
        mid = seg["method_id"]
        sub, cross = _seg_to_graphson(seg), _seg_cross_rd(seg)
        summaries[mid] = T.build_summary(mid, sub, src_names, entry_taint,
                                         cross_rd=cross,
                                         closure_targets=seg["closure_targets"])
        summaries[mid].callee_edges = callee_edges     # _callee_map reads this off any summary
        if taint_out is not None:
            taint_parts.append(taintflow.segment_tables(mid, sub, cross, seg["closure_targets"]))
    flows = T.stitch(summaries, dict(callgraph),
                     request_source_names=src_names, entrypoint_method_ids=entry_taint)
    edges.extend(flows)
    if taint_out is not None:
        passed = {full for site in callback_sites for full in site["method_refs"]}
        roots = taintflow.root_functions(method_vertices, method_fullname, called, has_param, passed, callgraph)
        by_full = {full: vid for vid, full in method_fullname.items() if full is not None}
        handed = {site["call"]: {by_full[f] for f in site["method_refs"] if f in by_full}
                  for site in callback_sites}
        taint_out["tables"] = taintflow.merge_tables(taint_parts, callee_edges, roots,
                                                     {call: mids for call, mids in handed.items() if mids})

    # ---- Task 10: measured peak-RSS breakdown (delta consumer F5), written iff a hook path is given ----
    # The batch (nodes+edges) is now at its resident PEAK -- fully assembled, still held before the
    # single end-of-build persist (Option 2). We size the O(repo) terms with `_approx_bytes` proxies so
    # the report can show WHICH term dominates (expected: batch_mb) rather than assuming it. This block
    # is a pure diagnostic side effect: it does not touch `nodes`/`edges`, so the returned envelope --
    # and thus the None-default path -- is byte-for-byte identical.
    if mem_stats_path is not None:
        MB = 1024 * 1024
        batch_bytes = _approx_bytes(nodes) + _approx_bytes(edges)
        accumulators_bytes = (
            _approx_bytes(callee_edges) + _approx_bytes(callgraph)
            + _approx_bytes(method_fullname) + _approx_bytes(method_vertices)
            + _approx_bytes(called) + _approx_bytes(has_param) + _approx_bytes(callback_fulls)
            + _approx_bytes(callback_sites) + _approx_bytes(method_annotations)
            + _approx_bytes(summaries))          # summaries still resident -> falls to repr-length proxy
        breakdown = {
            "window_peak_mb": window_peak_bytes / MB,
            "accumulators_mb": accumulators_bytes / MB,
            "batch_mb": batch_bytes / MB,
            "driver_mb": _DRIVER_MB_ESTIMATE,    # fixed estimate, not repo-scaled (see module constant)
        }
        Path(mem_stats_path).write_text(json.dumps(breakdown))

    # Sorted like project_graphson's, so neither depends on segment order.
    return {"nodes": nodes, "edges": edges, "entry_methods": entry_methods,
            "callback_sites": sorted(callback_sites, key=lambda s: s["call"]),
            "method_annotations": {k: sorted(method_annotations[k]) for k in sorted(method_annotations)},
            "method_annotation_text": {k: dict(sorted(annotation_text[k].items())) for k in sorted(annotation_text)}}
