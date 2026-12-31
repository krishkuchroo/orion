"""Build a code graph for a repo and persist it into Orion's own Neo4j, returning the scan_id.

Standalone (no sentryV2 dependency): repo -> Joern CPG (~/joern) -> canonical schema -> Orion's
Neo4j on 7688. Single-scan lifecycle — each build clears its own scan partition and reloads, so
scans never accumulate or contaminate each other.

    scan_id = sha1(abspath(repo) + "|" + commit_sha_or_'nocommit')

is deterministic: the same repo at the same commit always resolves to the same scan_id (re-builds
MERGE idempotently).
"""
from __future__ import annotations

import hashlib
import os
import subprocess
import time
from datetime import datetime, timezone

from .contracts import OnEvent, ProgressEvent
from .graph import deps, findings_store, joern_adapter, overlay_store, pathfind, persist, profiles, reachability, scans
from .graph import overlay as overlay_plan      # `overlay` is a parameter of build()


def _event(phase: str, event: str, *, detail: str = "") -> ProgressEvent:
    """One build-phase ProgressEvent dict (see contracts.ProgressEvent for the key contract)."""
    return {"ts": datetime.now(timezone.utc).isoformat(), "phase": phase, "shape": None,
            "lead": None, "turn": None, "event": event, "detail": detail}


def _timed(on_event: OnEvent | None, label: str, fn):
    """Run `fn`, emit a 'build'/'timing' event carrying its wall-clock, and return (result, seconds).

    The build's parse/consume/normalize/persist split was invisible: the run log had one 'build
    start' and one 'build done', so an 11-minute build gave no clue WHICH sub-phase dominated. These
    timing events land in progress.jsonl, so a side-by-side run can diff exactly where the time goes
    (this is the measurement that item 0 exists to provide). Monotonic clock so a wall-clock change
    mid-build never yields a negative duration."""
    t0 = time.monotonic()
    result = fn()
    dt = time.monotonic() - t0
    if on_event is not None:
        on_event(_event("build", "timing", detail=f"{label}: {dt:.1f}s"))
    return result, dt


def _ambiguity_warning(repo_path: str, language: str | None,
                       frontend: str) -> ProgressEvent | None:
    """A 'build'/'warn' event when `repo` carries more than one language marker and the user did
    NOT pin --language; else None. Pure -- only file-existence checks, no Joern/Neo4j -- so the
    warn path is testable without any infrastructure. A polyglot repo is never scanned silently:
    the caller emits this so the picked frontend, and the --language escape hatch, are both visible.
    """
    if language is not None:
        return None
    markers = joern_adapter.detect_language_markers(repo_path)
    if len(markers) <= 1:
        return None
    found = ", ".join(name for name, _ in markers)
    return _event("build", "warn",
                  detail=(f"repo has multiple language markers ({found}); scanning as {frontend} "
                          f"-- override with `orion scan --language <frontend>` if wrong"))


def _persist_warning(summary) -> ProgressEvent | None:
    """A 'build'/'warn' event when persist's write counters disagree with the batch, else None. An
    edge whose endpoint is missing is skipped by MATCH...CREATE without any error, so this is the
    only place a normal (non-strict) run hears about it. Pure -- testable on a real summary."""
    mismatches = summary.get("mismatches") if isinstance(summary, dict) else None
    if not mismatches:
        return None
    return _event("build", "warn",
                  detail="persist wrote a different number of rows than the batch holds -- "
                         + "; ".join(mismatches))


def _precompute(on_event: OnEvent | None, label: str, fn) -> dict:
    """Run one build-time precompute step (reachability / centrality / pathfind) under `_timed`. These
    are ranking HINTS, so a failure must not cost the scan its graph: it becomes a 'build'/'error'
    event and {"error": ...} (kept in the scan record), and the build carries on without it."""
    try:
        result, _ = _timed(on_event, label, fn)
        return result
    except Exception as exc:  # noqa: BLE001 -- a hint step is never fatal to the build
        if on_event is not None:
            on_event(_event("build", "error", detail=f"{label} failed, continuing without it: {exc}"))
        return {"error": f"{type(exc).__name__}: {exc}"}


def _write_overlay(scan_id: str, make_plan, on_event: OnEvent | None) -> tuple[str | None, list[str]]:
    """Lay the security overlay over the persisted scan; (its status for the scan record, mismatches). Same
    contract as `_precompute`: a failure is one 'build'/'error' event, never a failed build.

    `make_plan()` gives the OverlayPlan; None means no overlay is wanted. Persist does not know the overlay's
    labels, so an earlier build's overlay is always cleared first, and a half-written one is cleared too."""
    mismatches: list[str] = []

    def run() -> dict:
        overlay_store.clear(scan_id)
        if make_plan is None:
            return {}
        mismatches.extend(overlay_store.write(make_plan())["mismatches"])
        return {"linked": overlay_store.link_text(scan_id, mismatches=mismatches)}

    out = _precompute(on_event, "overlay", run)
    if "error" in out:
        try:
            overlay_store.clear(scan_id)
        except Exception:  # noqa: BLE001 -- best-effort; the failure itself is already reported
            pass
        return overlay_store.error_status(out["error"]), []
    if make_plan is None:
        return None, []
    if on_event is not None:
        on_event(_event("build", "timing", detail=f"overlay: {out['linked']} functions linked to their text"))
        if mismatches:
            on_event(_event("build", "warn", detail="the overlay was not written as planned -- "
                                                    + "; ".join(mismatches)))
    status = f"error: {len(mismatches)} mismatches" if mismatches else overlay_store.COMPLETE
    return status, [f"overlay {m}" for m in mismatches]


def _record_counts(summary, **precompute) -> dict:
    """What the scan record keeps: rows written per label / rel type, persist's mismatches, and the
    precompute summaries."""
    counts = summary.get("counts", {}) if isinstance(summary, dict) else {}
    return {"nodes": {k: t["written"] for k, t in counts.get("nodes", {}).items()},
            "edges": {k: t["written"] for k, t in counts.get("edges", {}).items()},
            "mismatches": summary.get("mismatches", []) if isinstance(summary, dict) else [],
            "precompute": precompute}


def _commit_sha(repo: str) -> str:
    """The checked-out commit of `repo`, or 'nocommit' if it is not a git repo / git is absent.
    Degrades to the sentinel rather than crashing — a plain directory is a valid scan target."""
    try:
        out = subprocess.run(
            ["git", "-C", repo, "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=10)
        if out.returncode == 0 and out.stdout.strip():
            return out.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return "nocommit"


def scan_id_for(repo_path: str, profile: profiles.Profile | None = None) -> str:
    """Deterministic scan identity for a repo (abspath + commit), plus the profile name when the
    build uses a profile other than the one `select_profile` picks (e.g. `with_lm_sinks`): such a
    profile changes the CandidateFlows, so it must not share -- and clear -- the default partition.
    No profile, or the auto-selected one, gives exactly the original abspath|commit id."""
    abspath = os.path.abspath(repo_path)
    key = f"{abspath}|{_commit_sha(abspath)}"
    if profile is not None and profile.name != profiles.select_profile(repo_path).name:
        key += f"|{profile.name}"
    return hashlib.sha1(key.encode("utf-8")).hexdigest()


def build(repo_path: str, language: str | None = None,
          on_event: OnEvent | None = None, *,
          stream: bool = False, queue_size: int = 64,
          scan_id: str | None = None, mem_stats_path: str | None = None,
          on_batch=None, profile: profiles.Profile | None = None, overlay: bool = True,
          incremental: bool = False) -> str:
    """Build `repo_path` into Orion's graph and return its scan_id. Clears then loads that scan.

    `language` pins the Joern frontend (jssrc/pythonsrc/gosrc/javasrc), overriding auto-detection;
    when omitted the frontend is guessed from the repo's markers and -- if `on_event` is given and
    the repo is polyglot -- a 'warn' event names the pick and the --language override.

    `stream=True` takes the streaming per-function build (parse/reuse cpg.bin, NO whole-graph export;
    the per-function producer -> bounded consumer assembles the SAME envelope) instead of the legacy
    joern-export blob; `queue_size` bounds how many function segments the consumer decodes at once.
    `scan_id` overrides the deterministic identity so two builds of the SAME repo (e.g. a legacy vs a
    stream parity check) persist into DISTINCT partitions instead of clobbering each other.

    `mem_stats_path` is a stream-only diagnostic hook (Task 10): when set, the stream branch's
    `build_envelope` writes a measured peak-RSS breakdown JSON there. It is IGNORED on the legacy
    path (which has no bounded consumer to measure); passing it never changes the returned scan_id.

    `on_batch` (item 4) is an optional `Callable[[schema.Batch], None]` run CONCURRENTLY with persist
    on the freshly-normalized batch, so an independent batch consumer (the semantic index) overlaps
    the persist write and wall-clock trends toward max(persist, on_batch) instead of the sum. It must
    read the in-memory batch (not the persisted graph) and must not need persist to finish; persist's
    clear is label-scoped so it won't wipe what on_batch writes. It is best-effort: an exception in
    on_batch is reported via on_event and never aborts the build.

    `profile`, when given, is used instead of `profiles.select_profile(...)` for BOTH the taint-source
    model and the pathfind sink vocabulary (e.g. `profiles.with_lm_sinks(...)`); None keeps the
    auto-selected profile exactly as before. A non-default `profile` also gets its own scan_id (see
    `scan_id_for`).

    `overlay` adds the security overlay (graph/overlay.py) once persist and `on_batch` are both done. It
    changes nothing persist wrote, and a failure is recorded on the scan instead of raised. False leaves
    the scan without one, even when an earlier build of it had one.

    `incremental` (stream builds only) parses just the files with no entry in the per-file segment cache
    (graph/incremental.py) and falls back to a whole-repo parse when that is not safe. False, the default,
    never touches the cache."""
    scan_id = scan_id or scan_id_for(repo_path, profile)
    frontend, display_language = joern_adapter.resolve_language(repo_path, language)
    if on_event is not None:
        warn = _ambiguity_warning(repo_path, language, frontend)
        if warn is not None:
            on_event(warn)
    if profile is None:
        profile = profiles.select_profile(repo_path, display_language)
    t_build0 = time.monotonic()
    taint: dict = {}        # filled by either build: graph/taintflow.py's tables, for the overlay
    # ---- incremental: parse only changed files (graph/incremental.py) ----
    incremental_extra: dict = {}
    if incremental and not stream and on_event is not None:
        on_event(_event("build", "warn", detail="--incremental needs the streaming build; ignored with --no-stream"))
    if stream and incremental:
        import json
        import shutil
        import tempfile
        from .graph import cache as segment_cache, incremental as incremental_build, stream_build
        inc_work = tempfile.mkdtemp(prefix="orion_incremental_")
        try:
            (_, inc_stats), _ = _timed(
                on_event, "segments (incremental)",
                lambda: incremental_build.build_segments(repo_path, frontend, segment_cache.SegmentCache(), inc_work))
            # resume=True with a segments.jsonl already in place: the consumer reads it, the producer never runs.
            envelope, _ = _timed(
                on_event, "consume (stream envelope)",
                lambda: stream_build.build_envelope("", inc_work, profile, queue_size=queue_size, resume=True,
                                                    mem_stats_path=mem_stats_path, taint_out=taint))
        finally:
            shutil.rmtree(inc_work, ignore_errors=True)
        incremental_extra = {"incremental": json.dumps(inc_stats, sort_keys=True)}    # the record takes scalars
        if on_event is not None:
            on_event(_event("build", "timing", detail=f"incremental: {incremental_extra['incremental']}"))
    # ---- end incremental ----
    elif stream:
        import tempfile
        from pathlib import Path
        from .graph import stream_build
        # parse or reuse cpg.bin, NO export
        cpg_bin, _ = _timed(on_event, "parse (cpg.bin)",
                            lambda: joern_adapter.ensure_cpg(repo_path, frontend))
        work = Path(tempfile.mkdtemp(prefix="orion_stream_"))
        envelope, _ = _timed(
            on_event, "consume (stream envelope)",
            lambda: stream_build.build_envelope(str(cpg_bin), work, profile, queue_size=queue_size,
                                                mem_stats_path=mem_stats_path, taint_out=taint))
    else:
        envelope, _ = _timed(on_event, "parse+export (legacy)",
                             lambda: joern_adapter.export_repo(repo_path, frontend, profile, taint_out=taint))
    dependencies = deps.parse_dependencies(repo_path)
    batch, _ = _timed(
        on_event, "normalize",
        lambda: joern_adapter.normalize(envelope, scan_id, language=display_language,
                                        dependencies=dependencies))
    # Build-time precompute (Item 1): tag every method/call with entry-point reachability + hop
    # distance, mutating batch.nodes props IN PLACE. Must run BEFORE the on_batch thread below, which
    # reads the same batch concurrently -- doing it here keeps the mutation single-threaded and the
    # new props are picked up by persist's `SET n += row.props`. Pure/in-memory: never fatal to a build
    # (each step is guarded by _precompute: a failure is an 'error' event + a note in the scan record).
    reach = _precompute(on_event, "reachability", lambda: reachability.tag_reachability(batch))
    if on_event is not None and "error" not in reach:
        on_event(_event("build", "timing",
                        detail=f"reachability: {reach['reached_methods']}/{reach['total_methods']} methods, "
                               f"{reach['reached_calls']}/{reach['total_calls']} calls reachable from an entry point"))
    # Item 3a: betweenness centrality over the reachable call graph (chokepoint / blast-radius score).
    # Runs AFTER reachability (reads reachable_from_entry) and, like it, mutates batch props in place
    # before the on_batch thread. networkx; never fatal.
    cent = _precompute(on_event, "centrality", lambda: reachability.tag_centrality(batch))
    if on_event is not None and "error" not in cent:
        on_event(_event("build", "timing",
                        detail=f"centrality: {cent['nodes']} reachable nodes, "
                               f"max betweenness {cent['max_centrality']:.3f}"))
    # Item 2: precompute ranked source->sink candidate flows as :CandidateFlow nodes. Runs after
    # centrality (ranks by it) and before the on_batch thread; profile supplies the sink vocabulary.
    flows = _precompute(on_event, "pathfind", lambda: pathfind.pathfind(batch, profile))
    if "error" in flows:   # never persist a half-emitted flow list; `orion reanalyze` can redo it
        batch.nodes[:] = [(label, p) for label, p in batch.nodes if label != "CandidateFlow"]
    elif on_event is not None:
        on_event(_event("build", "timing",
                        detail=f"pathfind: {flows['flows']} candidate flows from {flows['sources']} "
                               f"sources to {flows['sinks']} sink hits"))
    # The scan record says 'building' BEFORE persist clears the partition and 'complete' only after it
    # returns, so a build that dies in between leaves a record `--scan-id` refuses.
    scans.mark_building(scan_id, commit=_commit_sha(os.path.abspath(repo_path)), profile=profile.name)
    if on_batch is not None:
        # Overlap the batch consumer (semantic index) with persist (item 4). on_batch reads the
        # in-memory batch, so it does not wait on persist; persist's label-scoped clear won't wipe
        # its writes. Best-effort: a consumer failure is reported, never fatal to the build.
        import threading

        def _run_on_batch() -> None:
            try:
                on_batch(batch)
            except Exception as exc:  # noqa: BLE001 -- concurrent consumer must never crash the build
                if on_event is not None:
                    on_event(_event("build", "error",
                                    detail=f"concurrent batch consumer failed, continuing: {exc}"))

        th = threading.Thread(target=_run_on_batch, name="orion-on-batch", daemon=True)
        th.start()
        summary, _ = _timed(on_event, "persist", lambda: persist.persist(batch))
        th.join()
    else:
        summary, _ = _timed(on_event, "persist", lambda: persist.persist(batch))
    try:
        findings_store.relink(scan_id)      # findings outlive the nodes persist just replaced
    except Exception as exc:  # noqa: BLE001 -- links are a convenience; the build goes on
        if on_event is not None:
            on_event(_event("build", "warn", detail=f"earlier findings were not linked to the new graph: {exc}"))
    if taint.get("tables") is not None:
        envelope["taint_tables"] = taint["tables"]      # an extra the overlay reads; `normalize` is already done
    make_plan = (lambda: overlay_plan.build_plan(batch, envelope, profile, repo_path)) if overlay else None
    overlay_status, overlay_mismatches = _write_overlay(scan_id, make_plan, on_event)
    counts = _record_counts(summary, reachability=reach, centrality=cent, pathfind=flows)
    counts["mismatches"] = counts["mismatches"] + overlay_mismatches
    scans.mark_complete(scan_id, counts, overlay=overlay_status, **incremental_extra)
    if on_event is not None:
        warn = _persist_warning(summary)
        if warn is not None:
            on_event(warn)
        # Surface persist's own clear/nodes/edges split when the persist layer reports it (it does
        # once the chunked/parallel persister lands); harmless no-op until then.
        timings = summary.get("timings") if isinstance(summary, dict) else None
        if timings:
            on_event(_event("build", "timing", detail="persist split -- "
                            + ", ".join(f"{k} {v:.1f}s" for k, v in timings.items())))
        on_event(_event("build", "timing",
                        detail=f"TOTAL graph build: {time.monotonic() - t_build0:.1f}s "
                               f"({len(batch.nodes)} nodes, {len(batch.edges)} edges)"))
    return scan_id
