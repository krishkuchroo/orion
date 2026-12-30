"""`orion scan <repo>` end to end: build the graph, discover leads, verify them, report.

    orion scan ./NodeGoat                  # build the graph, then discover + verify + report
    orion scan --scan-id <id>               # skip the build, run against an existing scan graph
    orion scan ./NodeGoat --watch           # follow live progress while the scan runs
    orion scan ./NodeGoat --json out.json   # also write the verdicts as JSON
    orion scan ./NodeGoat --quiet           # suppress per-event prints (still logs to file)
    orion scan ./NodeGoat --engine lm --model <path>   # in-process Orion-LM discovery, no claude
    orion scan ./NodeGoat --engine agent                # agent investigates and checks, model from ORION_LLM_*

Discovery and verification are two SEPARATE `claude -p` sessions (see the design doc) fanned out
and joined here; this module owns only the wiring -- build -> index -> discover -> verify ->
report -- and the run's progress log.

`--engine lm` (default: `claude`) swaps discovery for the in-process Orion-LM engine
(`orion/lm/engine.py`, MLX-LM; never `claude_cli`) and SKIPS the verifier: every lead is reported
as INCONCLUSIVE "unverified (engine=lm)". The lm sink profile (`profiles.with_lm_sinks`) is applied
at BUILD time so the graph carries the extra CandidateFlows (and gets its own scan_id). With
`--scan-id`, the scan's OrionScan record must say it finished building with the profile the engine
needs, or the scan is refused with the command that rebuilds it.

    orion gc --keep 3 [--prefix P] [--dry-run] [--include-unrecorded]   # delete old scan partitions
    orion reanalyze --scan-id <id> [--engine claude|lm]   # recompute CandidateFlows, no Joern
    orion check --scan-id <id> [--json | --fingerprint]   # does this scan's graph hold together?

graph_build / embed / discover / verify pull in the Neo4j driver, the local embedding model, and
the `claude` CLI subprocess wrapper. Those are imported LAZILY inside `_run_scan`, not at module
scope, so `orion --help` and `import orion.cli` stay cheap and don't fail merely because one of
those modules is mid-edit elsewhere.
"""
from __future__ import annotations

import argparse
import dataclasses
import datetime
import json
import sys
import threading
import time
from pathlib import Path


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _event(phase: str, event: str, *, shape=None, lead=None, turn=None, detail: str = "") -> dict:
    """Build one ProgressEvent dict (see contracts.ProgressEvent for the key contract)."""
    return {
        "ts": _now(),
        "phase": phase,
        "shape": shape,
        "lead": lead,
        "turn": turn,
        "event": event,
        "detail": detail,
    }


def _run_dir(scan_id: str) -> str:
    ts = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    path = Path(".orion") / "runs" / scan_id / ts
    path.mkdir(parents=True, exist_ok=True)
    return str(path)


def lm_verdicts(leads: list) -> list:
    """The lm engine's leads as verdicts. There is no independent verifier on this engine (yet), so
    every lead is reported INCONCLUSIVE "unverified (engine=lm)" -- never an invented CONFIRM.
    `report._ORDER` ranks INCONCLUSIVE, so the report and --json work unchanged. Shared with the eval
    harness's in-process orion-lm arm (eval/arms/lm.py), whose findings.json must match --json."""
    from .contracts import Verdict
    return [Verdict(lead, "INCONCLUSIVE", "unverified (engine=lm)") for lead in leads]


def write_verdicts_json(path, verdicts: list) -> int:
    """Write `verdicts` as the `--json` payload (a JSON list of dataclasses.asdict(Verdict)) and
    return how many were written."""
    payload = [dataclasses.asdict(v) for v in verdicts]
    Path(path).write_text(json.dumps(payload, indent=2, default=str))
    return len(payload)


def _load_lm_model(path: str):
    """Load the Orion-LM model wrapper for `path` (MLX-LM, llama-cpp fallback). A seam: tests replace
    it, and the MLX import stays inside the lm branch -- `orion.lm.model`'s top level is stdlib-only."""
    from .lm import model as lm_model
    return lm_model.load(path)


# ---- agent scan engine ------------------------------------------------------------------------
def _open_agent_model(repo: str, on_event):
    """Open the agent's model from the `ORION_LLM_*` configuration. A seam: tests replace it."""
    from .agent import config as llm_config, models
    return models.open_model(llm_config.load_config(), repo, on_event)


def _is_agent_refusal(exc: BaseException) -> bool:
    """True for the agent engine's EngineRefused, told without importing the engine."""
    return type(exc).__name__ == "EngineRefused" and type(exc).__module__ == "orion.agent.scan.engine"
# ---- end agent scan engine --------------------------------------------------------------------


def _write_run_json(run_dir: str, info: dict) -> None:
    """Rewrite `<run_dir>/run.json` (the run's own record: scan_id, repo, engine, status). Best-effort,
    like the progress log: a full disk must not take the scan down with it."""
    try:
        tmp = Path(run_dir) / "run.json.tmp"
        tmp.write_text(json.dumps(info, indent=2, default=str))
        tmp.replace(Path(run_dir) / "run.json")
    except OSError:
        pass


def _run_scan(args: argparse.Namespace) -> int:
    """`orion scan`, plus the run record: once the run dir exists, `run.json` says `running`, and on
    the way out `complete` or `failed` (with the error). The pipeline itself is `_scan_pipeline`."""
    info: dict = {}

    def on_run_dir(scan_id: str, run_dir: str) -> None:
        info.update(run_dir=run_dir, scan_id=scan_id,
                    repo=str(Path(args.repo).resolve()) if args.repo else None,
                    engine=getattr(args, "engine", "claude"), language=args.language,
                    status="running", started=_now(), finished=None)
        _write_run_json(run_dir, info)

    def finish(status: str, error: str | None = None) -> None:
        if not info:
            return   # refused before a run dir existed (usage error): nothing to record
        info.update(status=status, finished=_now())
        if error:
            info["error"] = error
        _write_run_json(info["run_dir"], info)

    try:
        rc = _scan_pipeline(args, on_run_dir)
    except BaseException as exc:  # noqa: BLE001 -- record, then re-raise unchanged
        # ---- agent scan engine: a refusal is one line and exit code 1, not a traceback ----
        if _is_agent_refusal(exc):
            print(f"orion scan: {exc}", file=sys.stderr)
            finish("failed", str(exc))
            return 1
        # ---- end agent scan engine ----
        finish("failed", f"{exc.__class__.__name__}: {exc}")
        raise
    finish("complete" if rc == 0 else "failed", None if rc == 0 else f"exit code {rc}")
    return rc


def _scan_pipeline(args: argparse.Namespace, on_run_dir) -> int:
    # Cheap arg validation BEFORE the heavy lazy imports below, so a typo'd path fails instantly
    # instead of after loading the embedding model / Neo4j driver.
    if not args.scan_id and not args.repo:
        print("orion scan: provide a repo path or --scan-id", file=sys.stderr)
        return 2
    # A missing repo path must fail here with a clear message -- otherwise it reaches joern-parse,
    # which dies with a Java AssertionError stack trace ("Input path does not exist") that reads like
    # an Orion crash. This also catches the aftermath of a failed `git clone` (empty/absent dir).
    if args.repo and not Path(args.repo).is_dir():
        print(f"orion scan: repo path not found or not a directory: {args.repo}", file=sys.stderr)
        return 2
    lm_engine = getattr(args, "engine", "claude") == "lm"
    # There is no default model path: `--engine lm` without `--model` is a usage error, not a crash
    # deep inside the pipeline after the graph has been built.
    if lm_engine and not args.lm_model:
        print("orion scan: --engine lm needs --model <path to the Orion-LM model>", file=sys.stderr)
        return 2
    # The repo path is the engine's `read_code` sandbox. Without it the only fallback would be the
    # CWD -- Orion's own checkout (CLAUDE.md, eval/, answer keys) -- which must never be what the
    # model reads. So unlike the claude path, --scan-id alone is not enough here.
    if lm_engine and not args.repo:
        print("orion scan: --engine lm needs the repo path for read_code even with --scan-id", file=sys.stderr)
        return 2
    # ---- agent scan engine: it reads the same graph as lm, and reads source too ----
    agent_engine = getattr(args, "engine", "claude") == "agent"
    if agent_engine and not args.repo:
        print("orion scan: --engine agent needs the repo path for read_code even with --scan-id", file=sys.stderr)
        return 2
    # ---- end agent scan engine ----

    # Deferred on purpose -- see module docstring.
    from . import config, discover, embed, graph_build, graphdb, report, verify
    from .monitor import run_logger, tail

    # The lm sink profile must be in the graph, so it is chosen BEFORE the build and handed to
    # graph_build.build(profile=). select_profile ignores the language today (it only keys on
    # package.json/express), so passing none here mirrors the discovery-profile pick below; build
    # resolves the Joern frontend itself and would select the same base profile.
    lm_profile = None
    if (lm_engine or agent_engine) and args.repo:   # one build serves both engines
        from .graph import profiles
        lm_profile = profiles.with_lm_sinks(profiles.select_profile(args.repo))

    # --scan-id trusts only a scan whose OrionScan record says it finished building with the profile
    # this engine needs; anything else (no record, a crashed build, the other profile) is refused here,
    # before any discovery runs, with the command that rebuilds it.
    if args.scan_id:
        from .graph import scans
        problem = scans.check_usable(args.scan_id, engine="lm" if lm_engine else "agent" if agent_engine else "claude",
                                     repo=args.repo)
        if problem:
            print(f"orion scan: {problem}", file=sys.stderr)
            return 2

    needs_build = not args.scan_id
    # The lm profile changes the CandidateFlows, so its graph gets its own scan_id (scan_id_for adds
    # the profile name); the claude path calls scan_id_for exactly as before.
    scan_id_kwargs = {"profile": lm_profile} if lm_profile is not None else {}
    scan_id = args.scan_id or graph_build.scan_id_for(args.repo, **scan_id_kwargs)
    if getattr(args, "run_dir", None):
        # The caller (the UI) picked the directory so it can follow the log from the first event.
        Path(args.run_dir).mkdir(parents=True, exist_ok=True)
        run_dir = str(args.run_dir)
    else:
        run_dir = _run_dir(scan_id)
    on_run_dir(scan_id, run_dir)

    # In --watch mode the foreground `tail` is the one rendering progress (reading the same
    # JSONL), so the background pipeline's own logger stays quiet to avoid printing every event
    # twice. Otherwise the logger prints directly unless the caller asked for --quiet.
    on_event = run_logger(run_dir, quiet=True if args.watch else args.quiet)

    print(f"scan_id: {scan_id}")
    print(f"run log: {run_dir}/progress.jsonl")

    def _index_semantic(batch=None) -> None:
        # Best-effort semantic index. When `batch` is given it runs CONCURRENTLY with persist (item
        # 4, via build's on_batch hook) reading spans from the in-memory batch; otherwise it reads
        # the already-persisted graph (the --scan-id path). Embedding is never fatal to a scan.
        concurrent = batch is not None
        on_event(_event("build", "start", detail="indexing semantic embeddings"
                        + (" (concurrent with persist)" if concurrent else "")))
        try:
            embed.index(args.repo, scan_id, batch=batch)
            on_event(_event("build", "done", detail="semantic index complete"))
        except Exception as exc:  # noqa: BLE001 -- embedding is best-effort, never fatal
            on_event(_event(
                "build", "error",
                detail=f"semantic index failed, continuing graph-only: {exc}",
            ))

    if needs_build:
        on_event(_event("build", "start", detail=f"building graph for {args.repo}"))
        # Overlap the semantic index with persist: build runs _index_semantic(batch) concurrently
        # with the persist write (item 4), so the two independent costs no longer serialize.
        # The claude path passes no `profile` (build auto-selects, exactly as before); the lm path
        # pins the extended-sink profile so pathfind emits the extra CandidateFlows.
        build_kwargs = {"profile": lm_profile} if lm_profile is not None else {}
        if lm_profile is not None:
            on_event(_event("build", "start", detail=f"lm sink profile {lm_profile.name} applied to the build"))
        # ---- incremental ----
        if getattr(args, "incremental", False):
            build_kwargs["incremental"] = True
        # ---- end incremental ----
        graph_build.build(args.repo, args.language, on_event,
                          stream=args.stream, queue_size=args.queue_size,
                          on_batch=_index_semantic, **build_kwargs)
        on_event(_event("build", "done", detail="graph build complete"))
    else:
        on_event(_event("build", "done", detail=f"using existing scan_id {scan_id}"))
        if args.repo:
            _index_semantic()   # --scan-id path: read spans from the already-persisted graph
            # ---- overlay: the text was just re-indexed, so link the functions to it again ----
            from .graph import overlay_store
            try:
                overlay_state = overlay_store.redo(scan_id, "link_text")[0]
            except Exception as exc:  # noqa: BLE001 -- best-effort, like the index itself
                overlay_state = overlay_store.error_status(exc)
            if overlay_state.startswith("error:"):
                on_event(_event("build", "error", detail=f"this scan's overlay is not usable: {overlay_state}"))
            # ---- end overlay ----

    # Best-effort: ensure the GLOBAL exploit-reference corpus is indexed (once) so the verifier's
    # exploit_search tool works. Builds ONLY if the metadata file is present locally -- never
    # downloads mid-scan, never fatal. Run `orion index-exploits` to fetch + build it explicitly.
    try:
        if embed.ensure_exploit_index():
            on_event(_event("build", "done", detail="exploit-reference corpus ready"))
        else:
            on_event(_event("build", "done",
                            detail="exploit corpus not indexed (run `orion index-exploits` to enable)"))
    except Exception as exc:  # noqa: BLE001 -- corpus is advisory; never break a scan over it
        on_event(_event("build", "error", detail=f"exploit corpus index skipped: {exc}"))

    # fp-check (the verifier's source-reading step) sandboxes to this path via --add-dir; fall
    # back to "." when only --scan-id was given and no repo checkout is known.
    repo_for_verify = args.repo or "."

    # Per-stack prompt vocabulary when we know the repo; None keeps the agnostic default prompt.
    profile = None
    if args.repo:
        from .graph import profiles
        profile = profiles.select_profile(args.repo)
    if lm_profile is not None:
        profile = lm_profile   # the same object the graph was built with

    # Opt-in runtime enrichment (--runtime): EXECUTE the target and fold observed coverage back into
    # the graph before discovery reads it. Best-effort by contract -- a failure is an event, never an
    # abort, and it only ADDS props/edges (never touches NODE_KEY labels), so the static graph and its
    # FLOWS_TO parity are untouched. Needs a repo checkout to boot/build; skipped on --scan-id only.
    if getattr(args, "runtime", False):
        if args.repo:
            from . import runtime
            runtime.enrich(scan_id, args.repo, profile, on_event, budget=args.runtime_budget)
        else:
            on_event(_event("runtime", "warn",
                            detail="--runtime needs a repo checkout to execute; skipped on --scan-id"))

    def _pipeline():
        # Size the per-shape discovery timeout to the graph: a bigger graph is a bigger search space
        # and needs longer sweeps (see config.discover_timeout). Sizing is best-effort -- if the
        # count query fails we fall back to the reality-based floor, never abort the scan.
        node_count = 0
        try:
            db = graphdb.GraphDB()
            try:
                node_count = db.node_count(scan_id)
            finally:
                db.close()
        except Exception as exc:  # noqa: BLE001 -- best-effort sizing; the floor is a safe default
            on_event(_event("discover", "warn",
                            detail=f"graph node count unavailable, using base discovery timeout: {exc}"))
        if lm_engine:
            return _pipeline_lm(node_count)
        if agent_engine:
            return _pipeline_agent(node_count)
        d_timeout = config.discover_timeout(node_count)
        on_event(_event("discover", "start",
                        detail=f"discovery fleet starting ({node_count} nodes, per-shape timeout {d_timeout}s)"))
        leads = discover.discover(scan_id, on_event, profile, timeout=d_timeout)
        on_event(_event("discover", "done", detail=f"{len(leads)} candidate leads"))

        on_event(_event("verify", "start", detail=f"verifying {len(leads)} leads"))
        verdicts = verify.verify_all(scan_id, leads, repo_for_verify, on_event)
        on_event(_event("verify", "done", detail=f"{len(verdicts)} verdicts"))
        return verdicts

    def _pipeline_lm(node_count: int):
        # The in-process Orion-LM engine: one local model, no `claude -p`, no verifier. The model is
        # loaded HERE -- after the build -- so Joern and the model are never resident together
        # (16 GB machine). MLX is imported lazily by _load_lm_model; `orion.lm.engine` itself is
        # stdlib + graphdb only.
        from .lm import engine as lm_engine_mod

        on_event(_event("discover", "start",
                        detail=f"Orion-LM discovery starting ({node_count} nodes, engine=lm, "
                               f"loading model {args.lm_model})"))
        model = _load_lm_model(args.lm_model)
        # args.repo, never the "." fallback: it is the read_code sandbox (guarded in pre-flight).
        # Every model step (tokens in/out, seconds, error) goes to <run_dir>/steps.jsonl, so a run can be
        # costed and its failures located afterwards. Best-effort: a failed write is the engine's `warn`.
        steps_path = Path(run_dir) / "steps.jsonl"

        def _log_step(step) -> None:
            with open(steps_path, "a", encoding="utf-8") as f:
                f.write(json.dumps({"ts": datetime.datetime.now(datetime.timezone.utc).isoformat(), **step},
                                   default=str) + "\n")

        leads = lm_engine_mod.discover_lm(scan_id, args.repo, on_event, profile=profile, model=model,
                                          on_step=_log_step)
        try:   # MLX's own peak: psutil cannot see unified (Metal) memory
            import mlx.core as mx
            on_event(_event("discover", "timing", detail=f"mlx peak memory: {mx.get_peak_memory() / 1e6:.0f} MB"))
        except Exception:  # noqa: BLE001 -- a measurement, never fatal
            pass
        on_event(_event("discover", "done", detail=f"{len(leads)} candidate leads"))

        # No independent verifier on this engine (yet): say so loudly and report every lead as
        # INCONCLUSIVE rather than inventing a CONFIRM (lm_verdicts).
        on_event(_event("verify", "done", detail="skipped (engine=lm)"))
        return lm_verdicts(leads)

    # ---- agent scan engine ----------------------------------------------------------------------
    def _pipeline_agent(node_count: int):
        # An agent investigates each work item and a second pass checks each lead from a new context. Every
        # model is opened HERE, after the build, so Joern and a model are never in memory together; the
        # optional judge model is unloaded before the agent's own model is opened, so two models never are.
        from .agent import loop as agent_loop
        from .agent.scan import engine as agent_scan

        agent_scan.check_ready(scan_id)     # refuses before any model is loaded
        steps_path = Path(run_dir) / "steps.jsonl"

        def _log_step(step) -> None:
            try:
                with open(steps_path, "a", encoding="utf-8") as f:
                    f.write(json.dumps({"ts": _now(), **agent_loop.step_to_json(step)}, default=str) + "\n")
            except OSError as exc:
                on_event(_event("discover", "warn", shape="AG", detail=f"a step was not logged: {exc}"))

        signals = None
        if args.judge_model:
            signals = _judge_signals(agent_scan, _log_step)

        on_event(_event("discover", "tool", shape="AG",       # the engine itself writes the start event
                        detail=f"agent scan: opening the model ({node_count} nodes, engine=agent)"))
        try:
            model = _open_agent_model(args.repo, on_event)
        except Exception as exc:  # noqa: BLE001 -- a missing or misconfigured model is a refusal, not a traceback
            raise agent_scan.EngineRefused(
                f"the agent's model could not be opened ({type(exc).__name__}: {exc}); "
                "`orion doctor` shows the model configuration") from None
        try:
            verdicts = agent_scan.run(scan_id, args.repo, on_event, model=model, max_flows=args.max_flows,
                                      max_entries=args.max_entries, lm_signals=signals, on_step=_log_step)
        finally:
            try:   # MLX's own peak: psutil cannot see unified (Metal) memory. Only when MLX is already loaded.
                mx = sys.modules.get("mlx.core")
                if mx is not None:
                    on_event(_event("verify", "timing", shape="AG",
                                    detail=f"mlx peak memory: {mx.get_peak_memory() / 1e6:.0f} MB"))
            except Exception:  # noqa: BLE001 -- a measurement, never fatal
                pass
        return verdicts

    def _judge_signals(agent_scan, log_step) -> dict:
        # --judge-model: the Orion-LM model judges the top flows first. What it flags travels with each work
        # item as a hint. Its leads are not reported, and it is unloaded before the agent's model is opened.
        from .agent.tools import ToolContext
        from .lm import engine as lm_engine_mod

        incomplete: list[str] = []

        def judge_event(e: dict) -> None:
            # Any trouble at all means some flow may not have been judged: an error, a warning (a case that did
            # not fit, a stop), or a step that reports an error in its text.
            if e.get("event") in ("error", "warn") or "[error" in (e.get("detail") or ""):
                incomplete.append(e.get("detail") or "")
            # Its start, lead and done are steps of this scan's discovery, not the scan's own.
            kind = e.get("event") if e.get("event") in ("warn", "error", "timing") else "tool"
            on_event({**e, "event": kind, "lead": None, "detail": f"judge model: {e.get('detail') or ''}"})

        on_event(_event("discover", "tool", shape="AG", detail=f"judge model: loading {args.judge_model}"))
        try:
            judge = _load_lm_model(args.judge_model)
        except Exception as exc:  # noqa: BLE001 -- a wrong path is a refusal, not a traceback
            raise agent_scan.EngineRefused(
                f"the judge model could not be loaded from {args.judge_model} ({type(exc).__name__}: {exc})") from None

        def judge_step(step) -> None:
            if isinstance(step, dict) and step.get("error"):
                incomplete.append(str(step["error"]))
            log_step({**step, "pass": "judge"})

        try:
            leads = lm_engine_mod.discover_lm(scan_id, args.repo, judge_event, profile=profile, model=judge,
                                              max_flows=args.max_flows, on_step=judge_step)
        finally:
            unload = getattr(judge, "unload", None)
            if callable(unload):
                unload()
            del judge
        db = graphdb.GraphDB()
        try:
            signals = agent_scan.signals_from_judge(ToolContext(db=db, scan_id=scan_id, repo_path=args.repo), leads,
                                                    args.max_flows, complete=not incomplete)
        finally:
            db.close()
        flagged = sum(v == "flagged" for v in signals.values())
        on_event(_event("discover", "tool", shape="AG",
                        detail=f"judge model: flagged {flagged} of {len(signals)} flows it gave a signal for"
                               + ("" if not incomplete else "; its pass had errors or warnings, so flows it did "
                                                             "not flag carry no signal")))
        return signals
    # ---- end agent scan engine ------------------------------------------------------------------

    if args.watch:
        stop = threading.Event()
        result: dict = {}

        def _worker() -> None:
            try:
                result["verdicts"] = _pipeline()
            except Exception as exc:  # noqa: BLE001 -- surface, don't swallow
                result["error"] = exc
            finally:
                stop.set()

        thread = threading.Thread(target=_worker, daemon=True)
        thread.start()
        try:
            tail(run_dir, stop)
        except KeyboardInterrupt:
            stop.set()
        thread.join()
        if "error" in result:
            raise result["error"]
        verdicts = result.get("verdicts", [])
    else:
        verdicts = _pipeline()

    on_event(_event("report", "start", detail=f"rendering {len(verdicts)} verdicts"))
    text = report.render(verdicts)
    on_event(_event("report", "done", detail="report rendered"))

    print("\n" + "=" * 70)
    print(text)

    # The run dir always keeps its own verdicts, so a finished run can be reopened (and replayed).
    write_verdicts_json(Path(run_dir) / "verdicts.json", verdicts)
    # ---- findings in the graph: a copy of verdicts.json that can be queried ----
    from .graph import findings_store
    try:
        findings_store.write(scan_id, Path(run_dir).resolve().name, getattr(args, "engine", "claude"), verdicts)
    except Exception as exc:  # noqa: BLE001 -- verdicts.json is the record; the graph copy is best-effort
        on_event(_event("report", "warn", detail=f"findings were not written to the graph: {exc}"))
    # ---- end findings ----
    if args.json:
        n = write_verdicts_json(args.json, verdicts)
        print(f"\nwrote {n} verdicts to {args.json}")

    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="orion")
    sub = parser.add_subparsers(dest="cmd", required=True)

    scan = sub.add_parser("scan", help="scan a repo (or an existing scan graph) for candidate leads")
    scan.add_argument("repo", nargs="?", help="path to the repo to build a graph for")
    scan.add_argument("--scan-id", dest="scan_id", help="use an existing scan graph instead of building one")
    scan.add_argument("--watch", action="store_true", help="follow live progress while the scan runs")
    scan.add_argument("--json", dest="json", metavar="OUT", help="also write verdicts as JSON to OUT")
    scan.add_argument("--quiet", action="store_true", help="suppress per-event progress prints (still logs to file)")
    scan.add_argument("--language", dest="language", metavar="FRONTEND",
                      help="Joern frontend id (jssrc/pythonsrc/golang/javasrc); overrides repo auto-detection")
    scan.add_argument("--stream", dest="stream", action="store_true",
                      help="use the streaming per-function build (avoids the 85x export blob)")
    scan.add_argument("--no-stream", dest="stream", action="store_false")
    scan.set_defaults(stream=True)
    scan.add_argument("--queue-size", dest="queue_size", type=int, default=64,
                      help="functions held in flight by the streaming build (default 64)")
    scan.add_argument("--runtime", action="store_true",
                      help="EXECUTES the target: after the static build, boot/build and drive it to "
                           "enrich the graph with observed coverage (executed/hit_count + OBSERVED_CALL). "
                           "Off by default; runs on the host.")
    scan.add_argument("--runtime-budget", dest="runtime_budget", type=int, default=200,
                      help="max inputs the runtime fuzz loop drives (default 200)")
    scan.add_argument("--engine", choices=["claude", "lm", "agent"], default="claude",
                      help="discovery engine: `claude` (default; `claude -p` fleet + verifier), `lm` "
                           "(in-process Orion-LM model via --model; verifier skipped, leads reported "
                           "INCONCLUSIVE) or `agent` (the model configured by ORION_LLM_* investigates flows "
                           "and unguarded entry points, then checks each lead from a new context)")
    scan.add_argument("--model", dest="lm_model", metavar="PATH",
                      help="path to the Orion-LM model (engine=lm)")

    # ---- agent scan engine ----
    scan.add_argument("--judge-model", dest="judge_model", metavar="PATH",
                      help="engine=agent: path to an Orion-LM model that judges the flows first; what it flags "
                           "is passed to the agent as a hint, and its own leads are not reported")
    scan.add_argument("--max-flows", dest="max_flows", type=int, default=50, metavar="N",
                      help="engine=agent: how many top candidate flows to investigate (default 50)")
    scan.add_argument("--max-entries", dest="max_entries", type=int, default=20, metavar="N",
                      help="engine=agent: how many unguarded entry points to investigate (default 20)")
    # ---- end agent scan engine ----

    # ---- incremental ----
    scan.add_argument("--incremental", action="store_true",
                      help="parse only the files that changed since the last build of this repo (per-file "
                           "segment cache in ~/.cache/orion/segments); off by default. No language has "
                           "passed the parity test yet, so today every build still parses the whole repo")
    # ---- end incremental ----
    scan.add_argument("--run-dir", dest="run_dir", metavar="DIR",
                      help="write this run's progress.jsonl / run.json / verdicts.json into DIR "
                           "(default: .orion/runs/<scan_id>/<timestamp>)")

    ui = sub.add_parser("ui", help="start the local web UI (FastAPI, localhost)")
    ui.add_argument("--port", type=int, default=7700)
    ui.add_argument("--host", default="127.0.0.1", help="bind address (default: localhost only)")
    ui.add_argument("--models", default="models", metavar="DIR",
                    help="directory holding orion-lm (scan engine) and orion-lm-base (chat)")
    ui.add_argument("--no-open", dest="no_open", action="store_true", help="do not open a browser tab")

    re_ = sub.add_parser("reanalyze",
                         help="recompute a scan's CandidateFlows from the graph in Neo4j (no Joern)")
    re_.add_argument("--scan-id", dest="scan_id", required=True)
    re_.add_argument("--engine", choices=["claude", "lm"], default=None,
                     help="must match the profile the scan was built with (default: the recorded one)")

    gc = sub.add_parser("gc", help="delete old scan partitions, keeping the N newest recorded scans")
    gc.add_argument("--keep", type=int, required=True, metavar="N",
                    help="recorded scans to keep (newest first); at least 1")
    gc.add_argument("--prefix", default="", help="only consider scan_ids starting with this")
    gc.add_argument("--dry-run", dest="dry_run", action="store_true",
                    help="list what would be deleted, delete nothing")
    gc.add_argument("--include-unrecorded", dest="include_unrecorded", action="store_true",
                    help="also delete scans with no OrionScan record (built before records existed); "
                         "refused until a --dry-run --include-unrecorded has listed them")

    idx = sub.add_parser("index-exploits",
                         help="build/refresh the global Metasploit exploit-reference corpus (one-time)")
    idx.add_argument("--refresh", action="store_true",
                     help="re-download the Metasploit metadata index before building")

    # ---- check ----------------------------------------------------------------------------------
    chk = sub.add_parser("check", help="check that a scan's graph holds together (exit 1 when it does not)")
    chk.add_argument("--scan-id", dest="scan_id", required=True)
    chk_out = chk.add_mutually_exclusive_group()
    chk_out.add_argument("--json", dest="as_json", action="store_true", help="print the checks as JSON")
    chk_out.add_argument("--fingerprint", action="store_true",
                         help="print counts and digests as JSON instead, to compare two builds of one commit")
    # ---- end check ------------------------------------------------------------------------------

    # ---- agent: model + doctor ------------------------------------------------------------------
    model = sub.add_parser("model", help="manage the local agent model")
    pull = model.add_subparsers(dest="model_cmd", required=True).add_parser(
        "pull", help="download the local model from Hugging Face (needs the network and the `lm` extra)")
    pull.add_argument("--repo", metavar="ID", help="Hugging Face repo id (default: Orion's base model)")
    pull.add_argument("--path", metavar="DIR", help="where to put it (default: ORION_LLM_PATH)")
    sub.add_parser("doctor", help="check Python, Docker, Neo4j, Joern and the model configuration")
    # ---- end agent ------------------------------------------------------------------------------

    # ---- ask ------------------------------------------------------------------------------------
    ask = sub.add_parser("ask", help="ask a question about a scanned repo and get a cited answer",
                         description="Ask a question about one scan. Give --run RUN_DIR, or --scan-id ID with "
                                     "--repo PATH. Steps go to stderr, the answer to stdout. Exit codes: 0 answered, "
                                     "1 the model or a tool failed, 2 usage error.")
    ask.add_argument("question")
    ask.add_argument("--run", metavar="RUN_DIR", help="a run folder (.orion/runs/<scan_id>/<timestamp>); the scan id "
                                                      "and repo come from its run.json")
    ask.add_argument("--scan-id", dest="scan_id", metavar="ID", help="the scan to ask about (needs --repo)")
    ask.add_argument("--repo", metavar="PATH", help="the scanned source, for the tools that read code")
    ask.add_argument("--session", metavar="NAME", help="continue (or start) the session with this name")
    ask.add_argument("--finding", type=int, metavar="N", help="ask about finding N of the run (needs --run)")
    ask.add_argument("--max-steps", dest="max_steps", type=int, metavar="N", help="most tool calls (default 8)")
    ask.add_argument("--json", dest="as_json", action="store_true",
                     help="print the saved turn (answer, steps, citations) as JSON instead of the answer")
    # ---- end ask --------------------------------------------------------------------------------
    # ---- review ---------------------------------------------------------------------------------
    rev = sub.add_parser("review", help="report what a change did to a repo's security picture "
                                        "(exit 3 when a --fail-on change is found)")
    rev.add_argument("--base", required=True, metavar="REF", help="the commit to compare against")
    rev.add_argument("--head", required=True, metavar="REF", help="the commit under review")
    rev.add_argument("--repo", default=".", metavar="PATH", help="the git repo (default: the current directory)")
    rev.add_argument("--out", metavar="DIR", help="where review.json, report.md and review.sarif go "
                                                  "(default: <repo>/.orion/reviews/<id>/)")
    rev.add_argument("--sarif", metavar="FILE", help="also write the SARIF report to FILE")
    rev.add_argument("--md", metavar="FILE", help="also write the Markdown report to FILE")
    rev.add_argument("--fail-on", dest="fail_on", default="", metavar="KIND[,KIND...]",
                     help="exit 3 when a change of one of these kinds is found (default: only report)")
    rev.add_argument("--no-model", dest="no_model", action="store_true",
                     help="never open a model: the report is the comparison alone")
    rev.add_argument("--no-incremental", dest="no_incremental", action="store_true",
                     help="parse every file of both commits instead of only the changed ones (today that is "
                          "what happens anyway: per-file parsing is switched off for every language)")
    rev.add_argument("--keep-scans", dest="keep_scans", action="store_true",
                     help="leave the two scans in Neo4j when done")
    # ---- end review -----------------------------------------------------------------------------
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    if args.cmd == "scan":
        return _run_scan(args)
    if args.cmd == "ui":
        from .ui import server   # lazy: FastAPI is an optional extra (`pip install -e ".[ui]"`)
        return server.main(args)
    if args.cmd == "index-exploits":
        return _run_index_exploits(args)
    if args.cmd == "gc":
        return _run_gc(args)
    if args.cmd == "reanalyze":
        return _run_reanalyze(args)
    # ---- check ----
    if args.cmd == "check":
        from . import check
        return check.main(args.scan_id, as_json=args.as_json, as_fingerprint=args.fingerprint)
    # ---- end check ----
    # ---- agent: model + doctor ----
    if args.cmd == "model":
        return _run_model_pull(args)
    if args.cmd == "doctor":
        from . import doctor
        return doctor.run()
    # ---- end agent ----
    # ---- ask ----
    if args.cmd == "ask":
        return _run_ask(args)
    # ---- end ask ----
    # ---- review ----
    if args.cmd == "review":
        return _run_review(args)
    # ---- end review ----
    return 0


# ---- review -------------------------------------------------------------------------------------
def _review_model(args: argparse.Namespace):
    """A function that opens the configured model, or None when there is none to use. Nothing is loaded here:
    `review` opens it after the builds, so Joern and the model are never in memory together."""
    if args.no_model:
        return None
    from .agent import config as llm_config, models
    try:
        cfg = llm_config.load_config()
    except Exception as exc:  # noqa: BLE001 -- a broken model configuration costs only the explanations
        print(f"orion review: no explanations, the model configuration did not load: {exc}", file=sys.stderr)
        return None
    if cfg.provider == "local":
        if not (cfg.path and Path(cfg.path).is_dir()):
            return None                                     # no model on disk: the deterministic report alone
    elif not (cfg.base_url and cfg.model):
        return None

    def opener():
        return models.open_model(cfg, args.repo)
    opener.remote = llm_config.is_remote(cfg)
    opener.name = cfg.model if cfg.provider != "local" else Path(cfg.path).name
    return opener


def _run_review(args: argparse.Namespace) -> int:
    """`orion review`. Exit codes: 0 done and nothing gating, 3 a --fail-on change exists, 1 a build or tool
    failure, 2 a usage error."""
    from .review import diff as review_diff, render, run as review_run
    fail_on = [k.strip() for k in args.fail_on.split(",") if k.strip()]
    unknown = [k for k in fail_on if k not in review_diff.KINDS]
    if unknown:
        print(f"orion review: unknown --fail-on kind {', '.join(unknown)}; the kinds are: "
              f"{', '.join(review_diff.KINDS)}", file=sys.stderr)
        return 2
    if not Path(args.repo).is_dir():
        print(f"orion review: repo path not found or not a directory: {args.repo}", file=sys.stderr)
        return 2

    def on_event(evt: dict) -> None:
        if evt.get("event") != "timing":
            print(f"[{evt.get('phase')}] {evt.get('event')}: {evt.get('detail')}", file=sys.stderr)

    try:
        out = review_run.review(args.repo, args.base, args.head, on_event=on_event, out_dir=args.out,
                                model=_review_model(args), incremental=not args.no_incremental,
                                keep_scans=args.keep_scans)
    except review_run.UsageError as exc:
        print(f"orion review: {exc}", file=sys.stderr)
        return 2
    except review_run.ReviewFailed as exc:
        print(f"orion review: failed: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001 -- never a traceback that could be skimmed past as a pass
        print(f"orion review: failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    folder = Path(out["out_dir"])
    print((folder / "report.md").read_text(), end="")
    for extra, name in ((args.md, "report.md"), (args.sarif, "review.sarif")):
        if extra:
            Path(extra).parent.mkdir(parents=True, exist_ok=True)
            Path(extra).write_text((folder / name).read_text())
    print(f"reports: {folder}", file=sys.stderr)
    gating = [c for c in out["changes"] if c["kind"] in fail_on]
    if gating:
        print(f"orion review: {len(gating)} change(s) of a --fail-on kind", file=sys.stderr)
        return 3
    return 0
# ---- end review ---------------------------------------------------------------------------------


def _run_model_pull(args: argparse.Namespace) -> int:
    """`orion model pull`: the one command of the model path that uses the network (agent/models.py)."""
    from .agent import config as llm_config, models
    repo = args.repo or models.DEFAULT_LOCAL_REPO
    try:
        path = args.path or llm_config.load_config().path
        print(f"pulling {repo} -> {path}")
        models.pull(repo, path)
    except (models.PullError, OSError, ValueError) as exc:
        print(f"orion model pull: {exc}", file=sys.stderr)
        return 1
    print(f"done: {path}")
    return 0


def _run_reanalyze(args: argparse.Namespace) -> int:
    """`orion reanalyze`: rebuild one scan's CandidateFlows from Neo4j (see graph/reanalyze.py)."""
    from .graph import reanalyze
    try:
        out = reanalyze.reanalyze(args.scan_id, args.engine)
    except reanalyze.ReanalyzeRefused as exc:
        print(f"orion reanalyze: {exc}", file=sys.stderr)
        return 2
    pf = out["pathfind"]
    print(f"reanalyzed {out['scan_id']} (profile {out['profile']}): {out['removed']} CandidateFlows removed, "
          f"{out['written']} written ({pf['sources']} sources, {pf['sinks']} sink hits)")
    # ---- overlay ----
    from .graph import overlay_store
    if out["relink_error"]:
        print(f"orion reanalyze: findings were not linked to the new flows: {out['relink_error']}", file=sys.stderr)
    if out["overlay"].startswith("error:"):
        cure = "run it again" if overlay_store.can_redo(out["overlay"]) else "rebuild with: orion scan <repo>"
        print(f"orion reanalyze: the overlay was not refreshed ({out['overlay']}); {cure}", file=sys.stderr)
    if out["overlay"] != overlay_store.MISSING:
        print("orion reanalyze: the overlay's roles and rolled-up counts are from the last full build", file=sys.stderr)
    # ---- end overlay ----
    return 0


def _run_gc(args: argparse.Namespace) -> int:
    """`orion gc`: delete scan partitions beyond the --keep newest recorded ones (see scans.gc)."""
    from .graph import scans
    try:
        out = scans.gc(keep=args.keep, prefix=args.prefix, dry_run=args.dry_run,
                       include_unrecorded=args.include_unrecorded)
    except scans.GcRefused as exc:
        print(f"orion gc: {exc}", file=sys.stderr)
        return 2
    verb = "would delete" if args.dry_run else "deleted"
    for sid in out["kept"]:
        print(f"kept          {sid}")
    for row in out["deleted"]:
        removed = row.get("removed")
        what = (", ".join(f"{k} {v}" for k, v in removed.items() if v) or "nothing") if removed else ""
        print(f"{verb:<13} {row['scan_id']} ({row['status'] or 'unrecorded'}){': ' + what if what else ''}")
    if out["unrecorded"] and not args.include_unrecorded:
        print(f"{len(out['unrecorded'])} unrecorded scan(s) not touched; list them with "
              "--dry-run --include-unrecorded")
    elif args.include_unrecorded and args.dry_run:
        print(f"{len(out['unrecorded'])} unrecorded scan(s) listed in {scans.UNRECORDED_PLAN}; "
              "run again without --dry-run to delete them")
    return 0


def _run_index_exploits(args: argparse.Namespace) -> int:
    """Fetch (if missing/--refresh) and index the global exploit-reference corpus."""
    from . import embed, exploit_corpus

    path = exploit_corpus.DEFAULT_METADATA_PATH
    if args.refresh or not Path(path).exists():
        print(f"fetching Metasploit metadata index -> {path}")
        exploit_corpus.fetch_metadata(path)
    print("indexing exploit-reference corpus (embedding a few thousand modules, one-time)...")
    n = embed.index_exploits(path)
    print(f"indexed {n} exploit-reference documents into the '{embed.EXPLOIT_LABEL}' corpus")
    return 0


if __name__ == "__main__":
    sys.exit(main())


# ---- ask ----------------------------------------------------------------------------------------
def _ask_step_line(step: dict) -> str:
    """One line for one tool call: `[3] callers(function=save) 4 rows 0.2s`."""
    def short(value) -> str:
        text = " ".join(str(value).split())
        return text if len(text) <= 60 else text[:59] + "…"

    call = f"{step.get('kind')}({', '.join(f'{k}={short(v)}' for k, v in (step.get('args') or {}).items())})"
    if step.get("error"):
        what = f"error: {short(step['error'])}"
    elif step.get("lines") is not None:
        what = f"lines {step.get('start')}-{step.get('end')}"
    elif step.get("row_count") is not None:
        what = f"{step['row_count']} row{'' if step['row_count'] == 1 else 's'}" + (" (cut)" if step.get("truncated") else "")
    else:
        what = "ok"
    return f"[{step.get('n')}] {call} {what} {step.get('wall_s')}s"


def _run_ask(args: argparse.Namespace) -> int:
    """`orion ask`: one question about one scan, through the shared agent loop (agent/chat.py). The session is
    saved under the run folder, or under .orion/ask/<scan_id>/ when there is no run."""
    import os
    import re

    def usage(message: str) -> int:
        print(f"orion ask: {message}", file=sys.stderr)
        return 2

    question = (args.question or "").strip()
    if not question:
        return usage("the question is empty")
    if args.max_steps is not None and args.max_steps < 1:
        return usage("--max-steps must be 1 or more")

    verdicts = None
    if args.run:
        if args.scan_id or args.repo:
            return usage("give --run RUN_DIR, or --scan-id ID with --repo PATH, not both")
        run_dir = args.run
        try:
            info = json.loads((Path(run_dir) / "run.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            info = None
        if not isinstance(info, dict) or not isinstance(info.get("scan_id"), str) or not info["scan_id"]:
            return usage(f"{run_dir} is not a run folder with a scan id (no usable run.json)")
        scan_id, repo = info["scan_id"], info.get("repo") if isinstance(info.get("repo"), str) else ""
        if repo and not os.path.isdir(repo):
            print(f"orion ask: the scanned source is not at {repo}; the tools that read code will say so",
                  file=sys.stderr)
            repo = ""
        for name in ("verdicts.json", "findings.json"):
            try:
                data = json.loads((Path(run_dir) / name).read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if isinstance(data, list):
                verdicts = [v for v in data if isinstance(v, dict)]
                break
    elif args.scan_id and args.repo:
        scan_id, repo = args.scan_id, args.repo
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", scan_id):
            return usage("--scan-id is not a scan id")
        if not os.path.isdir(repo):
            return usage(f"--repo {repo} is not a folder")
        run_dir = os.path.join(".orion", "ask", scan_id)
    else:
        return usage("give --run RUN_DIR, or --scan-id ID with --repo PATH")
    repo = os.path.abspath(repo) if repo else ""

    known_files = None
    if repo:
        from .ui import repo as repo_files      # no web extra needed: this module only walks the folder
        known_files = set(repo_files.source_files(repo))

    finding = None
    if args.finding is not None:
        if not args.run:
            return usage("--finding needs --run: findings belong to a run")
        from .ui import findings as findings_mod
        views = findings_mod.views(verdicts or [], known_files, repo or None)
        finding = next((v for v in views if v["n"] == args.finding), None)
        if finding is None:
            have = f"this run has findings 1 to {len(views)}" if views else "this run has no findings"
            return usage(f"there is no finding {args.finding}; {have}")

    from .agent import chat as agent_chat, config as llm_config, models, sessions
    from .agent.tools import ToolContext
    try:
        name, n = args.session or time.strftime("ask-%Y%m%dT%H%M%S"), 1
        session = sessions.ChatSession(run_dir, name)
        while not args.session and os.path.exists(session.path):      # a new question never joins an old session
            n += 1
            session = sessions.ChatSession(run_dir, f"{name}-{n}")
    except ValueError:
        return usage("--session may only have letters, digits, - and _ (40 at most)")
    try:
        cfg = llm_config.load_config()
    except ValueError as exc:
        return usage(str(exc))

    from .graphdb import GraphDB
    model = db = None
    seen = {"answer": None, "error": None}

    def emit(kind: str, payload: dict) -> None:
        if kind == "step":
            print(_ask_step_line(payload), file=sys.stderr, flush=True)
        elif kind == "notice":
            print(payload["text"], file=sys.stderr, flush=True)
        elif kind in seen:
            seen[kind] = payload

    try:
        model = models.open_model(cfg, repo_path=repo or None)
        info = agent_chat.model_info(model)
        print(f"model: {info['name']} ({'remote' if info['remote'] else 'on this machine'}); session: {session.id}",
              file=sys.stderr, flush=True)
        db = GraphDB()
        budget = agent_chat.CHAT_BUDGET if args.max_steps is None else agent_chat.with_steps(
            agent_chat.CHAT_BUDGET, args.max_steps)
        agent_chat.answer(model, ToolContext(db=db, scan_id=scan_id, repo_path=repo), session, question, finding,
                          emit, lambda: False, known_files=known_files, budget=budget)
    except KeyboardInterrupt:
        print("orion ask: stopped", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001 -- the model or the database could not be opened: one line, exit 1
        print(f"orion ask: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    finally:
        for thing, close in ((model, "unload"), (db, "close")):
            if thing is not None and callable(getattr(thing, close, None)):
                try:
                    getattr(thing, close)()
                except Exception:  # noqa: BLE001 -- the answer is already out
                    pass

    if seen["error"]:
        print(f"orion ask: {seen['error']['text']}", file=sys.stderr)
    if args.as_json:
        print(json.dumps(session.turns()[-1], indent=2, ensure_ascii=False))
    elif seen["answer"]:
        print(seen["answer"]["text"])
        loose = [f"{c['file']}:{c['line']}" for c in seen["answer"]["citations"] if not c["grounded"]]
        if loose:
            print(f"\nNot shown by any tool result (ungrounded): {', '.join(loose)}")
    return 0 if seen["answer"] else 1
# ---- end ask ------------------------------------------------------------------------------------
