"""`orion review --base REF --head REF`: build a graph for each commit, compare them, write the reports.

Each commit is checked out into its own temporary detached worktree, so the user's checkout is never touched,
and built with the extended sink profile. The two scans get review-only scan ids (the repo path, the commit,
the profile and the word "review"), so deleting them afterwards can never delete a scan `orion scan` made.

Nothing is written to `out_dir` unless both builds and the comparison succeeded: a failed review must not
leave a report that could be read as "clean".
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from .. import graph_build, graphdb
from ..agent.tools import ToolContext
from ..graph import diffmap, profiles
from . import diff as review_diff, explain as review_explain, render


class UsageError(Exception):
    """The request cannot be carried out as given (exit code 2)."""


class ReviewFailed(Exception):
    """A build or the comparison failed (exit code 1)."""


def _event(event: str, detail: str) -> dict:
    return {"ts": datetime.datetime.now(datetime.timezone.utc).isoformat(), "phase": "review", "shape": None,
            "lead": None, "turn": None, "event": event, "detail": detail}


def _git(repo: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True)


def _short(text: str, most: int = 600) -> str:
    text = text.strip()
    return text if len(text) <= most else text[:most] + "..."


def resolve_commit(repo: str, ref: str) -> str:
    """The commit `ref` names in `repo`. A commit that is not there is a usage error that says how CI gets it."""
    if not ref or ref.startswith("-"):
        raise UsageError(f"not a commit: {ref!r}")
    out = _git(repo, "rev-parse", "--verify", "--quiet", "--end-of-options", f"{ref}^{{commit}}")
    if out.returncode != 0 or not out.stdout.strip():
        raise UsageError(f"commit {ref!r} is not in this clone. A shallow clone lacks older commits: in GitHub "
                         "Actions check out with `fetch-depth: 0`, elsewhere run `git fetch --unshallow`.")
    return out.stdout.strip()


def scan_id_for(repo: str, commit: str, profile_name: str) -> str:
    key = f"{os.path.abspath(repo)}|{commit}|{profile_name}|review"
    return hashlib.sha1(key.encode("utf-8")).hexdigest()


def _add_worktree(repo: str, commit: str, path: str) -> None:
    out = _git(repo, "worktree", "add", "--detach", path, commit)
    if out.returncode != 0:
        raise ReviewFailed(f"could not check out {commit[:12]}: {_short(out.stderr)}")


def _remove_worktree(repo: str, path: str) -> None:
    _git(repo, "worktree", "remove", "--force", path)
    shutil.rmtree(path, ignore_errors=True)
    _git(repo, "worktree", "prune")


def _build(side: str, worktree: str, repo: str, commit: str, on_event, incremental: bool) -> tuple[str, dict]:
    """Build one commit; (scan_id, its build stats)."""
    profile = profiles.with_lm_sinks(profiles.select_profile(worktree))
    scan_id = scan_id_for(repo, commit, profile.name)
    stats: dict = {"mode": "full", "files_parsed": None, "files_cached": 0, "seconds": None,
                   "fallback_reason": None if incremental else "incremental build is off"}

    def watch(evt: dict) -> None:
        detail = evt.get("detail") or ""
        if evt.get("event") == "timing" and detail.startswith("incremental: {"):
            try:
                stats.update(json.loads(detail[len("incremental: "):]))
            except ValueError:
                pass
        on_event(evt)

    on_event(_event("start", f"building the {side} graph at {commit[:12]}"))
    t0 = time.monotonic()
    try:
        graph_build.build(worktree, None, watch, stream=True, scan_id=scan_id, profile=profile,
                          incremental=incremental)
    except Exception as exc:  # noqa: BLE001 -- any build failure ends the review with its reason
        raise ReviewFailed(f"the {side} commit {commit[:12]} did not build: {_short(f'{type(exc).__name__}: {exc}')}") from exc
    stats["seconds"] = round(time.monotonic() - t0, 1)      # the whole build of this commit, not only the parse
    return scan_id, stats


def _open(model, on_event):
    """`model` is a model, or a function that opens one (so it is loaded only after Joern is done)."""
    if model is None or hasattr(model, "generate"):
        return model
    try:
        return model()
    except Exception as exc:  # noqa: BLE001 -- explanations are optional
        on_event(_event("warn", f"no explanations: the model did not open: {_short(f'{type(exc).__name__}: {exc}', 200)}"))
        return None


def review(repo: str, base: str, head: str, *, on_event=None, out_dir: str | None = None, model=None,
           incremental: bool = True, keep_scans: bool = False) -> dict:
    """Review head against base and return the `review.json` dict plus "out_dir"; writes `review.json`, `report.md` and
    `review.sarif` into `out_dir` (default `<repo>/.orion/reviews/<id>/`). Raises UsageError or ReviewFailed.

    `model` (optional) only adds explanations to the ten most severe changes. It is a model or a function that
    opens one; set `.remote = True` on it when prompts would leave this machine, and that is said first."""
    on_event = on_event or (lambda evt: None)
    if getattr(model, "remote", False):
        on_event(_event("warn", f"remote model {getattr(model, 'name', '')}: code snippets from this repo "
                                "will be sent to it for the explanations".replace("  ", " ")))
    top = _git(repo, "rev-parse", "--show-toplevel")
    if top.returncode != 0:
        raise UsageError(f"{repo} is not a git repository")
    repo = top.stdout.strip()
    base_commit, head_commit = resolve_commit(repo, base), resolve_commit(repo, head)
    created = datetime.datetime.now(datetime.timezone.utc)
    review_id = f"{created.strftime('%Y%m%dT%H%M%SZ')}-{head_commit[:7]}"

    tmp = tempfile.mkdtemp(prefix="orion_review_")
    worktrees: list[str] = []
    scans: list[str] = []
    db = None
    try:
        built: dict[str, tuple[str, dict, str]] = {}        # commit -> (scan_id, stats, worktree)
        for side, commit in (("base", base_commit), ("head", head_commit)):
            if commit in built:
                continue
            path = os.path.join(tmp, side)
            worktrees.append(path)
            _add_worktree(repo, commit, path)
            scan_id = scan_id_for(repo, commit, profiles.with_lm_sinks(profiles.select_profile(path)).name)
            scans.append(scan_id)
            scan_id, stats = _build(side, path, repo, commit, on_event, incremental)
            built[commit] = (scan_id, stats, path)
        base_scan, base_stats, _ = built[base_commit]
        head_scan, head_stats, head_tree = built[head_commit]

        try:
            hunks = [] if base_commit == head_commit else diffmap.parse_u0(
                diffmap.git_diff_u0(repo, base_commit, head_commit))
        except subprocess.CalledProcessError as exc:
            raise ReviewFailed(f"git diff failed: {_short(exc.stderr or str(exc))}") from exc
        on_event(_event("start", "comparing the two graphs"))
        try:
            db = graphdb.GraphDB()
            found = review_diff.compare(db, base_scan, head_scan, hunks, head_tree)
        except review_diff.ReviewError as exc:
            raise ReviewFailed(str(exc)) from exc
        except Exception as exc:  # noqa: BLE001 -- the database being down is a failed review, not a clean one
            raise ReviewFailed(f"the graphs could not be compared: {_short(f'{type(exc).__name__}: {exc}')}") from exc

        used = None
        opened = _open(model, on_event) if found.changes else None
        if opened is not None:
            used = {"name": str(getattr(opened, "name", "")), "remote": bool(getattr(opened, "remote", False))}
            ctx = ToolContext(db, head_scan, head_tree)
            for n, change in enumerate(found.changes[:review_explain.MAX_EXPLAINED], 1):
                change.explanation = review_explain.explain(opened, ctx, change)
                on_event(_event("done" if change.explanation else "warn",
                                f"change {n}: {'explained' if change.explanation else 'no explanation'}"))

        meta = {"id": review_id, "repo": os.path.basename(repo),
                "base": {"ref": base, "commit": base_commit, "scan_id": base_scan},
                "head": {"ref": head, "commit": head_commit, "scan_id": head_scan},
                "created": created.isoformat(), "model": used, "build": head_stats}
        out = render.to_json(found, meta)
        out["base_build"] = base_stats          # `build` is the head commit's; this is the base commit's
        folder = Path(out_dir) if out_dir else Path(repo) / ".orion" / "reviews" / review_id
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "review.json").write_text(json.dumps(out, indent=2, default=str) + "\n")
        (folder / "report.md").write_text(render.to_markdown(found, meta) + "\n")
        (folder / "review.sarif").write_text(json.dumps(render.to_sarif(found, meta), indent=2) + "\n")
        on_event(_event("done", f"{len(found.changes)} changes; reports in {folder}"))
        return {**out, "out_dir": str(folder)}
    finally:
        for path in worktrees:
            _remove_worktree(repo, path)
        shutil.rmtree(tmp, ignore_errors=True)
        if not keep_scans:
            for scan_id in dict.fromkeys(scans):
                try:
                    db = db or graphdb.GraphDB()
                    db.clear_scan(scan_id)
                except Exception as exc:  # noqa: BLE001 -- cleaning up must not hide the review's own result
                    on_event(_event("warn", f"scan {scan_id} was not deleted: {_short(f'{type(exc).__name__}: {exc}', 200)}"))
                    break
        if db is not None:
            try:
                db.close()
            except Exception:  # noqa: BLE001
                pass
