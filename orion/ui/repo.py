"""Connect a repo: what languages it really carries, which engines can really scan it, and a
git clone that cannot be talked into running anything but `git clone`."""
from __future__ import annotations

import os
import re
import shutil
import subprocess

from orion.graph import joern_adapter

# Joern frontends the Orion-LM engine can work: its code index (orion/lm/codeindex.py LANG_BY_EXT)
# parses JS/TS, Python and Java only.
LM_FRONTENDS = {"jssrc", "javascriptsrc", "pythonsrc", "javasrc"}
_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "target", ".orion"}
MAX_COUNT = 200_000

# https://host/path, ssh://[user@]host/path, or scp-style user@host:path -- nothing else. No spaces,
# no leading dash (an option), no transport helpers (ext::, file://).
_GIT_URL = re.compile(
    r"^(?:https://[A-Za-z0-9.-]+(?::\d+)?/[A-Za-z0-9._~/%+-]+"
    r"|ssh://(?:[A-Za-z0-9._-]+@)?[A-Za-z0-9.-]+(?::\d+)?/[A-Za-z0-9._~/%+-]+"
    r"|[A-Za-z0-9._-]+@[A-Za-z0-9.-]+:[A-Za-z0-9._~/%+-]+)$")


class RepoError(ValueError):
    pass


def is_git_url(text: str) -> bool:
    return bool(_GIT_URL.match((text or "").strip()))


def source_files(path: str, limit: int = MAX_COUNT) -> list[str]:
    """Repo-relative paths of the files in a checkout (vendored / build dirs skipped)."""
    out: list[str] = []
    root = os.path.realpath(path)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for name in filenames:
            out.append(os.path.relpath(os.path.join(dirpath, name), root))
            if len(out) >= limit:
                return out
    return out


# ---- agent scan engine ----
def _agent_engine(exists: bool, frontend: str | None) -> dict:
    """Whether `orion scan --engine agent` can run here: a language Joern can build, and a model configuration
    that resolves (the local model is on disk, or an endpoint is set). The reason never quotes a configured value
    other than the model folder."""
    if not exists:
        return {"available": False, "reason": "no repo selected"}
    if frontend is None:
        return {"available": False, "reason": "no language marker found in this repo"}
    from orion import doctor
    from orion.agent import config as llm_config
    try:
        level, detail = doctor._check_model(llm_config.load_config())
    except (ValueError, OSError) as exc:
        return {"available": False, "reason": f"the agent model configuration did not load: {exc}"}
    if level == "fail":
        return {"available": False, "reason": f"agent model: {detail}"}
    return {"available": True, "reason": None}
# ---- end agent scan engine ----


def inspect(path: str, models_dir: str) -> dict:
    path = os.path.expanduser((path or "").strip())
    exists = os.path.isdir(path)
    markers, frontend, language, count = [], None, None, None
    if exists:
        pairs = joern_adapter.detect_language_markers(path)
        markers = [{"marker": m, "frontend": f, "language": joern_adapter.resolve_language(path, f)[1]}
                   for m, f in pairs]
        if pairs:
            frontend, language = joern_adapter.resolve_language(path)
        files = source_files(path)
        count = len(files)

    if not exists:
        lm = {"available": False, "reason": "no repo selected"}
    elif frontend is None:
        lm = {"available": False, "reason": "no language marker found in this repo"}
    elif frontend not in LM_FRONTENDS:
        lm = {"available": False,
              "reason": f"Orion-LM's code index covers JavaScript/TypeScript, Python and Java; this repo is {language}"}
    elif not os.path.isdir(os.path.join(models_dir, "orion-lm")):
        lm = {"available": False, "reason": f"model not found at {os.path.join(models_dir, 'orion-lm')}"}
    else:
        lm = {"available": True, "reason": None}

    if not exists:
        claude = {"available": False, "reason": "no repo selected"}
    elif shutil.which("claude") is None:
        claude = {"available": False, "reason": "the `claude` CLI is not on PATH"}
    else:
        claude = {"available": True, "reason": None}

    return {"path": os.path.abspath(path) if exists else path, "exists": exists,
            "name": os.path.basename(os.path.abspath(path)) if exists else None,
            "markers": markers, "frontend": frontend, "language": language, "ambiguous": len(markers) > 1,
            "file_count": count, "file_count_capped": count is not None and count >= MAX_COUNT,
            "engines": {"lm": lm, "claude": claude, "agent": _agent_engine(exists, frontend)}}


def clone(git_url: str, dest_root: str, run=subprocess.run) -> str:
    """Shallow-clone `git_url` under `dest_root` and return the checkout path."""
    url = (git_url or "").strip()
    if not is_git_url(url):
        raise RepoError("not a git URL Orion will clone (expected https://…, ssh://… or user@host:path)")
    name = re.sub(r"\.git$", "", url.rstrip("/").rsplit("/", 1)[-1].rsplit(":", 1)[-1]) or "repo"
    name = re.sub(r"[^A-Za-z0-9._-]", "-", name).lstrip(".-") or "repo"
    os.makedirs(dest_root, exist_ok=True)
    dest, n = os.path.join(dest_root, name), 1
    while os.path.exists(dest):
        n += 1
        dest = os.path.join(dest_root, f"{name}-{n}")
    # argv list + `--`: the URL can never be read as an option or reach a shell.
    result = run(["git", "clone", "--depth", "1", "--", url, dest], capture_output=True, text=True,
                 timeout=600, env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})
    if result.returncode != 0:
        raise RepoError(f"git clone failed: {(result.stderr or '').strip()[-400:]}")
    return dest
