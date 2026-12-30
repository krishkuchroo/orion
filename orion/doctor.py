"""`orion doctor`: one `ok` / `warn` / `fail` line per thing Orion needs; exit 1 when any line fails.

Every probe has a short timeout and `run` turns a raising probe into a `fail` line. The API key is never
printed (any occurrence of it is masked); endpoints are named by host only.
"""
from __future__ import annotations

import importlib.util
import os
import platform
import shutil
import socket
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

from . import config
from .agent import config as llm_config

_TIMEOUT = 3


def _check_python() -> tuple[str, str]:
    version = platform.python_version()
    return ("ok", version) if sys.version_info >= (3, 12) else ("fail", f"{version}; Orion needs 3.12 or newer")


def _check_docker() -> tuple[str, str]:
    # A warning, not a failure: Docker only runs the bundled Neo4j, and the neo4j line is what decides.
    if shutil.which("docker") is None:
        return "warn", "docker is not on PATH"
    try:
        out = subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"], capture_output=True,
                             text=True, timeout=_TIMEOUT)
    except subprocess.TimeoutExpired:
        return "warn", f"the daemon did not answer within {_TIMEOUT}s"
    if out.returncode != 0 or not out.stdout.strip():
        return "warn", "the daemon is not reachable; is Docker running?"
    return "ok", f"server {out.stdout.strip()}"


def _check_neo4j() -> tuple[str, str]:
    url = urlsplit(config.NEO4J_URI)
    host, port = url.hostname or "localhost", url.port or 7687
    try:
        socket.create_connection((host, port), timeout=_TIMEOUT).close()
    except OSError as exc:
        return "fail", f"nothing answers on {host}:{port} ({type(exc).__name__}); docker start orion-neo4j"
    return "ok", f"bolt port open at {host}:{port}"


def _check_joern() -> tuple[str, str]:
    from .graph import joern_adapter
    if not joern_adapter._joern_bin("joern-parse").is_file():
        return "fail", f"joern-parse not found under {config.JOERN_HOME} (set JOERN_HOME)"
    return "ok", config.JOERN_HOME


def _has_module(name: str) -> bool:
    return importlib.util.find_spec(name) is not None


def _check_model(cfg: llm_config.ModelConfig) -> tuple[str, str]:
    if cfg.provider == "local":
        where = f"local model at {Path(cfg.path).resolve()}, context {cfg.context_cap}"
        if not os.path.exists(cfg.path):
            return "fail", f"{where}: not found; run `orion model pull`"
        if not (cfg.path.endswith(".gguf") or any(Path(cfg.path).glob("*.safetensors"))):
            return "fail", f"{where}: model folder has no weights (interrupted download?)"
        if not (_has_module("mlx_lm") or cfg.path.endswith(".gguf")):
            return "warn", f'{where}: mlx_lm is not installed (pip install -e ".[lm]")'
        try:
            return "ok", f"{where}; {llm_config.sampling(cfg)}"
        except ValueError as exc:       # its generation_config.json is broken; the message quotes nothing from it
            return "fail", str(exc)
    if not cfg.base_url or not cfg.model:
        return "fail", "provider openai needs ORION_LLM_BASE_URL and ORION_LLM_MODEL"
    if urlsplit(cfg.base_url).scheme not in ("http", "https"):
        return "fail", "the base URL must start with http:// or https://"
    key = "API key set" if cfg.api_key else "no API key"
    return "ok", f"openai-compatible model {cfg.model}, context {cfg.context_cap}, {key}; {llm_config.sampling(cfg)}"


def _check_remote(cfg: llm_config.ModelConfig) -> tuple[str, str]:
    if llm_config.is_remote(cfg):
        host = llm_config.host_of(cfg.base_url) or "an unreadable host"
        clear = ("; plain http: the code and any API key are sent in cleartext"
                 if urlsplit(cfg.base_url).scheme == "http" else "")
        return "warn", f"yes: code snippets will leave this machine for {host}{clear}"
    return "ok", "no: prompts stay on this machine"


def _line(name: str, probe, *args) -> str:
    try:
        status, detail = probe(*args)
    except Exception as exc:  # noqa: BLE001 -- a probe never takes the command down
        status, detail = "fail", f"check failed: {type(exc).__name__}"
    return f"{status:<5} {name:<7} {detail}"


def run() -> int:
    lines = [_line("python", _check_python), _line("docker", _check_docker),
             _line("neo4j", _check_neo4j), _line("joern", _check_joern)]
    try:
        cfg = llm_config.load_config()
    except Exception as exc:  # noqa: BLE001 -- a bad config is a line, never a traceback
        # load_config's own OSError/ValueError messages never echo a configured value; others might.
        detail = str(exc) if isinstance(exc, (OSError, ValueError)) else f"check failed: {type(exc).__name__}"
        lines += [f"fail  model   {detail}", "fail  remote  unknown: the model configuration did not load"]
    else:
        lines += [_line("model", _check_model, cfg), _line("remote", _check_remote, cfg)]
    failed = any(line.startswith("fail") for line in lines)
    key = os.environ.get("ORION_LLM_API_KEY", "").strip()
    if key:   # a key pasted into another setting (model, path, ...) must not reach the terminal
        lines = [line.replace(key, "***") for line in lines]
    print("\n".join(lines))
    return 1 if failed else 0
