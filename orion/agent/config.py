"""Which model the agent talks to: `ORION_LLM_*` variables plus the user's own `orion.toml` `[llm]` table.

| setting     | environment          | `[llm]` key | default                                 |
|-------------|----------------------|-------------|-----------------------------------------|
| provider    | `ORION_LLM_PROVIDER` | `provider`  | `local` (or `openai`)                   |
| path        | `ORION_LLM_PATH`     | `path`      | `~/.cache/orion/models/orion-lm-base`   |
| base_url    | `ORION_LLM_BASE_URL` | `base_url`  | none                                    |
| model       | `ORION_LLM_MODEL`    | `model`     | none                                    |
| context_cap | `ORION_LLM_CONTEXT`  | `context`   | 8000                                    |
| api_key     | `ORION_LLM_API_KEY`  | refused     | none                                    |
| temperature | `ORION_LLM_TEMPERATURE` | none     | see `sampling`                          |
| top_p       | `ORION_LLM_TOP_P`    | none        | see `sampling`                          |
| top_k       | `ORION_LLM_TOP_K`    | none        | see `sampling`                          |
| seed        | `ORION_LLM_SEED`     | none        | see `sampling`                          |
| prefill     | `ORION_LLM_PREFILL`  | none        | off (local model only; see `prefill_on`) |
| json_mode   | `ORION_LLM_JSON_MODE` | none       | off (endpoint only)                     |

The file is `$ORION_CONFIG`, else `~/.config/orion/orion.toml`. It is never looked for in the current
directory or in a scanned repo, so a checkout cannot choose the model, the endpoint or the model folder.
`XDG_CACHE_HOME`, when absolute, replaces `~/.cache`; a relative `path` in the file is relative to the
file. The environment wins over the file. The API key comes from the environment only, so error messages
here never echo a configured value: a key pasted into the wrong setting must not reach a terminal or a log.
"""
from __future__ import annotations

import json
import math
import os
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

DEFAULT_CONTEXT_CAP = 8000
USER_CONFIG = "~/.config/orion/orion.toml"
PROVIDERS = ("local", "openai")
_FILE_KEYS = ("provider", "path", "base_url", "model", "context")
# For a local model whose folder has no generation_config.json, as is common for MLX conversions. The Qwen3.5-4B model
# card gives these for its non-thinking mode, which is how Orion runs it. (The card's presence_penalty of 1.5 is not
# applied: the local wrapper has no such setting.) `orion.lm.model` on its own would fall back to temperature 1.0.
DEFAULT_SAMPLING = {"temperature": 0.7, "top_p": 0.8, "top_k": 20, "seed": 0}
ENDPOINT_TEMPERATURE = 0.0
_VALID = {      # name: (type, test, what it must be)
    "temperature": (float, lambda v: v >= 0 and math.isfinite(v), "a number, 0 or more"),
    "top_p": (float, lambda v: 0 < v <= 1, "a number above 0, at most 1"),
    "top_k": (int, lambda v: v >= 0, "a whole number, 0 (off) or more"),
    "seed": (int, lambda v: v >= 0, "a whole number, 0 or more"),
}
_LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")


@dataclass(frozen=True)
class ModelConfig:
    provider: str
    path: str | None
    base_url: str | None
    model: str | None
    api_key: str | None = field(repr=False)
    context_cap: int
    # What the user set; None when they did not. `sampling` says what is in effect.
    temperature: float | None = None
    top_p: float | None = None
    top_k: int | None = None
    seed: int | None = None
    # ---- chat: reply format switches ----
    # Start the local model's reply with the opening of the action format. None: not set, see `prefill_on`.
    prefill: bool | None = None
    # Ask an endpoint for a JSON object (`response_format`). Not every server knows it, so it is off unless set.
    json_mode: bool = False
    # ---- end chat ----


# Whether the local model's reply is prefilled when the user set nothing. Off until it has been measured with
# `scripts/agent_smoke.py` (same questions and seeds, before and after); turn it on with ORION_LLM_PREFILL=1.
PREFILL_DEFAULT = False
_SWITCH = {"1": True, "true": True, "yes": True, "on": True, "0": False, "false": False, "no": False, "off": False}


def prefill_on(cfg: ModelConfig) -> bool:
    """Whether the local model's replies start with the opening of the action format. Never for an endpoint."""
    return cfg.provider == "local" and (PREFILL_DEFAULT if cfg.prefill is None else cfg.prefill)


def _switch(env: Mapping, variable: str) -> bool | None:
    text = (env.get(variable) or "").strip().lower()
    if not text:
        return None
    if text not in _SWITCH:
        raise ValueError(f"{variable} must be 1 or 0")
    return _SWITCH[text]


@dataclass(frozen=True)
class Sampling:
    """The sampling in effect. A None is not sent to the model; `sources` says where each of the others comes from."""
    temperature: float
    top_p: float | None
    top_k: int | None
    seed: int | None
    sources: dict[str, str]

    def values(self) -> dict:
        return {name: getattr(self, name) for name in self.sources}

    def __str__(self) -> str:
        return ", ".join(f"{name} {getattr(self, name)} ({source})" for name, source in self.sources.items())


def default_path(env: Mapping = os.environ) -> str:
    """The one folder `orion model pull` fills and the agent loads, whatever the current directory."""
    cache = env.get("XDG_CACHE_HOME", "")
    if not os.path.isabs(cache):   # unset, empty or relative (the XDG spec says to ignore that)
        cache = os.path.expanduser("~/.cache")
    return os.path.join(cache, "orion", "models", "orion-lm-base")


def model_inside(path: str, repo_path: str) -> bool:
    """True when the model folder `path`, symlinks resolved, is `repo_path` or lies under it."""
    model, repo = Path(path).expanduser().resolve(), Path(repo_path).resolve()
    # samefile, not only ==: macOS file names are case-insensitive.
    return any(p == repo or (p.exists() and repo.exists() and p.samefile(repo)) for p in (model, *model.parents))


def _read_file(file: str) -> dict:
    """The `[llm]` table of `file`."""
    with open(file, "rb") as f:
        data = tomllib.load(f)
    table = data.get("llm", {})
    if not isinstance(table, dict):
        raise ValueError(f"{file}: [llm] must be a table")
    if "api_key" in data or "api_key" in table:
        raise ValueError(f"{file}: an API key is not read from a file; remove api_key and set ORION_LLM_API_KEY")
    if set(table) - set(_FILE_KEYS):
        # The unknown names are not printed: they are file content too.
        raise ValueError(f"{file}: unknown setting in [llm]; allowed: {', '.join(_FILE_KEYS)}")
    return table


def load_config(env: Mapping = os.environ, file: str | None = None) -> ModelConfig:
    file = file or env.get("ORION_CONFIG")   # a file named by either must exist
    if file is None and os.path.isfile(os.path.expanduser(USER_CONFIG)):
        file = os.path.expanduser(USER_CONFIG)
    table = _read_file(file) if file else {}

    def value(env_name: str, key: str, default=None):
        return env.get(env_name) or table.get(key, default)

    provider = value("ORION_LLM_PROVIDER", "provider", "local")
    if provider not in PROVIDERS:
        raise ValueError(f"ORION_LLM_PROVIDER / [llm] provider must be one of: {', '.join(PROVIDERS)}")
    try:
        context_cap = int(value("ORION_LLM_CONTEXT", "context", DEFAULT_CONTEXT_CAP))
    except (TypeError, ValueError, OverflowError):   # OverflowError: TOML `inf`
        context_cap = 0
    if context_cap < 1:
        raise ValueError("ORION_LLM_CONTEXT / [llm] context must be a positive integer")

    path = env.get("ORION_LLM_PATH")
    if not path:
        path = table.get("path")
        if path in (None, ""):
            path = default_path(env)
        elif isinstance(path, str):   # anything else is rejected below
            path = os.path.join(os.path.dirname(os.path.abspath(file)), os.path.expanduser(path))
    texts = {"path": path,
             "base_url": value("ORION_LLM_BASE_URL", "base_url"),
             "model": value("ORION_LLM_MODEL", "model")}
    for key, text in texts.items():
        if text is not None and not isinstance(text, str):
            raise ValueError(f"[llm] {key} must be a string")
    try:
        netloc = urlsplit(texts["base_url"] or "").netloc
    except ValueError:   # its message quotes the URL
        raise ValueError("the base URL is not a valid URL") from None
    if "@" in netloc:
        raise ValueError("the base URL must not contain credentials; set ORION_LLM_API_KEY instead")

    chosen = {}
    for name in _VALID:
        variable = f"ORION_LLM_{name.upper()}"
        if env.get(variable):
            chosen[name] = _sampling_value(name, env[variable], variable)

    api_key = (env.get("ORION_LLM_API_KEY") or "").strip() or None
    return ModelConfig(provider=provider, api_key=api_key, context_cap=context_cap, **texts, **chosen,
                       prefill=_switch(env, "ORION_LLM_PREFILL"),
                       json_mode=bool(_switch(env, "ORION_LLM_JSON_MODE")))


def _sampling_value(name: str, value, where: str):
    kind, valid, must_be = _VALID[name]
    try:
        number = kind(value)
        if valid(number) and not (isinstance(value, float) and number != value):
            return number
    except (TypeError, ValueError, OverflowError):
        pass
    raise ValueError(f"{where} must be {must_be}") from None


def _generation_config(path: str) -> dict:
    """What the model folder's own generation_config.json says about sampling; {} when it has none."""
    file = Path(path).expanduser() / "generation_config.json"
    if not file.is_file():
        return {}
    try:
        data = json.loads(file.read_text(encoding="utf-8"))
    except ValueError:
        data = None
    if not isinstance(data, dict):
        raise ValueError(f"{file} is not a JSON object")
    out = {}
    for name in ("temperature", "top_p", "top_k"):
        if data.get(name) is not None:
            number = data[name] if isinstance(data[name], (int, float)) and not isinstance(data[name], bool) else None
            out[name] = _sampling_value(name, number, f"{file}: {name}")
    return out


def sampling(cfg: ModelConfig) -> Sampling:
    """The sampling `open_model` uses. For each value: the environment, then the local model folder's
    generation_config.json, then DEFAULT_SAMPLING. An endpoint has its own defaults, so it is sent a temperature
    (ENDPOINT_TEMPERATURE unless set) and otherwise only what the user set."""
    local = cfg.provider == "local"
    folder = _generation_config(cfg.path) if local and cfg.path else {}
    default = DEFAULT_SAMPLING if local else {"temperature": ENDPOINT_TEMPERATURE}
    values, sources = {}, {}
    for name in _VALID:
        layers = ((getattr(cfg, name), f"ORION_LLM_{name.upper()}"), (folder.get(name), "generation_config.json"),
                  (default.get(name), "Orion's default"))
        values[name], source = next((layer for layer in layers if layer[0] is not None), (None, None))
        if source:
            sources[name] = source
    return Sampling(**values, sources=sources)


def host_of(base_url: str) -> str | None:
    """The host name of `base_url` (lower case, no port, no brackets), or None when there is none."""
    try:
        return urlsplit(base_url).hostname
    except ValueError:
        return None


def is_local_url(base_url: str) -> bool:
    host = host_of(base_url)
    return host is not None and (host in _LOCAL_HOSTS or host.endswith(".localhost"))


def is_remote(cfg: ModelConfig) -> bool:
    """True when prompts (which carry code snippets) would leave this machine."""
    if cfg.provider == "local" or not cfg.base_url:
        return False
    return not is_local_url(cfg.base_url)
