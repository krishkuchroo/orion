"""Which model the agent talks to: `ORION_LLM_*` variables plus an optional `orion.toml` `[llm]` table.

| setting     | environment          | `[llm]` key | default                |
|-------------|----------------------|-------------|------------------------|
| provider    | `ORION_LLM_PROVIDER` | `provider`  | `local` (or `openai`)  |
| path        | `ORION_LLM_PATH`     | `path`      | `models/orion-lm-base` |
| base_url    | `ORION_LLM_BASE_URL` | `base_url`  | none                   |
| model       | `ORION_LLM_MODEL`    | `model`     | none                   |
| context_cap | `ORION_LLM_CONTEXT`  | `context`   | 8000                   |
| api_key     | `ORION_LLM_API_KEY`  | refused     | none                   |

The environment wins over the file. `orion.toml` is read from the current directory, which may be an
untrusted checkout, so a file may only name a LOCAL `base_url`: code leaves the machine only for a remote
endpoint the user put in `ORION_LLM_BASE_URL`. The API key comes from the environment only, so error messages here
never echo a configured value: a key pasted into the wrong setting must not reach a terminal or a log.
"""
from __future__ import annotations

import os
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from urllib.parse import urlsplit

DEFAULT_PATH = "models/orion-lm-base"
DEFAULT_CONTEXT_CAP = 8000
CONFIG_FILE = "orion.toml"
PROVIDERS = ("local", "openai")
_FILE_KEYS = ("provider", "path", "base_url", "model", "context")
_LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")


@dataclass(frozen=True)
class ModelConfig:
    provider: str
    path: str | None
    base_url: str | None
    model: str | None
    api_key: str | None = field(repr=False)
    context_cap: int


def _read_file(file: str | None) -> dict:
    """The `[llm]` table of `file`, or of `./orion.toml` when it exists."""
    if file is None:
        if not os.path.isfile(CONFIG_FILE):
            return {}
        file = CONFIG_FILE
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
    url = table.get("base_url")
    if isinstance(url, str) and url and not is_local_url(url):
        # Refused even when the environment would override it; the URL itself is not echoed.
        raise ValueError(f"{file}: [llm] base_url may only name a local endpoint; "
                         "set a remote one in ORION_LLM_BASE_URL")
    return table


def load_config(env: Mapping = os.environ, file: str | None = None) -> ModelConfig:
    table = _read_file(file)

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

    texts = {"path": value("ORION_LLM_PATH", "path", DEFAULT_PATH),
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

    api_key = (env.get("ORION_LLM_API_KEY") or "").strip() or None
    return ModelConfig(provider=provider, api_key=api_key, context_cap=context_cap, **texts)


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
