"""The two model backends behind one seam, and the one-time download of the local weights.

`open_model(cfg, repo_path=None, on_event=None)` returns an object with `.generate(messages, *, constrain, on_token, should_stop) ->
GenResult`, `.context_cap`, `.name` and `.remote`. MLX is imported only when a local model is opened, and
`huggingface_hub` only by `pull`, so importing this module costs neither.
"""
from __future__ import annotations

import datetime
import json
import logging
import os
import re
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

from ..lm.model import ContextOverflow, GenResult
from .config import ModelConfig, host_of, is_local_url, is_remote, model_inside, sampling

log = logging.getLogger(__name__)

# The repo `orion model pull` fetches. Confirmed to EXIST through the Hugging Face API on 2026-12-30
# (tags safetensors, qwen3_5, 4-bit). NOT download-tested with mlx_lm: the repo also ships vision
# preprocessor configs, while the local base Orion runs today is an unsloth text-only build.
DEFAULT_LOCAL_REPO = "mlx-community/Qwen3.5-4B-4bit"

_ERROR_BODY_CHARS = 300
_TOO_LONG = re.compile(r"context|maximum (?:\w+ )?length|too many tokens|(?:prompt|input) is too long", re.IGNORECASE)
_PULL_MARKER = ".orion-pull"   # names the repo a directory was pulled from


class EndpointOverflow(ContextOverflow):
    """An endpoint refused the prompt for its length. How long it was is not known: `prompt_tokens` is -1."""

    def __init__(self, message: str, context_cap: int):
        ValueError.__init__(self, message)
        self.prompt_tokens = -1
        self.context_cap = context_cap


class OpenAICompatModel:
    """A `/chat/completions` endpoint (llama-server, LM Studio, vLLM, a hosted API).

    No streaming in v1: `on_token`, if given, is called once with the whole reply. `constrain` is accepted
    and ignored. Token counts are what the endpoint reports; `-1` means it reported none. A prompt the endpoint
    refuses for its length raises `ContextOverflow`, like the local model.
    """

    def __init__(self, base_url: str, model: str, api_key: str | None = None, *, context_cap: int = 8000,
                 max_tokens: int = 700, temperature: float = 0.0, timeout: float = 120.0,
                 top_p: float | None = None, top_k: int | None = None, seed: int | None = None,
                 opener=urllib.request.urlopen):
        if urlsplit(base_url).scheme not in ("http", "https"):
            raise ValueError("the model base URL must start with http:// or https://")
        self.base_url = base_url.rstrip("/")
        self.name = model
        self.context_cap = int(context_cap)
        self.max_tokens = int(max_tokens)
        self.temperature = float(temperature)
        self._optional = {k: v for k, v in (("top_p", top_p), ("top_k", top_k), ("seed", seed)) if v is not None}
        self.timeout = float(timeout)
        self.remote = not is_local_url(base_url)
        self._api_key = (api_key or "").strip() or None
        if opener is urllib.request.urlopen and not self.remote:
            # A local endpoint is reached directly: a system or http_proxy proxy must not see the prompts.
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({})).open
        self._opener = opener

    def __repr__(self) -> str:
        return f"OpenAICompatModel(model={self.name!r}, host={host_of(self.base_url)!r}, remote={self.remote})"

    def _scrub(self, text: str) -> str:
        return text.replace(self._api_key, "***") if self._api_key else text

    def _error(self, what: str, detail: str) -> RuntimeError:
        # Scrub BEFORE truncating, so a key cut in half by the limit cannot slip through.
        return RuntimeError(f"model endpoint {what}: {self._scrub(detail)[:_ERROR_BODY_CHARS]}")

    def generate(self, messages: list[dict], *, constrain=None, on_token=None, should_stop=None) -> GenResult:
        if should_stop is not None and should_stop():
            return GenResult(text="", prompt_tokens=0, completion_tokens=0, cached_tokens=0)   # nothing sent
        body = {"model": self.name, "messages": messages, "max_tokens": self.max_tokens,
                "temperature": self.temperature, "stream": False, **self._optional}
        request = urllib.request.Request(f"{self.base_url}/chat/completions", data=json.dumps(body).encode(),
                                         headers={"Content-Type": "application/json"}, method="POST")
        if self._api_key:
            # "unredirected": urllib would otherwise resend the key to wherever a redirect points.
            request.add_unredirected_header("Authorization", f"Bearer {self._api_key}")

        # `from None` everywhere: the original exception can hold the request headers.
        try:
            with self._opener(request, timeout=self.timeout) as response:
                status = getattr(response, "status", 200)
                raw = response.read()
        except urllib.error.HTTPError as exc:
            try:
                text = exc.read().decode("utf-8", "replace")
            except Exception:  # noqa: BLE001 -- the status is still worth reporting
                text = ""
            error = self._error(f"returned HTTP {exc.code}", text)
            if exc.code in (400, 413) and _TOO_LONG.search(text):
                raise EndpointOverflow(str(error), self.context_cap) from None
            raise error from None
        except urllib.error.URLError as exc:
            raise self._error("is unreachable", str(exc.reason)) from None
        except Exception as exc:  # noqa: BLE001 -- only the class name: its text may quote headers
            raise self._error("request failed", type(exc).__name__) from None

        try:
            data = json.loads(raw)
            text = data["choices"][0]["message"]["content"] or ""
            if not isinstance(text, str):
                raise TypeError("content is not a string")
            usage = data.get("usage") or {}
            details = usage.get("prompt_tokens_details") or {}
            result = GenResult(text=text, prompt_tokens=_count(usage, "prompt_tokens", -1),
                               completion_tokens=_count(usage, "completion_tokens", -1),
                               cached_tokens=_count(details, "cached_tokens", 0))
        except (ValueError, KeyError, IndexError, TypeError, AttributeError):
            raise self._error(f"returned HTTP {status} with an unreadable body",
                              raw.decode("utf-8", "replace")) from None
        if on_token is not None and result.text:
            on_token(result.text)
        return result


def _count(table: dict, key: str, missing: int) -> int:
    value = table.get(key)
    return value if isinstance(value, int) else missing


class LocalModel:
    """`orion.lm.model.load`'s wrapper plus `.name` and `.remote`; everything else is passed through.

    The wrapper's own defaults apply, so a `generate` without `constrain=False` is restricted to the
    Orion-LM action schema.
    """

    remote = False

    def __init__(self, inner, name: str):
        self._inner = inner
        self.name = name

    def __getattr__(self, attr):
        return getattr(self._inner, attr)

    def generate(self, messages: list[dict], *, constrain=None, on_token=None, should_stop=None) -> GenResult:
        return self._inner.generate(messages, constrain=constrain, on_token=on_token, should_stop=should_stop)


def _warn_model_in_repo(path: str, on_event) -> None:
    detail = (f"the model folder {Path(path).resolve()} is inside the scanned repository; "
              "the repository's author controls the model that judges it")
    if on_event is None:
        log.warning(detail)
        return
    on_event({"ts": datetime.datetime.now(datetime.timezone.utc).isoformat(), "phase": "discover",
              "shape": None, "lead": None, "turn": None, "event": "warn", "detail": detail})


def open_model(cfg: ModelConfig, repo_path: str | None = None, on_event=None):
    """The model for `cfg`, with the sampling `config.sampling` gives. With `repo_path` (the repo being scanned or discussed), a local model folder
    inside it is reported as a `warn` progress event before it is loaded; it is not refused."""
    if cfg.provider == "local":
        if repo_path and os.path.exists(cfg.path) and model_inside(cfg.path, repo_path):
            _warn_model_in_repo(cfg.path, on_event)
        from ..lm import model as lm_model   # MLX is imported inside `load`
        inner = lm_model.load(cfg.path, context_cap=cfg.context_cap, **sampling(cfg).values())
        return LocalModel(inner, Path(cfg.path).name)
    if not cfg.base_url or not cfg.model:
        raise ValueError("provider openai needs ORION_LLM_BASE_URL and ORION_LLM_MODEL")
    model = OpenAICompatModel(cfg.base_url, cfg.model, cfg.api_key, context_cap=cfg.context_cap,
                              **sampling(cfg).values())
    model.remote = is_remote(cfg)
    return model


class PullError(RuntimeError):
    """`pull` could not fetch the model; the message is one line, ready to print."""


def pull(repo: str, path: str) -> None:
    """Download `repo` from Hugging Face into `path`. The only step of Orion's model path that uses the
    network. Refuses a non-empty directory it did not fill from the same repo, so it cannot overwrite a
    converted or fine-tuned model; an interrupted pull can be run again."""
    try:
        from huggingface_hub import snapshot_download
    except ImportError:
        raise PullError('huggingface_hub is not installed; install the `lm` extra: pip install -e ".[lm]"') from None
    target = Path(path)
    marker = target / _PULL_MARKER
    try:
        if os.path.isdir(path) and os.listdir(path):
            if not marker.is_file() or marker.read_text().strip() != repo:
                raise PullError(f"{path} already holds files that were not pulled from {repo}; "
                                "choose another directory with --path")
        target.mkdir(parents=True, exist_ok=True)
        marker.write_text(repo + "\n")
        snapshot_download(repo, local_dir=path)
    except PullError:
        raise
    except Exception as exc:  # noqa: BLE001 -- network, auth, disk: all become one line
        first = (str(exc).strip().splitlines() or [""])[0]
        raise PullError(f"download of {repo} failed: {type(exc).__name__}: {first}") from None
