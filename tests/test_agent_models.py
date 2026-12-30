"""Model adapters (orion/agent/models.py) and `orion model pull`. No network, no MLX."""
from __future__ import annotations

import dataclasses
import io
import json
import subprocess
import sys
import types
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from orion import cli
from orion.agent import config, models
from orion.lm.model import ContextOverflow, GenResult

MSGS = [{"role": "user", "content": "hi"}]
REPLY_WITH_USAGE = {"choices": [{"message": {"role": "assistant", "content": "hello"}}],
                    "usage": {"prompt_tokens": 12, "completion_tokens": 3}}
REPLY_NO_USAGE = {"choices": [{"message": {"role": "assistant", "content": "hello"}}]}


def fake_opener(reply):
    def opener(request, timeout=None):
        fake_opener.last_url = request.full_url
        fake_opener.last_request = request
        fake_opener.last_timeout = timeout
        return io.BytesIO(reply if isinstance(reply, bytes) else json.dumps(reply).encode())
    return opener


def failing_opener(request, timeout=None):
    raise OSError(f"headers were {request.header_items()}")


def http_error_opener(code, body):
    def opener(request, timeout=None):
        raise urllib.error.HTTPError(request.full_url, code, "nope", {}, io.BytesIO(body.encode()))
    return opener


def test_openai_adapter_posts_chat_completions_and_reads_usage():
    m = models.OpenAICompatModel("http://localhost:8080/v1", "qwen", opener=fake_opener(REPLY_WITH_USAGE))
    r = m.generate(MSGS)
    assert isinstance(r, GenResult)
    assert (r.text, r.prompt_tokens, r.completion_tokens) == ("hello", 12, 3)
    assert fake_opener.last_url.endswith("/v1/chat/completions")
    req = fake_opener.last_request
    assert req.get_method() == "POST" and fake_opener.last_timeout == 120.0
    assert json.loads(req.data) == {"model": "qwen", "messages": MSGS, "max_tokens": 700,
                                    "temperature": 0.0, "stream": False}
    assert req.get_header("Authorization") is None
    assert (m.name, m.context_cap, m.remote) == ("qwen", 8000, False)


def test_key_is_sent_as_bearer_and_not_forwarded_on_redirect():
    m = models.OpenAICompatModel("https://api.example.com/v1/", "m", api_key="sk-secret",
                                 opener=fake_opener(REPLY_NO_USAGE))
    m.generate(MSGS)
    req = fake_opener.last_request
    assert req.get_header("Authorization") == "Bearer sk-secret"
    assert "Authorization" not in req.headers and req.full_url == "https://api.example.com/v1/chat/completions"
    assert m.remote


def test_missing_usage_is_minus_one_not_a_guess():
    r = models.OpenAICompatModel("http://x/v1", "m", opener=fake_opener(REPLY_NO_USAGE)).generate(MSGS)
    assert (r.prompt_tokens, r.completion_tokens, r.cached_tokens) == (-1, -1, 0)


def test_cached_tokens_are_read_when_reported():
    reply = {**REPLY_NO_USAGE, "usage": {"prompt_tokens": 9, "completion_tokens": 1,
                                         "prompt_tokens_details": {"cached_tokens": 4}}}
    r = models.OpenAICompatModel("http://x/v1", "m", opener=fake_opener(reply)).generate(MSGS)
    assert r.cached_tokens == 4


def test_on_token_gets_the_whole_text_once_and_constrain_is_ignored():
    got = []
    m = models.OpenAICompatModel("http://x/v1", "m", opener=fake_opener(REPLY_WITH_USAGE))
    m.generate(MSGS, constrain=True, on_token=got.append)
    assert got == ["hello"]


def test_should_stop_prevents_the_request():
    m = models.OpenAICompatModel("http://x/v1", "m", opener=failing_opener)
    r = m.generate(MSGS, should_stop=lambda: True)
    assert (r.text, r.prompt_tokens, r.completion_tokens, r.cached_tokens) == ("", 0, 0, 0)


def test_api_key_is_never_in_repr_or_errors():
    m = models.OpenAICompatModel("http://x/v1", "m", api_key="sk-secret", opener=failing_opener)
    with pytest.raises(RuntimeError) as e:
        m.generate(MSGS)
    assert "sk-secret" not in repr(m) and "sk-secret" not in str(e.value)
    assert e.value.__suppress_context__


def test_http_error_has_status_and_a_short_body_without_the_key():
    body = "bad key sk-secret " + "z" * 1000
    m = models.OpenAICompatModel("http://x/v1", "m", api_key="sk-secret",
                                 opener=http_error_opener(401, body))
    with pytest.raises(RuntimeError) as e:
        m.generate(MSGS)
    msg = str(e.value)
    assert "401" in msg and "bad key" in msg and "sk-secret" not in msg
    assert msg.count("z") <= 300 and len(msg) < 400


@pytest.mark.parametrize("code, body", [
    (400, '{"error":{"message":"the request exceeds the available context size","type":"exceed_context_size_error"}}'),
    (400, "This model's maximum context length is 8192 tokens KEY"), (413, "Too many tokens in the request"),
    (400, "input is over the maximum length")])
def test_a_request_refused_for_its_length_is_a_context_overflow(code, body):
    m = models.OpenAICompatModel("http://h/v1", "m", "KEY", opener=http_error_opener(code, body))
    with pytest.raises(ContextOverflow) as exc:
        m.generate([])
    assert f"HTTP {code}" in str(exc.value) and "KEY" not in str(exc.value) and exc.value.prompt_tokens == -1


@pytest.mark.parametrize("code, body", [(400, "bad temperature"), (500, "context length"), (413, "")])
def test_other_refusals_are_not_an_overflow(code, body):
    m = models.OpenAICompatModel("http://h/v1", "m", opener=http_error_opener(code, body))
    with pytest.raises(RuntimeError, match=f"HTTP {code}"):
        m.generate([])


@pytest.mark.parametrize("reply", [
    b"<html>oops</html>", {"error": "no choices"},
    *({"choices": [{"message": {"content": bad}}]} for bad in (5, ["a"], {"x": 1})),
])
def test_unreadable_reply_is_a_runtime_error(reply):
    m = models.OpenAICompatModel("http://x/v1", "m", opener=fake_opener(reply))
    with pytest.raises(RuntimeError, match="HTTP 200"):
        m.generate(MSGS)


def test_only_http_urls():
    with pytest.raises(ValueError):
        models.OpenAICompatModel("file:///etc", "m")


def _cfg(provider, **kw):
    values = dict(path=None, base_url=None, model=None, api_key=None, context_cap=4000)
    return config.ModelConfig(provider=provider, **{**values, **kw})


def test_open_model_openai():
    m = models.open_model(_cfg("openai", base_url="https://api.example.com/v1", model="big", api_key="sk-secret"))
    assert (m.name, m.context_cap, m.remote) == ("big", 4000, True)
    assert "sk-secret" not in repr(m)


def test_open_model_sends_an_endpoint_the_configured_sampling(monkeypatch):
    cfg = _cfg("openai", base_url="http://localhost/v1", model="big", temperature=0.3, top_p=0.9, top_k=7, seed=2)
    m = models.open_model(cfg)
    m._opener = fake_opener(REPLY_NO_USAGE)
    m.generate(MSGS)
    body = json.loads(fake_opener.last_request.data)
    assert {k: body[k] for k in ("temperature", "top_p", "top_k", "seed")} == {
        "temperature": 0.3, "top_p": 0.9, "top_k": 7, "seed": 2}


@pytest.mark.parametrize("kw", [{"model": "big"}, {"base_url": "http://localhost/v1"}])
def test_open_model_openai_needs_url_and_model(kw):
    with pytest.raises(ValueError, match="ORION_LLM_"):
        models.open_model(_cfg("openai", **kw))


def test_open_model_local_wraps_the_lm_loader(monkeypatch):
    calls = {}

    class Inner:
        context_cap = 4000
        backend = "mlx"

        def generate(self, messages, *, constrain=None, on_token=None, should_stop=None):
            calls["generate"] = (messages, constrain)
            return GenResult("t", 1, 2, 0)

    def fake_load(path, **kw):
        calls["load"] = (path, kw)
        return Inner()

    from orion.lm import model as lm_model
    monkeypatch.setattr(lm_model, "load", fake_load)
    m = models.open_model(_cfg("local", path="models/orion-lm-base/"))
    assert calls["load"] == ("models/orion-lm-base/", {
        "context_cap": 4000, "temperature": 0.7, "top_p": 0.8, "top_k": 20, "seed": 0})
    assert (m.name, m.context_cap, m.remote, m.backend) == ("orion-lm-base", 4000, False, "mlx")
    assert m.generate(MSGS, constrain=False).text == "t" and calls["generate"] == (MSGS, False)


def test_importing_the_adapters_does_not_import_mlx_or_the_hub():
    code = ("import sys, orion.agent.models, orion.doctor, orion.cli\n"
            "print([m for m in ('mlx', 'mlx_lm', 'outlines', 'huggingface_hub') if m in sys.modules])")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True,
                         cwd=Path(__file__).resolve().parents[1])
    assert out.stdout.strip() == "[]"


def _local_events(tmp_path, monkeypatch, folder, repo_path):
    from orion.lm import model as lm_model
    order = []
    monkeypatch.setattr(lm_model, "load", lambda path, **kw: order.append("load") or types.SimpleNamespace())
    models.open_model(_cfg("local", path=str(folder)), repo_path=repo_path, on_event=order.append)
    return order


def test_open_model_warns_before_loading_a_model_from_inside_the_scanned_repo(tmp_path, monkeypatch):
    folder = tmp_path / "repo" / "models" / "m"
    folder.mkdir(parents=True)
    event, loaded = _local_events(tmp_path, monkeypatch, folder, str(tmp_path / "repo"))
    assert loaded == "load"                      # warned first, not refused
    assert event["event"] == "warn" and str(folder.resolve()) in event["detail"]
    assert set(event) == {"ts", "phase", "shape", "lead", "turn", "event", "detail"}


def test_open_model_is_quiet_for_a_model_outside_the_repo_or_without_a_repo(tmp_path, monkeypatch):
    (tmp_path / "repo").mkdir()
    (tmp_path / "m").mkdir()
    assert _local_events(tmp_path, monkeypatch, tmp_path / "m", str(tmp_path / "repo")) == ["load"]
    assert _local_events(tmp_path, monkeypatch, tmp_path / "m", None) == ["load"]


def test_mlx_loads_the_tokenizer_with_remote_code_off(monkeypatch, tmp_path):
    """A scanner must not run code that comes with a model folder. Fake MLX: runs without the `lm` extra."""
    from orion.lm import model as lm_model
    seen = {}

    def load(path, **kw):
        seen.update(path=path, **kw)
        raise RuntimeError("captured")

    mx = types.ModuleType("mlx.core")
    pkg = types.ModuleType("mlx")
    pkg.core = mx
    for name, module in {"mlx": pkg, "mlx.core": mx, "mlx_lm": types.SimpleNamespace(load=load),
                         "mlx_lm.sample_utils": types.SimpleNamespace(make_sampler=None)}.items():
        monkeypatch.setitem(sys.modules, name, module)
    with pytest.raises(RuntimeError, match="captured"):
        lm_model.MlxModel(str(tmp_path))
    assert seen["tokenizer_config"] == {"trust_remote_code": False}
    assert not seen.get("trust_remote_code", False)


# ---------------------------------------------------------------- orion model pull


@pytest.fixture
def hub(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    for name in ("ORION_LLM_PATH", "ORION_CONFIG", "XDG_CACHE_HOME"):
        monkeypatch.delenv(name, raising=False)
    calls = []

    def snapshot_download(repo_id, local_dir):
        calls.append((repo_id, local_dir))

    monkeypatch.setitem(sys.modules, "huggingface_hub",
                        types.SimpleNamespace(snapshot_download=snapshot_download))
    return calls


def test_model_pull_downloads_the_default_repo_into_the_user_cache(hub, tmp_path, capsys):
    assert cli.main(["model", "pull"]) == 0
    folder = str(tmp_path / "home" / ".cache" / "orion" / "models" / "orion-lm-base")
    assert hub == [("mlx-community/Qwen3.5-4B-4bit", folder)]
    assert config.load_config(env={}).path == folder          # pull and the agent name one folder
    assert cli.main(["model", "pull"]) == 0          # same repo into the same dir: resume is allowed
    assert len(hub) == 2


def test_model_pull_takes_repo_and_path(hub, monkeypatch):
    assert cli.main(["model", "pull", "--repo", "org/name", "--path", "d"]) == 0
    monkeypatch.setenv("ORION_LLM_PATH", "from-env")
    assert cli.main(["model", "pull"]) == 0
    assert hub == [("org/name", "d"), (models.DEFAULT_LOCAL_REPO, "from-env")]


def test_model_pull_will_not_overwrite_a_model_it_did_not_put_there(hub, tmp_path, capsys):
    (tmp_path / "d").mkdir()
    (tmp_path / "d" / "config.json").write_text("{}")
    assert cli.main(["model", "pull", "--path", "d"]) != 0
    assert hub == [] and "--path" in capsys.readouterr().err


def test_model_pull_without_the_hub_names_the_lm_extra(monkeypatch, tmp_path, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setitem(sys.modules, "huggingface_hub", None)   # makes the import raise ImportError
    assert cli.main(["model", "pull"]) != 0
    err = capsys.readouterr().err.strip()
    assert "\n" not in err and ".[lm]" in err


def test_model_pull_download_failure_is_one_line(hub, monkeypatch, capsys):
    def boom(repo_id, local_dir):
        raise OSError("no route\nmore detail")
    sys.modules["huggingface_hub"].snapshot_download = boom
    assert cli.main(["model", "pull"]) != 0
    err = capsys.readouterr().err.strip()
    assert "\n" not in err and "no route" in err


# ─────────────────────────────── streaming (chat) ───────────────────────────────
def _sse(*chunks, done=True):
    lines = [f"data: {json.dumps(c)}\n\n" for c in chunks] + (["data: [DONE]\n\n"] if done else [])
    return "".join(lines).encode()


def fake_stream(pieces, usage=None, done=True, finish=True):
    chunks = [{"choices": [{"delta": {"role": "assistant"}}]},
              *({"choices": [{"delta": {"content": p}}]} for p in pieces)]
    if finish:
        chunks.append({"choices": [{"delta": {}, "finish_reason": "stop"}]})
    if usage:
        chunks.append({"choices": [], "usage": usage})
    return fake_opener(b": keep-alive\n\n" + _sse(*chunks, done=done))


def test_streaming_calls_on_token_and_returns_the_whole_text():
    m = models.OpenAICompatModel("http://x/v1", "m", opener=fake_stream(["It ", "works."]))
    seen = []
    r = m.generate(MSGS, on_token=seen.append)
    assert seen == ["It ", "works."] and r.text == "It works."
    assert (r.prompt_tokens, r.completion_tokens, r.cached_tokens) == (-1, -1, 0)      # none reported, none guessed
    body = json.loads(fake_opener.last_request.data)
    assert body["stream"] is True and body["stream_options"] == {"include_usage": True}


def test_streaming_reads_the_usage_the_endpoint_reports():
    usage = {"prompt_tokens": 40, "completion_tokens": 2, "prompt_tokens_details": {"cached_tokens": 8}}
    r = models.OpenAICompatModel("http://x/v1", "m", opener=fake_stream(["a", "b"], usage=usage)).generate(
        MSGS, on_token=lambda piece: None)
    assert (r.text, r.prompt_tokens, r.completion_tokens, r.cached_tokens) == ("ab", 40, 2, 8)


def test_streaming_stops_reading_when_asked():
    seen = []
    m = models.OpenAICompatModel("http://x/v1", "m", opener=fake_stream(["a", "b", "c"]))
    stop = iter([False, False, True, True, True])       # asked before the request, then after each piece
    r = m.generate(MSGS, on_token=seen.append, should_stop=lambda: next(stop))
    assert seen == ["a"] and r.text == "a"


def test_a_stream_without_done_is_complete_once_it_has_a_finish_reason():
    m = models.OpenAICompatModel("http://x/v1", "m", opener=fake_stream(["ok"], done=False))
    assert m.generate(MSGS, on_token=lambda piece: None).text == "ok"


def test_a_dropped_stream_raises():
    m = models.OpenAICompatModel("http://x/v1", "m", api_key="sk-secret",
                                 opener=fake_stream(["half an ans"], done=False, finish=False))
    seen = []
    with pytest.raises(RuntimeError, match="closed the stream early") as e:
        m.generate(MSGS, on_token=seen.append)
    assert seen == ["half an ans"] and "sk-secret" not in str(e.value)


def test_a_connection_lost_while_streaming_raises():
    class Broken(io.BytesIO):
        def __iter__(self):
            yield b'data: {"choices":[{"delta":{"content":"half"}}]}\n'
            raise ConnectionResetError("reset by peer, Authorization: Bearer sk-secret")

    m = models.OpenAICompatModel("http://x/v1", "m", api_key="sk-secret", opener=lambda request, timeout=None: Broken())
    with pytest.raises(RuntimeError, match="ConnectionResetError") as e:
        m.generate(MSGS, on_token=lambda piece: None)
    assert "sk-secret" not in str(e.value)


@pytest.mark.parametrize("body, match", [
    (b"data: not json\n\n", "cannot be read"),
    (_sse({"error": {"message": "overloaded"}}, done=False), "failed while streaming")])
def test_a_broken_stream_is_an_error(body, match):
    m = models.OpenAICompatModel("http://x/v1", "m", opener=fake_opener(body))
    with pytest.raises(RuntimeError, match=match):
        m.generate(MSGS, on_token=lambda piece: None)


def test_json_mode_is_sent_only_when_asked_for():
    m = models.OpenAICompatModel("http://x/v1", "m", opener=fake_opener(REPLY_NO_USAGE))
    m.generate(MSGS)
    assert "response_format" not in json.loads(fake_opener.last_request.data)
    cfg = _cfg("openai", base_url="http://localhost/v1", model="big", json_mode=True)
    m = models.open_model(cfg)
    m._opener = fake_opener(REPLY_NO_USAGE)
    m.generate(MSGS)
    assert json.loads(fake_opener.last_request.data)["response_format"] == {"type": "json_object"}


# ─────────────────────────────── reply prefill (local model) ───────────────────────────────
class FakeMlx:
    """The parts of `MlxModel` that the prefilled path drives; a token is one character."""
    backend, context_cap, eos_ids = "mlx", 100, {0}

    def __init__(self, reply):
        self.reply, self.decoded_with, self.resets = reply, None, 0
        self._cache_tokens, self._last, self._last_stop_text = [], None, None
        self.tokenizer = types.SimpleNamespace(decode=lambda ids: "".join(chr(i) for i in ids if i))

    def prompt_text(self, messages):
        return "<user>" + messages[-1]["content"] + "<assistant>"

    def _tokens_for(self, text):
        self.prompt = text
        return [ord(c) for c in text], False

    def _prepare_cache(self, toks):
        return toks, 0

    def _decode(self, suffix, processors, on_token=None, should_stop=None):
        self.decoded_with = processors
        if isinstance(self.reply, Exception):
            raise self.reply
        if on_token:
            on_token(self.reply)
        return [ord(c) for c in self.reply] + [0]

    def _check_offsets(self, expected):
        assert expected == len(self._cache_tokens)

    def reset_cache(self):
        self.resets += 1

    def generate(self, messages, *, constrain=None, on_token=None, should_stop=None):
        return GenResult(text="plain", prompt_tokens=1, completion_tokens=1, cached_tokens=0)


def test_prefill_starts_the_reply_with_the_action_opening():
    inner = FakeMlx('find_function","name":"login"}')
    m = models.LocalModel(inner, "base", prefill=models.ACTION_PREFILL)
    seen = []
    r = m.generate([{"role": "user", "content": "hi"}], constrain=False, on_token=seen.append)
    assert r.text == '{"action":"find_function","name":"login"}' and "".join(seen) == r.text
    assert inner.prompt == '<user>hi<assistant>{"action":"' and inner.decoded_with is None
    assert r.prompt_tokens == len(inner.prompt) and r.completion_tokens == len(inner.reply) + 1
    assert inner._last == (inner.prompt, inner.reply) and inner._last_stop_text == ""


def test_prefill_is_off_by_default_and_never_used_for_constrained_or_non_mlx_models():
    inner = FakeMlx("x")
    assert models.LocalModel(inner, "base").generate(MSGS, constrain=False).text == "plain"
    assert models.LocalModel(inner, "base", prefill="{").generate(MSGS, constrain=True).text == "plain"
    inner.backend = "llama"
    assert models.LocalModel(inner, "base", prefill="{").generate(MSGS, constrain=False).text == "plain"


def test_prefill_resets_the_cache_on_a_failure_and_refuses_a_prompt_that_is_too_long():
    inner = FakeMlx(RuntimeError("metal died"))
    m = models.LocalModel(inner, "base", prefill="{")
    with pytest.raises(RuntimeError, match="metal died"):
        m.generate(MSGS, constrain=False)
    assert inner.resets == 1
    with pytest.raises(ContextOverflow):
        m.generate([{"role": "user", "content": "x" * 200}], constrain=False)
    assert inner.resets == 1


def test_prefill_and_json_mode_switches(tmp_path):
    env = {"ORION_CONFIG": str(tmp_path / "orion.toml")}
    (tmp_path / "orion.toml").write_text("")
    cfg = config.load_config(env)
    assert cfg.prefill is None and cfg.json_mode is False and config.prefill_on(cfg) is config.PREFILL_DEFAULT is False
    on = config.load_config({**env, "ORION_LLM_PREFILL": "1", "ORION_LLM_JSON_MODE": "true"})
    assert on.prefill is True and on.json_mode is True and config.prefill_on(on) is True
    assert config.prefill_on(dataclasses.replace(on, provider="openai")) is False       # never for an endpoint
    assert config.load_config({**env, "ORION_LLM_PREFILL": "0"}).prefill is False
    with pytest.raises(ValueError, match="ORION_LLM_PREFILL"):
        config.load_config({**env, "ORION_LLM_PREFILL": "maybe"})
