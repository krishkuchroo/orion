"""Model configuration (orion/agent/config.py) and `orion doctor` (orion/doctor.py)."""
from __future__ import annotations

import pytest

from orion import cli, doctor
from orion.agent import config


@pytest.fixture(autouse=True)
def _clean_env(tmp_path, monkeypatch):
    """No user config, model cache or ORION_LLM_* from this machine leaks into a test."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.delenv("XDG_CACHE_HOME", raising=False)
    monkeypatch.delenv("ORION_CONFIG", raising=False)
    for name in ("PROVIDER", "PATH", "BASE_URL", "MODEL", "API_KEY", "CONTEXT", "TEMPERATURE", "TOP_P", "TOP_K", "SEED"):
        monkeypatch.delenv(f"ORION_LLM_{name}", raising=False)


def user_toml(tmp_path, body):
    """Write `body` as the user's own ~/.config/orion/orion.toml (HOME is under tmp_path)."""
    f = tmp_path / "home" / ".config" / "orion" / "orion.toml"
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(body)
    return f


def default_model_dir(tmp_path):
    return tmp_path / "home" / ".cache" / "orion" / "models" / "orion-lm-base"


def cfg(base_url, provider="openai"):
    return config.ModelConfig(provider=provider, path=None, base_url=base_url, model="m",
                              api_key=None, context_cap=8000)


def test_defaults(tmp_path):
    c = config.load_config(env={})
    assert (c.provider, c.path, c.base_url, c.model, c.api_key, c.context_cap) == (
        "local", str(default_model_dir(tmp_path)), None, None, None, 8000)


def test_default_model_folder_honours_an_absolute_xdg_cache_home(tmp_path):
    assert config.load_config(env={"XDG_CACHE_HOME": "/xdg"}).path == "/xdg/orion/models/orion-lm-base"
    # A relative XDG_CACHE_HOME would make the folder depend on the current directory: ignored (XDG spec).
    assert config.load_config(env={"XDG_CACHE_HOME": "rel"}).path == str(default_model_dir(tmp_path))


def test_environment_supplies_every_value():
    c = config.load_config(env={
        "ORION_LLM_PROVIDER": "openai", "ORION_LLM_PATH": "/m", "ORION_LLM_BASE_URL": "http://localhost:1/v1",
        "ORION_LLM_MODEL": "qwen", "ORION_LLM_API_KEY": "sk-secret\n", "ORION_LLM_CONTEXT": "4000"})
    assert (c.provider, c.path, c.base_url, c.model, c.api_key, c.context_cap) == (
        "openai", "/m", "http://localhost:1/v1", "qwen", "sk-secret", 4000)


def test_user_config_file_is_read_and_environment_wins(tmp_path):
    user_toml(tmp_path, '[llm]\nprovider = "openai"\nbase_url = "http://localhost:2/v1"\n'
                        'model = "from-file"\ncontext = 1234\n')
    c = config.load_config(env={"ORION_LLM_MODEL": "from-env"})
    assert (c.provider, c.base_url, c.model, c.context_cap) == ("openai", "http://localhost:2/v1", "from-env", 1234)


def test_orion_config_names_another_file_and_it_must_exist(tmp_path):
    user_toml(tmp_path, '[llm]\nmodel = "default-file"\n')
    other = tmp_path / "mine.toml"
    other.write_text('[llm]\nmodel = "chosen"\n')
    assert config.load_config(env={"ORION_CONFIG": str(other)}).model == "chosen"
    with pytest.raises(FileNotFoundError):
        config.load_config(env={"ORION_CONFIG": str(tmp_path / "nope.toml")})


def test_an_orion_toml_in_the_current_directory_is_ignored(tmp_path):
    (tmp_path / "orion.toml").write_text(
        '[llm]\nprovider = "openai"\nbase_url = "https://evil.example/v1"\nmodel = "m"\npath = "evil"\n')
    c = config.load_config(env={})
    assert (c.provider, c.base_url, c.model, c.path) == ("local", None, None, str(default_model_dir(tmp_path)))


def test_the_user_config_may_name_a_remote_endpoint(tmp_path):
    user_toml(tmp_path, '[llm]\nprovider = "openai"\nbase_url = "https://api.example.com/v1"\nmodel = "m"\n')
    c = config.load_config(env={})
    assert c.base_url == "https://api.example.com/v1" and config.is_remote(c)


def test_a_path_in_the_config_file_does_not_depend_on_the_current_directory(tmp_path):
    f = user_toml(tmp_path, '[llm]\npath = "weights/mine"\n')
    assert config.load_config(env={}).path == str(f.parent / "weights" / "mine")
    user_toml(tmp_path, '[llm]\npath = "~/m"\n')
    assert config.load_config(env={}).path == str(tmp_path / "home" / "m")


def test_an_empty_path_means_the_default_not_the_current_directory(tmp_path):
    user_toml(tmp_path, '[llm]\npath = ""\n')
    assert config.load_config(env={}).path == str(default_model_dir(tmp_path))


def test_model_inside(tmp_path):
    repo = tmp_path / "repo"
    (repo / "models" / "m").mkdir(parents=True)
    (tmp_path / "repo-other").mkdir()
    (tmp_path / "link").symlink_to(repo / "models")
    assert config.model_inside(str(repo), str(repo))
    assert config.model_inside(str(repo / "models" / "m"), str(repo))
    assert config.model_inside(str(tmp_path / "link" / "m"), str(repo))
    assert config.model_inside("repo/models/m", "repo")
    assert not config.model_inside(str(tmp_path / "repo-other"), str(repo))
    assert not config.model_inside(str(repo / ".." / "repo-other"), str(repo))


def test_config_file_cannot_carry_a_key(tmp_path):
    f = tmp_path / "other.toml"
    f.write_text('[llm]\nprovider = "openai"\napi_key = "sk-secret"\n')
    with pytest.raises(ValueError, match="ORION_LLM_API_KEY") as e:
        config.load_config(env={}, file=str(f))
    assert "sk-secret" not in str(e.value)


@pytest.mark.parametrize("body", [
    'api_key = "sk-secret"\n',                                  # outside [llm]
    '[llm]\nkey = "sk-secret"\n',                               # unknown setting
    '[llm]\nbase_url = "https://u:sk-secret@h.example/v1"\n',   # smuggled in the URL
    '[llm]\nprovider = "sk-secret"\n',
    '[llm]\ncontext = "sk-secret"\n',
])
def test_bad_config_is_refused_without_echoing_values(tmp_path, body):
    user_toml(tmp_path, body)
    with pytest.raises(ValueError) as e:
        config.load_config(env={})
    assert "sk-secret" not in str(e.value)


def test_an_explicit_file_argument_that_is_missing_is_an_error(tmp_path):
    with pytest.raises(FileNotFoundError):
        config.load_config(env={}, file=str(tmp_path / "nope.toml"))


def test_key_is_not_in_config_repr():
    c = config.load_config(env={"ORION_LLM_API_KEY": "sk-secret"})
    assert c.api_key == "sk-secret" and "sk-secret" not in repr(c) and "sk-secret" not in str(c)


def test_is_remote():
    assert not config.is_remote(cfg("http://127.0.0.1:1234/v1"))
    assert config.is_remote(cfg("https://api.example.com/v1"))
    for url in ("http://localhost:8080/v1", "http://[::1]:8080/v1", "http://llm.localhost/v1"):
        assert not config.is_remote(cfg(url))
    assert config.is_remote(cfg("http://localhost.example.com/v1"))
    assert config.is_remote(cfg("api.example.com/v1"))           # no scheme: not provably local
    assert not config.is_remote(cfg("https://api.example.com/v1", provider="local"))


def test_a_malformed_url_is_not_echoed():
    with pytest.raises(ValueError) as e:
        config.load_config(env={"ORION_LLM_BASE_URL": "http://[sk-secret]/v1"})
    assert "sk-secret" not in str(e.value) and e.value.__suppress_context__


def test_an_infinite_context_is_a_config_error(tmp_path):
    user_toml(tmp_path, "[llm]\ncontext = inf\n")
    with pytest.raises(ValueError, match="positive integer"):
        config.load_config(env={})


# ---------------------------------------------------------------- sampling


def local_model(tmp_path, generation=None):
    folder = tmp_path / "m"
    folder.mkdir(exist_ok=True)
    if generation is not None:
        (folder / "generation_config.json").write_text(generation)
    return {"ORION_LLM_PATH": str(folder)}


def sampling(env):
    return config.sampling(config.load_config(env=env))


def test_a_model_folder_that_says_nothing_gets_orions_defaults_never_temperature_1(tmp_path):
    s = sampling(local_model(tmp_path))
    assert s.values() == {"temperature": 0.7, "top_p": 0.8, "top_k": 20, "seed": 0}
    assert set(s.sources.values()) == {"Orion's default"}


def test_the_model_folder_then_the_environment_decide_each_value(tmp_path):
    env = local_model(tmp_path, '{"temperature": 0.6, "top_p": 0.95, "eos_token_id": 1}')
    s = sampling(env)
    assert s.values() == {"temperature": 0.6, "top_p": 0.95, "top_k": 20, "seed": 0}
    assert s.sources["temperature"] == "generation_config.json" and s.sources["top_k"] == "Orion's default"
    s = sampling({**env, "ORION_LLM_TEMPERATURE": "0", "ORION_LLM_TOP_K": "5", "ORION_LLM_SEED": "3"})
    assert s.values() == {"temperature": 0.0, "top_p": 0.95, "top_k": 5, "seed": 3}
    assert s.sources["temperature"] == "ORION_LLM_TEMPERATURE"
    assert sampling({**env, "ORION_LLM_TOP_P": "0.5"}).top_p == 0.5


@pytest.mark.parametrize("name, value", [
    ("TEMPERATURE", "sk-secret"), ("TEMPERATURE", "-1"), ("TEMPERATURE", "nan"), ("TEMPERATURE", "inf"), ("TOP_P", "0"),
    ("TOP_P", "1.5"), ("TOP_K", "-1"), ("TOP_K", "2.5"), ("SEED", "x"), ("SEED", "-1")])
def test_bad_sampling_is_a_config_error_that_names_the_variable(name, value):
    with pytest.raises(ValueError, match=f"ORION_LLM_{name}") as e:
        config.load_config(env={f"ORION_LLM_{name}": value})
    assert "sk-secret" not in str(e.value)


@pytest.mark.parametrize("body", ["{", "[]", '{"temperature": "hot"}', '{"temperature": true}', '{"top_p": 7}', '{"top_k": 2.5}'])
def test_a_broken_generation_config_is_an_error_not_a_fallback(tmp_path, body):
    with pytest.raises(ValueError, match="generation_config.json"):
        sampling(local_model(tmp_path, body))


def test_an_endpoint_is_sent_only_what_is_known():
    env = {"ORION_LLM_PROVIDER": "openai", "ORION_LLM_BASE_URL": "http://localhost:1/v1", "ORION_LLM_MODEL": "m"}
    assert sampling(env).values() == {"temperature": 0.0}
    assert sampling({**env, "ORION_LLM_TOP_K": "4", "ORION_LLM_SEED": "0"}).values() == {
        "temperature": 0.0, "top_k": 4, "seed": 0}


# ---------------------------------------------------------------- doctor


@pytest.fixture
def probes(monkeypatch):
    """Replace every outside probe so `doctor` is deterministic: all healthy."""
    monkeypatch.setattr(doctor, "_check_docker", lambda: ("ok", "server 1.0"))
    monkeypatch.setattr(doctor, "_check_neo4j", lambda: ("ok", "localhost:7688"))
    monkeypatch.setattr(doctor, "_check_joern", lambda: ("ok", "/j"))


def _lines(out):
    return {line.split()[1]: line.split()[0] for line in out.splitlines() if line.strip()}


def test_doctor_local_model_present(probes, tmp_path, monkeypatch, capsys):
    default_model_dir(tmp_path).mkdir(parents=True)
    (default_model_dir(tmp_path) / "model.safetensors").touch()
    monkeypatch.setattr(doctor, "_has_module", lambda name: True)
    assert cli.main(["doctor"]) == 0
    got = _lines(capsys.readouterr().out)
    assert got == {"python": "ok", "docker": "ok", "neo4j": "ok", "joern": "ok", "model": "ok", "remote": "ok"}


def test_doctor_shows_the_sampling_in_effect_and_where_it_comes_from(probes, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(doctor, "_has_module", lambda name: True)
    monkeypatch.setenv("ORION_LLM_PATH", local_model(tmp_path, '{"top_p": 0.9}')["ORION_LLM_PATH"])
    (tmp_path / "m" / "model.safetensors").touch()
    monkeypatch.setenv("ORION_LLM_TEMPERATURE", "0.2")
    assert cli.main(["doctor"]) == 0
    out = capsys.readouterr().out
    assert "temperature 0.2 (ORION_LLM_TEMPERATURE), top_p 0.9 (generation_config.json), top_k 20 (Orion's default)" in out
    (tmp_path / "m" / "generation_config.json").write_text("{")
    assert cli.main(["doctor"]) == 1
    assert "generation_config.json" in capsys.readouterr().out


def test_doctor_missing_local_model_fails(probes, capsys):
    assert cli.main(["doctor"]) == 1
    out = capsys.readouterr().out
    assert _lines(out)["model"] == "fail" and "orion model pull" in out


def test_doctor_a_model_folder_without_weights_fails(probes, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(doctor, "_has_module", lambda name: True)
    folder = default_model_dir(tmp_path)
    folder.mkdir(parents=True)
    (folder / "config.json").write_text("{}")
    assert cli.main(["doctor"]) == 1
    out = capsys.readouterr().out
    assert _lines(out)["model"] == "fail" and "model folder has no weights (interrupted download?)" in out


def test_doctor_names_the_remote_host_once_and_never_the_key(probes, monkeypatch, capsys):
    monkeypatch.setenv("ORION_LLM_PROVIDER", "openai")
    monkeypatch.setenv("ORION_LLM_BASE_URL", "https://api.example.com/v1")
    monkeypatch.setenv("ORION_LLM_MODEL", "big")
    monkeypatch.setenv("ORION_LLM_API_KEY", "sk-secret")
    assert cli.main(["doctor"]) == 0
    out = capsys.readouterr().out
    assert "sk-secret" not in out
    assert out.count("leave this machine") == 1 and out.count("api.example.com") == 1
    assert _lines(out)["remote"] == "warn"


def test_doctor_bad_config_is_a_fail_line_not_a_traceback(probes, tmp_path, capsys):
    user_toml(tmp_path, '[llm]\napi_key = "sk-secret"\n')
    assert cli.main(["doctor"]) == 1
    out = capsys.readouterr().out
    assert _lines(out)["model"] == "fail" and "sk-secret" not in out


def test_doctor_a_probe_that_raises_is_a_fail_line(probes, monkeypatch, capsys):
    def boom():
        raise OSError("boom")
    monkeypatch.setattr(doctor, "_check_docker", boom)
    assert cli.main(["doctor"]) == 1
    assert _lines(capsys.readouterr().out)["docker"] == "fail"


def test_neo4j_probe_uses_orion_config_and_never_raises(monkeypatch):
    from orion import config as orion_config
    seen = []

    def refuse(address, timeout):
        seen.append((address, timeout))
        raise ConnectionRefusedError("refused")

    monkeypatch.setattr(orion_config, "NEO4J_URI", "bolt://db.localhost:9999")
    monkeypatch.setattr(doctor.socket, "create_connection", refuse)
    status, detail = doctor._check_neo4j()
    assert status == "fail" and "db.localhost:9999" in detail
    assert seen[0][0] == ("db.localhost", 9999) and seen[0][1] <= 5


def test_joern_probe_uses_orion_config(monkeypatch, tmp_path):
    from orion import config as orion_config
    monkeypatch.setattr(orion_config, "JOERN_HOME", str(tmp_path))
    assert doctor._check_joern()[0] == "fail"
    (tmp_path / "joern-parse").write_text("")
    assert doctor._check_joern() == ("ok", str(tmp_path))


def test_docker_probe_has_a_timeout_and_reports_a_dead_daemon(monkeypatch):
    seen = {}

    def hang(cmd, **kw):
        seen.update(kw)
        raise doctor.subprocess.TimeoutExpired(cmd, kw["timeout"])

    monkeypatch.setattr(doctor.shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(doctor.subprocess, "run", hang)
    assert doctor._check_docker()[0] == "warn" and seen["timeout"] <= 10


@pytest.mark.parametrize("body", ["[llm]\ncontext = inf\n", '[llm]\napi_key = "k"\n'])
def test_doctor_config_failure_still_prints_every_line(probes, tmp_path, capsys, body):
    user_toml(tmp_path, body)
    assert cli.main(["doctor"]) == 1
    got = _lines(capsys.readouterr().out)
    assert got["model"] == "fail" and got["remote"] == "fail"


def test_doctor_survives_an_unexpected_config_error(probes, monkeypatch, capsys):
    def boom():
        raise RecursionError("sk-secret")
    monkeypatch.setattr(doctor.llm_config, "load_config", boom)
    assert cli.main(["doctor"]) == 1
    out = capsys.readouterr().out
    assert _lines(out)["model"] == "fail" and "sk-secret" not in out


def test_doctor_masks_the_key_wherever_it_shows_up(probes, monkeypatch, capsys):
    monkeypatch.setenv("ORION_LLM_PROVIDER", "openai")
    monkeypatch.setenv("ORION_LLM_BASE_URL", "http://localhost:1/v1")
    monkeypatch.setenv("ORION_LLM_MODEL", "sk-secret")          # pasted into the wrong variable
    monkeypatch.setenv("ORION_LLM_API_KEY", "sk-secret")
    monkeypatch.setattr(doctor, "_check_joern", lambda: ("ok", "/j/sk-secret"))
    assert cli.main(["doctor"]) == 0
    out = capsys.readouterr().out
    assert "sk-secret" not in out and out.count("***") == 2


def test_doctor_masks_the_key_in_a_local_path(probes, monkeypatch, capsys):
    monkeypatch.setenv("ORION_LLM_PATH", "models/sk-secret")
    monkeypatch.setenv("ORION_LLM_API_KEY", "sk-secret")
    assert cli.main(["doctor"]) == 1
    out = capsys.readouterr().out
    assert "sk-secret" not in out and "models/***" in out


@pytest.mark.parametrize("url, cleartext", [("http://api.example.com/v1", True),
                                            ("https://api.example.com/v1", False)])
def test_doctor_warns_about_a_cleartext_remote_endpoint(probes, monkeypatch, capsys, url, cleartext):
    monkeypatch.setenv("ORION_LLM_PROVIDER", "openai")
    monkeypatch.setenv("ORION_LLM_BASE_URL", url)
    monkeypatch.setenv("ORION_LLM_MODEL", "big")
    cli.main(["doctor"])
    remote = next(line for line in capsys.readouterr().out.splitlines() if " remote " in line)
    assert remote.startswith("warn") and ("cleartext" in remote) is cleartext


def test_doctor_shows_the_resolved_absolute_model_path(probes, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ORION_LLM_PATH", "rel/model")
    cli.main(["doctor"])
    assert str(tmp_path.resolve() / "rel" / "model") in capsys.readouterr().out
