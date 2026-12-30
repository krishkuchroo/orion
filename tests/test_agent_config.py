"""Model configuration (orion/agent/config.py) and `orion doctor` (orion/doctor.py)."""
from __future__ import annotations

import pytest

from orion import cli, doctor
from orion.agent import config


@pytest.fixture(autouse=True)
def _clean_cwd(tmp_path, monkeypatch):
    """No orion.toml from the checkout and no ORION_LLM_* from the shell leaks into a test."""
    monkeypatch.chdir(tmp_path)
    for name in ("PROVIDER", "PATH", "BASE_URL", "MODEL", "API_KEY", "CONTEXT"):
        monkeypatch.delenv(f"ORION_LLM_{name}", raising=False)


def cfg(base_url, provider="openai"):
    return config.ModelConfig(provider=provider, path=None, base_url=base_url, model="m",
                              api_key=None, context_cap=8000)


def test_defaults():
    c = config.load_config(env={})
    assert (c.provider, c.path, c.base_url, c.model, c.api_key, c.context_cap) == (
        "local", "models/orion-lm-base", None, None, None, 8000)


def test_environment_supplies_every_value():
    c = config.load_config(env={
        "ORION_LLM_PROVIDER": "openai", "ORION_LLM_PATH": "/m", "ORION_LLM_BASE_URL": "http://localhost:1/v1",
        "ORION_LLM_MODEL": "qwen", "ORION_LLM_API_KEY": "sk-secret\n", "ORION_LLM_CONTEXT": "4000"})
    assert (c.provider, c.path, c.base_url, c.model, c.api_key, c.context_cap) == (
        "openai", "/m", "http://localhost:1/v1", "qwen", "sk-secret", 4000)


def test_config_file_is_read_from_cwd_and_environment_wins(tmp_path):
    (tmp_path / "orion.toml").write_text(
        '[llm]\nprovider = "openai"\nbase_url = "http://localhost:2/v1"\nmodel = "from-file"\ncontext = 1234\n')
    c = config.load_config(env={"ORION_LLM_MODEL": "from-env"})
    assert (c.provider, c.base_url, c.model, c.context_cap) == ("openai", "http://localhost:2/v1", "from-env", 1234)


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
    (tmp_path / "orion.toml").write_text(body)
    with pytest.raises(ValueError) as e:
        config.load_config(env={})
    assert "sk-secret" not in str(e.value)


def test_an_explicit_file_that_is_missing_is_an_error(tmp_path):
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
    (tmp_path / "models" / "orion-lm-base").mkdir(parents=True)
    monkeypatch.setattr(doctor, "_has_module", lambda name: True)
    assert cli.main(["doctor"]) == 0
    got = _lines(capsys.readouterr().out)
    assert got == {"python": "ok", "docker": "ok", "neo4j": "ok", "joern": "ok", "model": "ok", "remote": "ok"}


def test_doctor_missing_local_model_fails(probes, capsys):
    assert cli.main(["doctor"]) == 1
    out = capsys.readouterr().out
    assert _lines(out)["model"] == "fail" and "orion model pull" in out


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
    (tmp_path / "orion.toml").write_text('[llm]\napi_key = "sk-secret"\n')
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
