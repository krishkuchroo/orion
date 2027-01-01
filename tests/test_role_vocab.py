"""Role vocabulary and guard packs: the wider, add-only hint set beside the profiles."""
import pytest

from orion.graph import profiles


def test_role_vocab_is_wider_than_the_profile(tmp_path):
    v = profiles.role_vocab(profiles.EXPRESS, tmp_path)
    assert {"code_exec", "nosql", "sql", "path", "ssrf", "deserialize"} <= set(v.sink_hints)
    own = profiles.EXPRESS.sink_hints["code_exec"]
    assert v.sink_hints["code_exec"][:len(own)] == own       # the profile's hints first, then the command calls
    assert {"system", "subprocess.run", "os.popen"} <= set(v.sink_hints["code_exec"])
    assert v.sink_hints["nosql"] == profiles.EXPRESS.sink_hints["nosql"]           # elsewhere the profile wins
    assert {"readFile", "File", "send_file"} <= set(v.sink_hints["path"])          # LM hints, then the role's own
    assert profiles.LM_SINK_HINTS["path"] == v.sink_hints["path"][:len(profiles.LM_SINK_HINTS["path"])]
    assert "encodeURIComponent" in v.sanitizer_hints
    assert v.packs == ()


def test_wide_sql_hints_reach_every_stack(tmp_path):
    sql = profiles.role_vocab(profiles.EXPRESS, tmp_path).sink_hints["sql"]
    assert "prepareStatement" in sql
    assert set(profiles.GENERIC.sink_hints["sql"]) <= set(profiles.SQL_SINK_HINTS)


def test_express_and_generic_both_get_the_wide_hints(tmp_path):
    for profile in (profiles.EXPRESS, profiles.GENERIC):
        sql = profiles.role_vocab(profile, tmp_path).sink_hints["sql"]
        assert set(profiles.SQL_SINK_HINTS) <= set(sql)
        assert "prepareStatement" in sql


def test_a_profiles_own_sql_comes_first_without_duplicates(tmp_path):
    own = profiles.Profile(name="own", sink_hints={"sql": ("runSql", "query")})
    assert profiles.role_vocab(own, tmp_path).sink_hints["sql"] == (
        "runSql", "query", *(h for h in profiles.SQL_SINK_HINTS if h != "query"))


def test_peer_dependency_counts_for_express(tmp_path):
    (tmp_path / "package.json").write_text('{"peerDependencies": {"express": "4"}}')
    assert [p.name for p in profiles.detect_packs(tmp_path)] == ["express"]


def test_unstattable_marker_does_not_raise(tmp_path, monkeypatch):
    def denied(self):
        raise PermissionError(13, "denied")

    monkeypatch.setattr(profiles.Path, "is_file", denied)
    assert profiles.detect_packs(tmp_path) == ()


def test_profiles_themselves_are_untouched(tmp_path):
    assert set(profiles.EXPRESS.sink_hints) == {"code_exec", "nosql", "redirect", "render", "log"}
    assert profiles.select_profile(tmp_path).name == "generic"


def test_packs_follow_repo_markers(tmp_path):
    assert profiles.detect_packs(tmp_path) == ()
    (tmp_path / "package.json").write_text('{"dependencies": {"express": "4"}}')
    assert [p.name for p in profiles.detect_packs(tmp_path)] == ["express"]
    assert profiles.detect_packs(tmp_path)[0].kind == "middleware"
    assert [p.name for p in profiles.role_vocab(profiles.EXPRESS, tmp_path).packs] == ["express"]


@pytest.mark.parametrize("marker, text, name, kind", [
    ("requirements.txt", "Flask[async]>=2.0\n", "flask", "decorator"),
    ("requirements-dev.txt", "django==4.2  # web\n", "django", "decorator"),
    ("pom.xml", "<groupId>org.springframework.boot</groupId>", "spring", "annotation"),
    ("pyproject.toml", 'dependencies = ["flask>=2"]\n', "flask", "decorator"),
    ("setup.py", "setup(install_requires=['Django>=4'])\n", "django", "decorator"),
    ("build.gradle", "implementation 'org.springframework.boot:spring-boot-starter'\n",
     "spring", "annotation"),
])
def test_pack_per_marker(tmp_path, marker, text, name, kind):
    (tmp_path / marker).write_text(text)
    assert [(p.name, p.kind) for p in profiles.detect_packs(tmp_path)] == [(name, kind)]


def test_packs_come_in_a_fixed_order(tmp_path):
    (tmp_path / "pom.xml").write_text("<artifactId>spring-web</artifactId>")
    (tmp_path / "requirements.txt").write_text("django\nflask\n")
    (tmp_path / "package.json").write_text('{"devDependencies": {"express": "4"}}')
    assert [p.name for p in profiles.detect_packs(tmp_path)] == ["express", "flask", "django", "spring"]


@pytest.mark.parametrize("text", ["{not json", "[1, 2]", '"express"', '{"dependencies": ["express"]}'])
def test_malformed_markers_do_not_raise(tmp_path, text):
    (tmp_path / "package.json").write_text(text)
    (tmp_path / "requirements.txt").write_bytes(b"\xff\xfe\x00")
    (tmp_path / "pom.xml").mkdir()
    assert profiles.detect_packs(tmp_path) == ()
