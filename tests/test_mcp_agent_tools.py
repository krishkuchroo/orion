"""The agent's ready-made tools over MCP: generated from the registry, and off unless asked for.

The Claude fleet starts this same server with `--permission-mode bypassPermissions`, where the allowlist does not
keep a tool away, so the server itself must not offer it the new ones.
"""
from __future__ import annotations

import asyncio
import inspect
import json
import os
import sys
from pathlib import Path

import pytest
from fastmcp import Client, FastMCP
from fastmcp.client.transports import StdioTransport

from orion import claude_cli, mcp_server
from orion.agent import tools

NAMES = tuple(n for n in tools.ALL if n not in ("run_cypher", "read_code"))
BASE = {"run_cypher", "exploit_search", "semantic_search", "get_schema"}
TYPES = {"string": str, "integer": int, "boolean": bool}
ROOT = Path(__file__).resolve().parent.parent


def _impl(name):
    return getattr(mcp_server, f"{name}_impl")


def _run(server, use):
    async def go():
        async with Client(server) as client:
            return await use(client)
    return asyncio.run(go())


def _listed(server) -> dict:
    return {t.name: t for t in _run(server, lambda c: c.list_tools())}


@pytest.fixture
def server():
    out = FastMCP("test")
    mcp_server.register_agent_tools(out)
    return out


@pytest.mark.parametrize("name", NAMES)
def test_impl_signature_is_the_registrys(name):
    params = tools.REGISTRY[name].params
    signature = inspect.signature(_impl(name))
    assert set(signature.parameters) == {*params, "scan_id", "repo_path"}
    for arg, p in params.items():
        got = signature.parameters[arg]
        assert got.default == p.get("default", inspect.Parameter.empty)
        want = TYPES[p["type"]]
        assert got.annotation.__origin__ == (want | None if p.get("default", "") is None else want)
    assert signature.parameters["scan_id"].default is inspect.Parameter.empty
    assert signature.parameters["repo_path"].default == ""
    assert _impl(name).__doc__ == tools.REGISTRY[name].description


def test_the_old_tools_keep_their_signatures():
    want = {"run_cypher_impl": "(query: 'str', scan_id: 'str') -> 'dict'", "get_schema_impl": "() -> 'dict'",
            "semantic_search_impl": "(query: 'str', scan_id: 'str', k: 'int' = 5) -> 'list[dict]'",
            "exploit_search_impl": "(query: 'str', k: 'int' = 5) -> 'list[dict]'"}
    for name, signature in want.items():
        fn = getattr(mcp_server, name)
        assert str(inspect.signature(fn)) == signature
        assert fn.__code__.co_name == name      # written out, not generated


@pytest.mark.parametrize("name", NAMES)
def test_impl_delegates(monkeypatch, name):
    seen = []
    monkeypatch.setattr(mcp_server, "_db", "the server's db")
    monkeypatch.setattr(tools, "call", lambda ctx, tool, args: seen.append((ctx, tool, args)) or {"rows": []})
    params = tools.REGISTRY[name].params
    needed = {a: "x" for a, p in params.items() if p["required"]}
    assert _impl(name)(**needed, scan_id="s1") == {"rows": []}
    assert _impl(name)(*needed.values(), "s1", repo_path="/r") == {"rows": []}
    (first, tool, args), (second, *_) = seen
    assert (first.db, first.scan_id, first.repo_path, second.repo_path) == ("the server's db", "s1", "", "/r")
    assert tool == name and args == {a: needed.get(a, p.get("default")) for a, p in params.items()}


def test_read_function_without_a_repo_is_a_clear_error(monkeypatch):
    class Db:
        def run_cypher(self, scan_id, query, limit=50, **_):
            row = ({"overlay": "complete", "repos": 1} if "OrionScan" in query else
                   {"full_name": "a.js::save", "file": "a.js", "line": 1, "line_end": 2})
            return {"rows": [row], "row_count": 1}
    monkeypatch.setattr(mcp_server, "_db", Db())
    assert "no repo path was given" in mcp_server.read_function_impl("save", "s1")["error"]


def test_registered_tools_match_the_registry(server, monkeypatch):
    listed = _listed(server)
    assert set(listed) == set(NAMES) and not set(NAMES) & BASE
    for name, tool in listed.items():
        params = tools.REGISTRY[name].params
        schema = tool.inputSchema
        assert tool.description == tools.REGISTRY[name].description
        assert set(schema["properties"]) == {*params, "scan_id", "repo_path"}
        assert set(schema["required"]) == {"scan_id", *(a for a, p in params.items() if p["required"])}
        for arg, p in params.items():
            assert schema["properties"][arg]["description"] == p["description"]
            assert schema["properties"][arg].get("enum") == p.get("enum")
    monkeypatch.setattr(mcp_server, "_db", object())
    monkeypatch.setattr(tools, "call", lambda ctx, tool, args: {"tool": tool, **args})
    out = _run(server, lambda c: c.call_tool("flows", {"scan_id": "s1", "limit": 3}))
    assert json.loads(out.content[0].text) == {
        "tool": "flows", "category": None, "sanitized": None, "guarded": "any", "limit": 3}


def _started(env: dict) -> set[str]:
    """The tools of the server as it is really started, over stdio."""
    base = {k: v for k, v in os.environ.items() if k != mcp_server.AGENT_TOOLS_ENV}
    return set(_listed(StdioTransport(sys.executable, ["-m", "orion.mcp_server"], env={**base, **env}, cwd=str(ROOT))))


def test_the_claude_fleet_gets_nothing_new():
    assert claude_cli._ALLOWED_BASE == ("mcp__orion__run_cypher", "mcp__orion__semantic_search")
    assert not {f"mcp__orion__{n}" for n in NAMES} & set(claude_cli._ALLOWED_BASE)
    # The fleet's own config must not switch them on either.
    config = json.loads((ROOT / ".mcp" / "orion.json").read_text())["mcpServers"]["orion"]
    assert mcp_server.AGENT_TOOLS_ENV not in config.get("env", {})
    assert _started({}) == BASE


def test_the_server_offers_them_when_asked():
    assert _started({mcp_server.AGENT_TOOLS_ENV: "1"}) == BASE | set(NAMES)
