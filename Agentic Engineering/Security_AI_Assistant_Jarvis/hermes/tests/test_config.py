"""Config invariants Hermes would otherwise drop silently, and their link to jarvis-tools' own limits."""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")
HERMES = Path(__file__).resolve().parents[1]
TOOLS_APP = HERMES.parent / "tools" / "app"
CONFIG = yaml.safe_load((HERMES / "config.yaml").read_text())
SERVERS = CONFIG["mcp_servers"]
GUARD = HERMES / "plugins" / "jarvis_guard" / "__init__.py"
PREFLIGHT = HERMES / "bin" / "jarvis-preflight"


def _constant(path: Path, name: str):
    """A module-level constant from a jarvis-tools source file, without importing it."""
    for node in ast.parse(path.read_text()).body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return ast.literal_eval(node.value)
    raise KeyError(name)


def _guard_servers() -> dict[str, set[str]]:
    """jarvis_guard's JARVIS_TOOLS_SERVERS, read from source (importing the plugin needs Hermes's gateway)."""
    for node in ast.walk(ast.parse(GUARD.read_text())):
        if isinstance(node, ast.AnnAssign) and getattr(node.target, "id", "") == "JARVIS_TOOLS_SERVERS":
            return {ast.literal_eval(k): {ast.literal_eval(e) for e in v.args[0].elts}
                    for k, v in zip(node.value.keys, node.value.values)}
    raise AssertionError("JARVIS_TOOLS_SERVERS not found in jarvis_guard")


def _preflight_servers() -> set[str]:
    m = re.search(r"^JT = (\{.*?\})$", PREFLIGHT.read_text(), re.S | re.M)
    assert m, "JT not found in jarvis-preflight"
    return ast.literal_eval(m.group(1))


def _registered_tools() -> set[str]:
    """Every MCP tool jarvis-tools registers: the specialist tools, the direct tools and the page."""
    server = (TOOLS_APP / "server.py").read_text()
    registered = set(re.findall(r'^    "(ask_[a-z_]+)": \(', server, re.M))
    return registered | set(_constant(TOOLS_APP / "server.py", "DIRECT_CAPS")) | {"page_security_oncall"}


def test_guard_preflight_and_config_list_the_same_servers_and_tools():
    # jarvis_guard signs a call only for a server and tool it lists; preflight refuses any other server. A server or
    # tool missing from either is a specialist Jarvis can see but can't call.
    config = {name: set(srv["tools"]["include"]) for name, srv in SERVERS.items()}
    assert config == _guard_servers()
    assert set(config) == _preflight_servers()


def test_every_jarvis_tools_tool_is_on_exactly_one_server():
    tools = [t for srv in SERVERS.values() for t in srv["tools"]["include"]]
    assert len(tools) == len(set(tools))
    assert set(tools) == _registered_tools()


def test_each_specialist_has_its_own_server():
    # Hermes holds one lock per MCP server for the whole of a call, across every Slack session: two specialists on one
    # server can't run at the same time, for anyone.
    for name, srv in SERVERS.items():
        asks = [t for t in srv["tools"]["include"] if t.startswith("ask_")]
        assert len(asks) <= 1, (name, asks)
        if name != "jarvis_tools":
            assert len(srv["tools"]["include"]) == 1 and asks, name


def test_slack_gets_every_jarvis_tools_server():
    assert {f"mcp-{name}" for name in SERVERS} <= set(CONFIG["platform_toolsets"]["slack"])


def test_every_server_has_the_same_connection_settings():
    first = {k: v for k, v in SERVERS["jarvis_tools"].items() if k != "tools"}
    for name, srv in SERVERS.items():
        assert {k: v for k, v in srv.items() if k != "tools"} == first, name
        assert srv["tools"]["resources"] is False and srv["tools"]["prompts"] is False, name
    assert first["url"] == "http://jarvis-tools:8080/mcp"
    assert first["sampling"] == {"enabled": False} and first["elicitation"] == {"enabled": False}


def test_specialists_can_run_in_parallel():
    # Hermes runs an MCP tool in parallel only if its server opts in and its timeout isn't above the batch deadline;
    # otherwise every specialist call is a sequential barrier.
    for name, srv in SERVERS.items():
        assert srv["supports_parallel_tool_calls"] is True, name
        assert CONFIG["timeouts"]["tools"]["concurrent_batch"] >= srv["timeout"], name


def test_tool_timeout_covers_the_longest_specialist_run():
    # jarvis-tools' longest specialist run (specialist.py MAX_WALL_CLOCK_S) must end before Hermes cuts the call off,
    # with a minute of margin for the final model turn and the SSE response.
    longest = _constant(TOOLS_APP / "specialist.py", "MAX_WALL_CLOCK_S")
    for name, srv in SERVERS.items():
        assert srv["timeout"] >= longest + 60, name
        assert CONFIG["timeouts"]["tools"]["concurrent_batch"] == srv["timeout"], name
        # A call signed at dispatch may wait behind another person's call to the same specialist for most of the turn
        # deadline before jarvis-tools sees it.
        assert _constant(TOOLS_APP / "server.py", "MAX_SKEW_S") >= srv["timeout"], name
