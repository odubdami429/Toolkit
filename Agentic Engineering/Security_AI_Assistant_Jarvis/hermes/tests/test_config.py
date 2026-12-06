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


def _constant(path: Path, name: str):
    """A module-level constant from a jarvis-tools source file, without importing it."""
    for node in ast.parse(path.read_text()).body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return ast.literal_eval(node.value)
    raise KeyError(name)


def test_specialists_can_run_in_parallel():
    # Hermes runs an MCP tool in parallel only if its server opts in and its timeout isn't above the batch deadline;
    # otherwise every specialist call is a sequential barrier.
    srv = CONFIG["mcp_servers"]["jarvis_tools"]
    assert srv["supports_parallel_tool_calls"] is True
    assert CONFIG["timeouts"]["tools"]["concurrent_batch"] >= srv["timeout"]


def test_tool_timeout_covers_the_longest_specialist_run():
    # jarvis-tools' longest specialist run (specialist.py MAX_WALL_CLOCK_S) must end before Hermes cuts the call off,
    # with a minute of margin for the final model turn and the SSE response.
    longest = _constant(TOOLS_APP / "specialist.py", "MAX_WALL_CLOCK_S")
    srv = CONFIG["mcp_servers"]["jarvis_tools"]
    assert srv["timeout"] >= longest + 60
    assert CONFIG["timeouts"]["tools"]["concurrent_batch"] == srv["timeout"]
    # A call signed at dispatch may wait behind others for most of the turn deadline before jarvis-tools sees it.
    assert _constant(TOOLS_APP / "server.py", "MAX_SKEW_S") >= srv["timeout"]


def test_every_jarvis_tools_tool_is_included():
    server = (TOOLS_APP / "server.py").read_text()
    registered = set(re.findall(r'^    "(ask_[a-z_]+)": \(', server, re.M))
    registered |= set(_constant(TOOLS_APP / "server.py", "DIRECT_CAPS")) | {"page_security_oncall"}
    assert set(CONFIG["mcp_servers"]["jarvis_tools"]["tools"]["include"]) == registered
