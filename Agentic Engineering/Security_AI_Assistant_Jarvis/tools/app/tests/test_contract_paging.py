"""On-call paging domain: contract helpers (dedup key, thread link) and the example adapter's validation."""

import codecs
import json
import os
import re

import pytest

from providers import DOMAINS
from providers.paging import contract
from providers.paging import example as ex

BANNED = [codecs.decode(w, "rot13") for w in ("cntreqhgl", "bcftravr", "fcyhax ba-pnyy", "vapvqrag.vb", "ergbby")]
SESSION = "agent:main:slack:group:T00000000:C0ALERTS1:1767225600.123456"
REQ = "pat.writer@acme.example (U00000000A1)"
GOOD = {"summary": "Suspected account takeover, active session", "reason": 'Requested in Slack: "page on-call, live"'}


def page(args, **ctx):
    ctx.setdefault("requester", REQ)
    ctx.setdefault("session_key", SESSION)
    return ex.run_tool(ex.client_from_env(os.environ), "page_security_oncall", args, **ctx)


def test_registry_and_tool():
    d = DOMAINS["paging"]
    assert d.providers["example"] == ("providers.paging.example", None)
    assert d.env_prefix == contract.PREFIX == "PAGING" and d.tool_prefix == contract.TOOL_PREFIX == "page_"
    t = contract.tool("page_security_oncall")
    assert set(t["input_schema"]["properties"]) == {"summary", "reason", "severity", "details"}
    assert t["input_schema"]["required"] == ["summary", "reason"]
    assert not [w for w in BANNED if re.search(re.escape(w), (json.dumps(contract.TOOLS) + contract.__doc__).lower())]


def test_dedup_key_and_thread_link():
    assert contract.thread_ref(SESSION) == ("C0ALERTS1", "1767225600.123456")
    assert contract.dedup_key(SESSION) == "jarvis-C0ALERTS1-1767225600.123456"
    dm = "agent:main:slack:dm:T00000000:D0000001"
    assert contract.thread_ref(dm) == ("D0000001", "")
    assert re.fullmatch(r"jarvis-[0-9a-f]{24}", contract.dedup_key(dm))
    assert contract.dedup_key("nonsense") == contract.dedup_key("nonsense") != contract.dedup_key("other")
    ws = "https://acme.slack.example.test"
    assert contract.thread_link(SESSION, ws) == f"{ws}/archives/C0ALERTS1/p1767225600123456"
    assert contract.thread_link(dm, ws + "/") == f"{ws}/archives/D0000001"
    for bad in ("", "http://acme.slack.example.test", "https://x.test/path", "https://u:p@x.test", "not a url"):
        assert contract.thread_link(SESSION, bad) == ""
    assert contract.thread_link("agent:main:slack:group:T0:not-a-channel:1.2", ws) == ""


def test_client_from_env():
    assert ex.client_from_env({}) is None
    assert ex.client_from_env({"PAGING_BASE_URL": "https://events.example.test"}) is None
    assert ex.client_from_env({"PAGING_BASE_URL": "https://events.example.test", "PAGING_API_TOKEN": "short"}) is None
    key = "0123456789abcdef0123456789abcdef"
    c = ex.client_from_env({"PAGING_BASE_URL": "https://events.example.test", "PAGING_API_TOKEN": key})
    assert c is not None and key not in repr(c) and c.scrub(f"bad key {key}") == "bad key [integration key]"


def test_valid_page_reaches_the_stub_with_server_context():
    r = page({**GOOD, "severity": "Warning", "details": "  host HOST-1, user a@acme.example  ",
              "requested_by": "someone else"}, thread_link="https://acme.slack.example.test/archives/C0ALERTS1/p1")
    assert r["status"] == "not_implemented" and "Nothing was paged" in r["message"]
    v = r["validated"]
    assert v["summary"] == contract.STAMP + GOOD["summary"] and v["severity"] == "warning"
    assert v["dedup_key"] == contract.dedup_key(SESSION)
    assert v["custom_details"] == {"requested_by": REQ, "reason": GOOD["reason"],
                                   "slack_thread": "https://acme.slack.example.test/archives/C0ALERTS1/p1",
                                   "details": "host HOST-1, user a@acme.example"}
    assert page(GOOD)["validated"]["custom_details"]["slack_thread"] == "(not available)"


@pytest.mark.parametrize("args", [
    {}, {"summary": "short", "reason": GOOD["reason"]}, {"summary": GOOD["summary"], "reason": "too short"},
    {"summary": GOOD["summary"], "reason": "test test test test test test"},
    {"summary": GOOD["summary"], "reason": "N/A because it is urgent right now"},
    {**GOOD, "severity": "sev1"}, {**GOOD, "severity": 3}, {"summary": 12345678901, "reason": GOOD["reason"]},
])
def test_invalid_pages_send_nothing(args):
    assert page(args)["status"] == "invalid_input"


def test_refused_without_server_context():
    for ctx in ({"requester": ""}, {"session_key": ""}, {"requester": None}):
        assert page(GOOD, **ctx)["status"] == "refused"


def test_summary_is_one_capped_line():
    v = page({**GOOD, "summary": "Line one\n\nline   two " + "x" * 500})["validated"]
    assert "\n" not in v["summary"] and len(v["summary"]) <= contract.MAX_SUMMARY and v["summary"].endswith("…")


def test_unconfigured_unknown_and_garbage():
    assert ex.run_tool(None, "page_security_oncall", GOOD, requester=REQ, session_key=SESSION)["status"] == "error"
    assert page(GOOD) and ex.run_tool(ex.client_from_env(os.environ), "page_someone", GOOD)["status"] == "error"
    for args in (None, "x", 5, [], {"summary": None}, {"details": {"a": 1}}, {"severity": ["critical"]}):
        r = page(args)
        assert isinstance(r.get("status"), str) and r["status"] != "ok"
        json.dumps(r)


# --- on-call lookup ---------------------------------------------------------------------------------------------------

from datetime import datetime, timezone  # noqa: E402

NOW = datetime(2026, 12, 24, 12, 0, tzinfo=timezone.utc)
READ_ENV = {"PAGING_READ_URL": "https://api.paging.example.test", "PAGING_ONCALL_POLICY": "PSECPOL1",
            "PAGING_READ_TOKEN": "test-readonly-key-000000001"}


def reader():
    r = ex.oncall_reader_from_env(READ_ENV)
    r.now = lambda: NOW
    return r


def test_oncall_tool_is_a_direct_read():
    t = contract.ONCALL_TOOL
    assert t["name"] == "get_security_oncall" and set(t["input_schema"]["properties"]) == {"when"}
    assert "read-only" in t["description"] and not [w for w in BANNED if w in json.dumps(t).lower()]
    assert t["name"] not in contract.TOOL_NAMES  # not a page_ tool: the server registers it on its own


def test_oncall_reader_needs_all_three_settings():
    assert ex.oncall_reader_from_env({}) is None
    for k in READ_ENV:
        assert ex.oncall_reader_from_env({**READ_ENV, k: ""}) is None, k
    assert ex.oncall_reader_from_env({**READ_ENV, "PAGING_READ_URL": "http://x.example.test"}) is None
    assert ex.oncall_reader_from_env({**READ_ENV, "PAGING_ONCALL_POLICY": "bad policy"}) is None
    assert ex.oncall_reader_from_env({**READ_ENV, "PAGING_READ_TOKEN": "short"}) is None
    r = ex.oncall_reader_from_env(READ_ENV)
    assert r is not None and READ_ENV["PAGING_READ_TOKEN"] not in repr(r)


def test_parse_when():
    assert contract.parse_when("", NOW) == (NOW, "")
    assert contract.parse_when(None, NOW) == (NOW, "")
    assert contract.parse_when("2026-12-25", NOW)[0] == datetime(2026, 12, 25, tzinfo=timezone.utc)
    assert contract.parse_when("2026-12-25T09:00:00-05:00", NOW)[0] == datetime(2026, 12, 25, 14, tzinfo=timezone.utc)
    for bad in ("next friday", "2027-06-01", "2026-01-01T00:00:00Z"):
        dt, why = contract.parse_when(bad, NOW)
        assert dt is None and why, bad


def test_oncall_lookup_validates_then_stubs():
    r = ex.oncall_lookup(reader(), {"when": "2026-12-26T08:00:00Z"})
    assert r["status"] == "not_implemented" and r["validated"] == {"policy": "PSECPOL1",
                                                                   "as_of": "2026-12-26T08:00:00Z"}
    assert ex.oncall_lookup(reader(), {"when": "soon"})["status"] == "invalid_input"
    assert ex.oncall_lookup(reader(), "garbage")["status"] == "not_implemented"
    assert ex.oncall_lookup(None, {})["status"] == "error"
