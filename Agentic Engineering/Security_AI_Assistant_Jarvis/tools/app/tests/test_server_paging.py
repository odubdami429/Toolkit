"""server.py: page_security_oncall. Who may page (signed requester), one page per thread, the hourly cap, the off
switch, what the paging adapter receives (server context, never model text), and the audit line."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import time

import pytest

import server

WRITER, READER, BOT = "U00000000A1", "U00000000C1", "U00000000B1"
EMAIL = "pat.writer@acme.example"
THREAD = "agent:main:slack:group:T00000000:C0ALERTS1:1767225600.123456"
SUMMARY, REASON = "Suspected account takeover, active session", 'Requested in Slack: "page on-call, this is live"'


def signed(actor=WRITER, email=EMAIL, session=THREAD, tool="page_security_oncall"):
    call_id, ts = os.urandom(6).hex(), int(time.time())
    msg = "|".join([tool, actor, session, call_id, str(ts), email, hashlib.sha256(b"").hexdigest()]).encode()
    return {"actor": actor, "actor_email": email, "alert_post": "", "session_key": session, "tool_call_id": call_id,
            "ts": ts, "sig": hmac.new(server.HMAC_KEY, msg, hashlib.sha256).hexdigest()}


def page(auth, summary=SUMMARY, reason=REASON, severity="critical", details=""):
    return json.loads(server.anyio.run(server.page_security_oncall, summary, reason, severity, details, auth))


@pytest.fixture
def paging(monkeypatch):
    monkeypatch.setattr(server, "_pages", {})
    monkeypatch.setattr(server, "PAGING_ENABLED", True)
    monkeypatch.setattr(server, "SLACK_WORKSPACE_URL", "https://acme.slack.example.test")
    sent = []

    def fake_run_tool(client, name, args, **ctx):
        sent.append((name, dict(args), ctx))
        return {"status": "ok", "dedup_key": server.paging_contract.dedup_key(ctx["session_key"]),
                "severity": args.get("severity")}

    monkeypatch.setattr(server.ADAPTERS["paging"].read, "run_tool", fake_run_tool)
    return monkeypatch, sent


def test_registered_with_the_contract_description():
    tools = {t.name: t for t in server.anyio.run(server.mcp.list_tools)}
    t = tools["page_security_oncall"]
    assert t.description == server.paging_contract.TOOLS[0]["description"]
    assert set(t.input_schema["properties"]) - {"jarvis_auth"} == {"summary", "reason", "severity", "details"}


def test_writer_pages_with_server_context(paging, caplog):
    _, sent = paging
    with caplog.at_level(logging.INFO, logger="jarvis_tools"):
        out = page(signed(), details="host HOST-1")
    assert out["status"] == "ok" and out["dedup_key"] == "jarvis-C0ALERTS1-1767225600.123456"
    (name, args, ctx), = sent
    assert name == "page_security_oncall"
    assert args == {"summary": SUMMARY, "reason": REASON, "severity": "critical", "details": "host HOST-1"}
    assert ctx == {"requester": f"{EMAIL} ({WRITER})", "session_key": THREAD,
                   "thread_link": "https://acme.slack.example.test/archives/C0ALERTS1/p1767225600123456"}
    line = next(json.loads(r.getMessage()) for r in caplog.records if '"page_call"' in r.getMessage())
    assert line["actor"] == WRITER and line["status"] == "ok" and line["summary"] == SUMMARY


@pytest.mark.parametrize("actor,email", [(READER, "r@acme.example"), (BOT, ""), ("U00000000Z9", "z@acme.example")])
def test_only_writers_can_page(paging, actor, email):
    _, sent = paging
    out = page(signed(actor=actor, email=email))
    assert out["status"] == "refused" and "authorized writers" in out["message"] and sent == []
    assert server._pages == {}


def test_unsigned_or_forged_calls_page_nothing(paging):
    _, sent = paging
    assert page(None)["status"] == "refused"
    forged = signed()
    forged["actor_email"] = "ceo@acme.example"
    assert page(forged)["reason"] == "bad jarvis_auth signature"
    assert page(signed(tool="ask_edr_specialist"))["reason"] == "bad jarvis_auth signature"
    assert sent == []


def test_one_page_per_thread(paging):
    _, sent = paging
    assert page(signed())["status"] == "ok"
    again = page(signed())
    assert again["status"] == "already_paged" and again["dedup_key"] == "jarvis-C0ALERTS1-1767225600.123456"
    assert "UTC" in again["paged_at"] and len(sent) == 1


def test_hourly_cap_across_threads(paging):
    _, sent = paging
    for i in range(server.MAX_PAGES_PER_HOUR):
        assert page(signed(session=f"agent:main:slack:group:T00000000:C0ALERTS1:176722560{i}.000001"))["status"] == "ok"
    out = page(signed(session="agent:main:slack:group:T00000000:C0ALERTS1:1767225699.000001"))
    assert out["status"] == "rate_limited" and len(sent) == server.MAX_PAGES_PER_HOUR


def test_old_pages_leave_the_window(paging):
    page(signed())
    server._pages[THREAD] = (time.time() - server.PAGE_THREAD_WINDOW_S - 1, "old")
    assert page(signed())["status"] == "ok"


@pytest.mark.parametrize("result", [{"status": "error", "http_status": 400, "message": "bad"},
                                    {"status": "not_implemented"}, {"status": "invalid_input"}, None, "junk"])
def test_a_failed_page_frees_the_thread(paging, result):
    mp, _ = paging
    mp.setattr(server.ADAPTERS["paging"].read, "run_tool", lambda *a, **k: result)
    out = page(signed())
    assert out["status"] != "ok" and THREAD not in server._pages
    if not isinstance(result, dict):
        assert out["outcome_unknown"] is True


def test_adapter_that_raises_is_contained(paging):
    mp, _ = paging

    def boom(*a, **k):
        raise RuntimeError("boom")

    mp.setattr(server.ADAPTERS["paging"].read, "run_tool", boom)
    out = page(signed())
    assert out["status"] == "error" and out["outcome_unknown"] is True and THREAD not in server._pages


def test_off_switch_and_unconfigured(paging):
    mp, sent = paging
    mp.setattr(server, "PAGING_ENABLED", False)
    assert page(signed())["status"] == "disabled"
    mp.setattr(server, "PAGING_ENABLED", True)
    mp.setitem(server.CLIENTS, "paging", None)
    assert page(signed())["status"] == "unavailable"
    assert sent == [] and server._pages == {}


def test_through_the_example_adapter(monkeypatch):
    monkeypatch.setattr(server, "_pages", {})
    monkeypatch.setattr(server, "PAGING_ENABLED", True)
    out = page(signed())
    assert out["status"] == "not_implemented" and "Nothing was paged" in out["message"]
    assert out["validated"]["custom_details"]["requested_by"] == f"{EMAIL} ({WRITER})"
    assert THREAD not in server._pages
