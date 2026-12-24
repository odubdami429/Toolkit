"""Cloud security domain: contract shape and the example adapter's validation (read-only domain)."""

import codecs
import json
import os
import re

import pytest

from providers import DOMAINS
from providers.cloud_security import contract
from providers.cloud_security import example as ex

# Vendor names that must never appear in the contract or the example (rot13 so this file stays free of them too).
BANNED = [codecs.decode(w, "rot13") for w in (
    "jvm", "jvm qrsraq", "pybhqgenvy", "thneqqhgl", "been", "cevfzn", "ynprjbex", "hcjvaq", "flfqvt", "netb",
    "fragvary", "pebjqfgevxr", "ergbby")]
CONSOLE = "https://console.cloud.example.test"


def run(name, args, client="env"):
    c = ex.client_from_env(os.environ) if client == "env" else client
    return ex.run_tool(c, name, args)


def test_registry_read_only():
    d = DOMAINS["cloud_security"]
    assert d.providers["example"] == ("providers.cloud_security.example", None)
    assert d.env_prefix == contract.PREFIX == "CLOUD_SECURITY" and d.tool_prefix == contract.TOOL_PREFIX == "cloud_"
    assert contract.WRITE_TOOLS == [] and contract.LIST_TOOLS == []


def test_names_and_parameters():
    params = {t["name"]: set(t["input_schema"]["properties"]) for t in ex.TOOLS}
    assert params == {
        "cloud_search_issues": {"severity", "status", "type", "search", "resource", "cloud_account",
                                "created_within_days", "sort", "limit"},
        "cloud_get_issue": {"issue_id"},
        "cloud_search_vulnerabilities": {"cve", "asset", "package", "severity", "status", "has_exploit",
                                         "known_exploited", "internet_exposed", "has_fix", "limit"},
        "cloud_find_resources": {"query", "type", "cloud_account_id", "tag_key", "tag_value", "include_deleted",
                                 "limit"},
        "cloud_get_resource": {"resource_id"},
        "cloud_list_accounts": {"search"},
        "cloud_search_detections": {"since_hours", "severity", "search", "resource", "actor_ip", "rule", "issue_id",
                                    "limit"},
        "cloud_search_events": {"since_hours", "actor", "actor_ip", "resource", "event_name", "origin", "limit"},
        "cloud_get_advisory_matches": {"advisory_id", "rows"},
    }
    for t in ex.TOOLS:
        assert "Read-only" in t["description"], t["name"]


def test_no_vendor_names():
    blob = (json.dumps(contract.TOOLS) + contract.__doc__ + ex.__doc__).lower()
    assert not [w for w in BANNED if re.search(r"\b" + re.escape(w) + r"\b", blob)]


def test_client_needs_origin_and_credentials():
    assert ex.client_from_env({}) is None
    assert ex.client_from_env({"CLOUD_SECURITY_BASE_URL": "https://cloud.example.test"}) is None
    assert ex.client_from_env({"CLOUD_SECURITY_BASE_URL": "https://cloud.example.test",
                               "CLOUD_SECURITY_CLIENT_ID": "id-only"}) is None
    c = ex.client_from_env({"CLOUD_SECURITY_BASE_URL": "https://cloud.example.test",
                            "CLOUD_SECURITY_CLIENT_ID": "cid", "CLOUD_SECURITY_CLIENT_SECRET": "sekrit-value"})
    assert c is not None and "sekrit-value" not in repr(c) and c.console_url == "https://cloud.example.test"


def test_unconfigured_is_an_error():
    r = run("cloud_list_accounts", {}, client=None)
    assert r["status"] == "error" and "not configured" in r["message"]


def test_issue_search_defaults_and_enums():
    v = run("cloud_search_issues", {})["validated"]
    assert v["status"] == ["OPEN", "IN_PROGRESS"] and v["sort"] == "newest" and v["limit"] == contract.DEFAULT_ISSUES
    v = run("cloud_search_issues", {"status": ["any"], "severity": "critical", "type": ["risk_path"],
                                    "limit": 999})["validated"]
    assert v["status"] == ["any"] and v["severity"] == ["CRITICAL"] and v["type"] == ["RISK_PATH"]
    assert v["limit"] == contract.MAX_ISSUES
    for bad in ({"severity": ["URGENT"]}, {"status": ["CLOSED"]}, {"type": ["TOXIC"]}, {"sort": "oldest"},
                {"search": "x" * 400}, {"limit": "many"}):
        assert run("cloud_search_issues", bad)["status"] == "invalid_input", bad


@pytest.mark.parametrize("raw,expected", [
    ("2f5c6a1e-0d4b-4c3e-9a1b-7e2f3a4b5c6d", "2f5c6a1e-0d4b-4c3e-9a1b-7e2f3a4b5c6d"),
    (f"{CONSOLE}/issues/2f5c6a1e-0d4b-4c3e-9a1b-7e2f3a4b5c6d", "2f5c6a1e-0d4b-4c3e-9a1b-7e2f3a4b5c6d"),
    (f"{CONSOLE}/issues?id=ISSUE-12345", "ISSUE-12345"),
    (f"{CONSOLE}/findings/view?id=f-98765&tab=detail", "f-98765"),
])
def test_issue_id_and_console_link(raw, expected):
    r = run("cloud_get_issue", {"issue_id": raw})
    assert r["status"] == "not_implemented" and r["validated"] == {"issue_id": expected}


@pytest.mark.parametrize("raw", [None, "", "a", "../etc/passwd", "https://elsewhere.example.test/issues/abc-123",
                                 "id with spaces", 12345])
def test_bad_ids_refused(raw):
    assert run("cloud_get_issue", {"issue_id": raw})["status"] == "invalid_input"
    assert run("cloud_get_resource", {"resource_id": raw})["status"] == "invalid_input"


def test_vulnerabilities_need_a_filter_and_a_real_cve():
    assert run("cloud_search_vulnerabilities", {})["status"] == "invalid_input"
    assert run("cloud_search_vulnerabilities", {"has_exploit": False})["status"] == "invalid_input"
    assert run("cloud_search_vulnerabilities", {"cve": "log4shell"})["status"] == "invalid_input"
    for ok in ({"cve": "cve-2021-44228"}, {"cve": "GHSA-jfh8-c2jp-5v3q"}, {"package": "openssl"},
               {"known_exploited": True}, {"asset": "web-01", "has_fix": "true"}):
        r = run("cloud_search_vulnerabilities", ok)
        assert r["status"] == "not_implemented", ok
    assert run("cloud_search_vulnerabilities", {"cve": "cve-2021-44228"})["validated"]["cve"] == "CVE-2021-44228"


def test_resources_need_a_filter_and_known_types():
    assert run("cloud_find_resources", {})["status"] == "invalid_input"
    assert run("cloud_find_resources", {"tag_value": "prod"})["status"] == "invalid_input"
    assert run("cloud_find_resources", {"query": "10.0.0.5", "type": "PLANET"})["status"] == "invalid_input"
    v = run("cloud_find_resources", {"query": "i-0abc", "type": "virtual_machine, bucket"})["validated"]
    assert v["type"] == ["VIRTUAL_MACHINE", "BUCKET"] and v["limit"] == contract.DEFAULT_RESOURCES


def test_events_need_a_filter_and_window_caps():
    assert run("cloud_search_events", {"since_hours": 24})["status"] == "invalid_input"
    v = run("cloud_search_events", {"actor": "pat@acme.example", "since_hours": 10**6})["validated"]
    assert v["since_hours"] == contract.MAX_EVENT_HOURS
    assert run("cloud_search_events", {"actor_ip": "not-an-ip"})["status"] == "invalid_input"
    assert run("cloud_search_events", {"actor_ip": " 203.0.113.9 "})["validated"]["actor_ip"] == "203.0.113.9"
    assert run("cloud_search_events", {"actor": "x", "origin": ["SATELLITE"]})["status"] == "invalid_input"
    v = run("cloud_search_detections", {"since_hours": 0, "issue_id": f"{CONSOLE}/issues/abc-12345"})["validated"]
    assert v["since_hours"] == 1 and v["issue_id"] == "abc-12345"


def test_run_tool_never_raises():
    garbage = [None, "x", 1, [], {}, {"limit": None}, {"severity": {"a": 1}}, {"cve": ["a"]}, {"actor_ip": True},
               {"issue_id": {"x": 1}}, {"query": "\x00" * 50}]
    for name in list(ex.TOOL_NAMES) + ["nope", None]:
        for args in garbage:
            for c in ("env", None):
                r = run(name, args, client=c)
                assert isinstance(r, dict) and isinstance(r.get("status"), str), (name, args)
                json.dumps(r)


def test_advisory_matches_takes_only_an_advisory():
    v = run("cloud_get_advisory_matches", {"advisory_id": "adv-2026-235", "rows": 999})["validated"]
    assert v == {"advisory_id": "adv-2026-235", "rows": contract.MAX_ADVISORY_ROWS}
    v = run("cloud_get_advisory_matches", {"advisory_id": f"{CONSOLE}/threat-center/adv-2026-235"})["validated"]
    assert v["advisory_id"] == "adv-2026-235" and v["rows"] == contract.DEFAULT_ADVISORY_ROWS
    for bad in ({}, {"advisory_id": ""}, {"advisory_id": "https://evil.example.test/adv-2026-235"},
                {"advisory_id": "a b"}):
        assert run("cloud_get_advisory_matches", bad)["status"] == "invalid_input", bad
    # The model can't hand the platform a query of its own.
    t = contract.tool("cloud_get_advisory_matches")
    assert set(t["input_schema"]["properties"]) == {"advisory_id", "rows"}
