"""SIEM domain: contract shape and the example adapter's validation (read-only domain)."""

import codecs
import json
import os
import re
from datetime import datetime, timezone

import pytest

from providers import DOMAINS
from providers.siem import contract
from providers.siem import example as ex

# Vendor names that must never appear in the contract or the example (rot13 so this file stays free of them too).
BANNED = [codecs.decode(w, "rot13") for w in (
    "qngnqbt", "fcyhax", "fhzbybtvp", "fragvary", "puebavpyr", "rynfgvp", "ybtmvb", "arj eryvp", "uneirfg",
    "terraubhfr", "ergbby")]
NOW = datetime(2026, 12, 24, 12, 0, tzinfo=timezone.utc)


def client(**env):
    base = {"SIEM_BASE_URL": "https://siem-api.example.test", "SIEM_CLIENT_ID": "k", "SIEM_CLIENT_SECRET": "s",
            **env}
    c = ex.client_from_env(base)
    c.now = lambda: NOW
    return c


def run(name, args, c="default"):
    return ex.run_tool(client() if c == "default" else c, name, args)


def test_registry_read_only():
    d = DOMAINS["siem"]
    assert d.providers["example"] == ("providers.siem.example", None)
    assert d.env_prefix == contract.PREFIX == "SIEM" and d.tool_prefix == contract.TOOL_PREFIX == "siem_"
    assert contract.WRITE_TOOLS == [] and contract.LIST_TOOLS == []


def test_names_and_parameters():
    params = {t["name"]: set(t["input_schema"]["properties"]) for t in ex.TOOLS}
    assert params == {
        "siem_aggregate_logs": {"query", "from", "to", "indexes", "group_by", "aggregation", "measure", "interval",
                                "limit", "include_missing"},
        "siem_search_logs": {"query", "from", "to", "indexes", "fields", "sort", "limit"},
        "siem_search_audit": {"query", "from", "to", "include_system", "limit"},
        "siem_search_incidents": {"state", "severity", "customer_impacted", "title_contains", "created_within_days",
                                  "limit"},
        "siem_get_incident": {"incident"},
        "siem_list_indexes": set(),
    }
    for t in ex.TOOLS:
        assert "Read-only" in t["description"], t["name"]


def test_no_vendor_names():
    blob = (json.dumps(contract.TOOLS) + contract.__doc__ + ex.__doc__).lower()
    assert not [w for w in BANNED if re.search(r"\b" + re.escape(w) + r"\b", blob)]


def test_client_needs_origin_and_credentials():
    assert ex.client_from_env({}) is None
    assert ex.client_from_env({"SIEM_BASE_URL": "https://siem-api.example.test"}) is None
    assert ex.client_from_env({"SIEM_BASE_URL": "https://siem-api.example.test", "SIEM_CLIENT_ID": "id"}) is None
    assert ex.client_from_env({"SIEM_BASE_URL": "http://insecure.example.test", "SIEM_API_TOKEN": "t"}) is None
    c = ex.client_from_env({"SIEM_BASE_URL": "https://siem-api.example.test", "SIEM_API_TOKEN": "sekrit-value",
                            "SIEM_RETENTION_DAYS": "30"})
    assert c is not None and "sekrit-value" not in repr(c) and c.retention_days == 30
    assert ex.client_from_env({"SIEM_BASE_URL": "https://siem-api.example.test", "SIEM_API_TOKEN": "t",
                               "SIEM_RETENTION_DAYS": "lots"}).retention_days == contract.DEFAULT_RETENTION_DAYS


def test_unconfigured_is_an_error():
    r = ex.run_tool(None, "siem_list_indexes", {})
    assert r["status"] == "error" and "not configured" in r["message"]


def test_query_required():
    for args in ({}, {"query": ""}, {"query": "   "}, {"query": 5}, {"query": "a\x00b"},
                 {"query": "x" * (contract.MAX_QUERY_CHARS + 1)}):
        assert run("siem_search_logs", args)["status"] == "invalid_input", args
        assert run("siem_aggregate_logs", args)["status"] == "invalid_input", args


def test_window_resolved_on_the_server_clock():
    v = run("siem_search_logs", {"query": "*"})["validated"]
    assert (v["from"], v["to"]) == ("2026-12-23T12:00:00Z", "2026-12-24T12:00:00Z")
    v = run("siem_search_logs", {"query": "*", "from": "now-7d", "to": "now-1h"})["validated"]
    assert (v["from"], v["to"]) == ("2026-12-17T12:00:00Z", "2026-12-24T11:00:00Z")
    v = run("siem_search_logs", {"query": "*", "from": "2026-12-20T00:00:00Z", "to": "2030-01-01"})["validated"]
    assert v["from"] == "2026-12-20T00:00:00Z" and v["to"] == "2026-12-24T12:00:00Z"  # never in the future
    for bad in ({"from": "yesterday"}, {"from": "now+1d"}, {"from": "now-1h", "to": "now-2h"}):
        assert run("siem_search_logs", {"query": "*", **bad})["status"] == "invalid_input", bad


def test_window_clamped_to_retention():
    v = run("siem_search_logs", {"query": "*", "from": "now-365d"})["validated"]
    assert v["from"] == "2026-09-25T12:00:00Z" and v["notes"]
    r = run("siem_search_logs", {"query": "*", "from": "2026-01-01T00:00:00Z", "to": "2026-02-01T00:00:00Z"})
    assert r["status"] == "invalid_input" and r["error_kind"] == "RETENTION" and "archive" in r["message"]
    r = ex.run_tool(client(SIEM_RETENTION_DAYS="7"), "siem_search_logs", {"query": "*", "from": "now-30d"})
    assert r["validated"]["from"] == "2026-12-17T12:00:00Z"


def test_aggregate_rules():
    v = run("siem_aggregate_logs", {"query": "*", "group_by": ["@network.client.ip"]})["validated"]
    assert v["aggregation"] == "count" and v["limit"] == contract.DEFAULT_BUCKETS
    assert run("siem_aggregate_logs", {"query": "*", "group_by": ["a"], "limit": 999})["validated"]["limit"] == 100
    assert run("siem_aggregate_logs", {"query": "*", "group_by": ["a", "b"], "limit": 999})["validated"]["limit"] == 25
    assert run("siem_aggregate_logs", {"query": "*", "group_by": ["a", "b", "c"],
                                       "limit": 999})["validated"]["limit"] == 10
    v = run("siem_aggregate_logs", {"query": "*", "interval": "1h", "limit": 999})["validated"]
    assert v["interval"] == "1h" and v["limit"] == contract.MAX_SERIES_BUCKETS
    v = run("siem_aggregate_logs", {"query": "*", "aggregation": "cardinality", "measure": "@usr.id"})["validated"]
    assert v["measure"] == "@usr.id"
    for bad in ({"aggregation": "cardinality"}, {"aggregation": "median"}, {"aggregation": "mode", "measure": "x"},
                {"group_by": ["a", "b", "c", "d"]}, {"group_by": ["bad facet!"]}, {"interval": "1 hour"},
                {"interval": "1h", "group_by": ["a", "b"]}, {"measure": "x y", "aggregation": "sum"},
                {"indexes": ["Bad Index"]}, {"indexes": ["a"] * 11}):
        assert run("siem_aggregate_logs", {"query": "*", **bad})["status"] == "invalid_input", bad


def test_search_and_audit_defaults():
    v = run("siem_search_logs", {"query": "*", "fields": ["@http.method", "@http.method"], "sort": "OLDEST",
                                 "limit": 9999})["validated"]
    assert v["fields"] == ["@http.method"] and v["sort"] == "oldest" and v["limit"] == contract.MAX_EVENTS
    assert run("siem_search_logs", {"query": "*", "sort": "random"})["status"] == "invalid_input"
    assert run("siem_search_logs", {"query": "*", "fields": ["f"] * 21})["status"] == "invalid_input"
    v = run("siem_search_audit", {})["validated"]
    assert v["query"] == "*" and v["from"] == "2026-12-17T12:00:00Z" and v["include_system"] is False
    assert v["limit"] == contract.DEFAULT_AUDIT_EVENTS


def test_incidents():
    v = run("siem_search_incidents", {"state": ["Active"], "severity": "sev-1", "limit": 500})["validated"]
    assert v["state"] == ["active"] and v["severity"] == ["SEV-1"] and v["limit"] == contract.MAX_INCIDENTS
    assert run("siem_search_incidents", {"state": "any"})["validated"]["state"] == []
    for bad in ({"state": ["closed"]}, {"severity": ["P1"]}, {"customer_impacted": "maybe"}):
        assert run("siem_search_incidents", bad)["status"] == "invalid_input", bad
    for ref, want in (("123", "123"), ("IR-123", "123"), ("#45", "45"),
                      ("https://siem.example.test/incidents/77?tab=timeline", "77"),
                      ("0f0e0d0c-0b0a-4908-8706-050403020100", "0f0e0d0c-0b0a-4908-8706-050403020100")):
        assert run("siem_get_incident", {"incident": ref})["validated"]["incident"] == want, ref
    for bad in ({}, {"incident": "the big outage"}, {"incident": "IR-"}):
        assert run("siem_get_incident", bad)["status"] == "invalid_input", bad


@pytest.mark.parametrize("name", sorted(contract.TOOL_NAMES))
def test_stubs_say_not_implemented(name):
    args = {"query": "*", "incident": "1"}
    r = ex.run_tool(ex.client_from_env(os.environ), name, args)
    assert r["status"] == "not_implemented" and r["tool"] == name
