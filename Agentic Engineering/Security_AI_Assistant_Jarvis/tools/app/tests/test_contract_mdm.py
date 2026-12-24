"""Device management domain: contract shape and the example adapter's validation (read-only domain)."""

import codecs
import json
import os
import re
from datetime import datetime, timezone

import pytest

from providers import DOMAINS
from providers.mdm import contract
from providers.mdm import example as ex

# Vendor names that must never appear in the contract or the example (rot13 so this file stays free of them too).
BANNED = [codecs.decode(w, "rot13") for w in (
    "wnzs", "xnaqwv", "vagha", "zbfly", "nveangpu", "jbexfcnpr bar", "fvzcyrzqz", "uvkntba", "terraubhfr",
    "argfxbcr", "bxgn")]
NOW = datetime(2026, 12, 24, 12, 0, tzinfo=timezone.utc)


def client():
    c = ex.client_from_env({"MDM_BASE_URL": "https://mdm.example.test", "MDM_CLIENT_ID": "id",
                            "MDM_CLIENT_SECRET": "secret"})
    c.now = lambda: NOW
    return c


def run(name, args):
    return ex.run_tool(client(), name, args)


def test_registry_read_only():
    d = DOMAINS["mdm"]
    assert d.providers["example"] == ("providers.mdm.example", None)
    assert d.env_prefix == contract.PREFIX == "MDM" and d.tool_prefix == contract.TOOL_PREFIX == "mdm_"
    assert contract.WRITE_TOOLS == [] and contract.LIST_TOOLS == []


def test_names_and_parameters():
    params = {t["name"]: set(t["input_schema"]["properties"]) for t in ex.TOOLS}
    assert params == {
        "mdm_find_devices": {"user", "serial", "name", "ip", "mac", "udid", "os_version", "not_seen_days", "limit"},
        "mdm_get_device": {"device_id", "serial", "sections", "attribute_name", "app_name"},
        "mdm_device_history": {"device_id", "serial", "kind", "since", "until", "name_contains", "status",
                               "include_routine", "limit"},
        "mdm_app_hosts": {"app_name", "version", "limit"},
        "mdm_search_objects": {"kind", "name_contains", "limit"},
        "mdm_get_policy": {"id", "name"},
        "mdm_get_profile": {"id", "name"},
        "mdm_get_group": {"id", "name", "limit"},
        "mdm_restricted_software": {"apps", "name_contains"},
    }
    for t in ex.TOOLS:
        assert "Read-only" in t["description"], t["name"]
    # Never offers a way to read escrowed secrets.
    blob = json.dumps(contract.TOOLS).lower()
    assert "never the key" in blob and "local admin passwords are not" in blob


def test_no_vendor_names():
    blob = (json.dumps(contract.TOOLS) + contract.__doc__ + ex.__doc__).lower()
    assert not [w for w in BANNED if re.search(r"\b" + re.escape(w) + r"\b", blob)]


def test_client_needs_origin_and_credentials():
    assert ex.client_from_env({}) is None
    assert ex.client_from_env({"MDM_BASE_URL": "https://mdm.example.test"}) is None
    assert ex.client_from_env({"MDM_BASE_URL": "https://mdm.example.test", "MDM_CLIENT_ID": "x"}) is None
    c = ex.client_from_env({"MDM_BASE_URL": "https://mdm.example.test", "MDM_API_TOKEN": "sekrit-value"})
    assert c is not None and "sekrit-value" not in repr(c) and c.console_url == "https://mdm.example.test"


def test_unconfigured_is_an_error():
    r = ex.run_tool(None, "mdm_find_devices", {"user": "pat"})
    assert r["status"] == "error" and "not configured" in r["message"]


def test_find_needs_a_criterion_and_shapes():
    assert run("mdm_find_devices", {})["status"] == "invalid_input"
    assert run("mdm_find_devices", {"limit": 5})["status"] == "invalid_input"
    v = run("mdm_find_devices", {"user": "pat.lee@acme.example", "ip": " 203.0.113.9 ", "limit": 999})["validated"]
    assert v["user"] == "pat.lee@acme.example" and v["ip"] == "203.0.113.9" and v["limit"] == contract.MAX_DEVICES
    assert run("mdm_find_devices", {"serial": "c02xk1abcd"})["validated"]["serial"] == "C02XK1ABCD"
    assert run("mdm_find_devices", {"os_version": "15.*"})["validated"]["os_version"] == "15.*"
    assert run("mdm_find_devices", {"mac": "a4:83:e7:01:02:03"})["validated"]["mac"] == "a4:83:e7:01:02:03"
    assert run("mdm_find_devices", {"not_seen_days": 30})["validated"]["not_seen_days"] == 30
    for bad in ({"ip": "not-an-ip"}, {"mac": "zz:zz"}, {"os_version": "latest"}, {"user": "pat; drop"},
                {"user": "pat\x00"}, {"name": "x" * 300}, {"udid": "abc"}):
        assert run("mdm_find_devices", bad)["status"] == "invalid_input", bad


def test_device_ref_exactly_one():
    assert run("mdm_get_device", {})["status"] == "invalid_input"
    assert run("mdm_get_device", {"device_id": "12", "serial": "C02XK1ABCD"})["status"] == "invalid_input"
    assert run("mdm_get_device", {"serial": "short"})["status"] == "invalid_input"
    v = run("mdm_get_device", {"device_id": "12"})["validated"]
    assert v["device_id"] == "12" and v["sections"] == list(contract.DEFAULT_SECTIONS)
    v = run("mdm_get_device", {"serial": "C02XK1ABCD", "sections": ["Local_Accounts", "applications"]})["validated"]
    assert v["sections"] == ["local_accounts", "applications"]
    assert run("mdm_get_device", {"device_id": "12", "sections": ["recovery_key"]})["status"] == "invalid_input"


def test_history_window_and_enums():
    v = run("mdm_device_history", {"device_id": "12"})["validated"]
    assert v["kind"] == "policy_logs" and v["status"] == "all" and v["since"] == "2026-11-24T12:00:00Z"
    v = run("mdm_device_history", {"device_id": "12", "kind": "commands", "since": "now-2d", "status": "failed",
                                   "limit": 9999})["validated"]
    assert v["since"] == "2026-12-22T12:00:00Z" and v["limit"] == contract.MAX_HISTORY_EVENTS
    v = run("mdm_device_history", {"device_id": "12", "since": "2020-01-01"})["validated"]
    assert v["since"] == "2025-12-24T12:00:00Z"  # clamped to MAX_HISTORY_DAYS
    for bad in ({"kind": "everything"}, {"status": "done"}, {"since": "now-1d", "until": "now-2d"},
                {"since": "last week"}):
        assert run("mdm_device_history", {"device_id": "12", **bad})["status"] == "invalid_input", bad


def test_objects_and_apps():
    assert run("mdm_app_hosts", {})["status"] == "invalid_input"
    assert run("mdm_app_hosts", {"app_name": "*"})["status"] == "invalid_input"
    assert run("mdm_app_hosts", {"app_name": "Editor*"})["validated"]["app_name"] == "Editor*"
    assert run("mdm_search_objects", {"kind": "script"})["status"] == "invalid_input"
    assert run("mdm_search_objects", {"kind": "Policy"})["validated"]["kind"] == "policy"
    for tool in ("mdm_get_policy", "mdm_get_profile", "mdm_get_group"):
        assert run(tool, {})["status"] == "invalid_input"
        assert run(tool, {"id": "4", "name": "Baseline"})["status"] == "invalid_input"
        assert run(tool, {"name": "Baseline (all devices)"})["validated"]["name"] == "Baseline (all devices)"
    assert run("mdm_get_group", {"id": "4", "limit": 9999})["validated"]["limit"] == contract.MAX_GROUP_MEMBERS


def test_restricted_software():
    v = run("mdm_restricted_software", {"apps": ["Example.app", "Example.app", "Other Browser"]})["validated"]
    assert v["apps"] == ["Example.app", "Other Browser"]
    assert run("mdm_restricted_software", {})["validated"]["apps"] == []
    assert run("mdm_restricted_software", {"apps": ["a"] * 31})["status"] == "invalid_input"
    assert run("mdm_restricted_software", {"apps": ["bad;name"]})["status"] == "invalid_input"


@pytest.mark.parametrize("name", sorted(contract.TOOL_NAMES))
def test_stubs_say_not_implemented(name):
    args = {"user": "pat", "device_id": "1", "app_name": "Example.app", "id": "1"}
    if name == "mdm_search_objects":
        args["kind"] = "policy"
    r = ex.run_tool(ex.client_from_env(os.environ), name, args)
    assert r["status"] == "not_implemented" and r["tool"] == name
