"""Source code domain: contract shape, the fixed organisation, and the example adapter's validation (read-only)."""

import codecs
import json
import os
import re

import pytest

from providers import DOMAINS
from providers.source_code import contract
from providers.source_code import example as ex

# Vendor names that must never appear in the contract's tool surface (rot13 so this file stays free of them too).
BANNED = [codecs.decode(w, "rot13") for w in ("tvguho", "tvgyno", "ovgohpxrg", "qrcraqnobg", "ergbby", "tlrja")]
HOST = "https://code.example.test"


def run(name, args, client="env"):
    c = ex.client_from_env(os.environ) if client == "env" else client
    return ex.run_tool(c, name, args)


def test_registry_read_only():
    d = DOMAINS["source_code"]
    assert d.providers["example"] == ("providers.source_code.example", None)
    assert d.env_prefix == contract.PREFIX == "SOURCE_CODE" and d.tool_prefix == contract.TOOL_PREFIX == "code_"
    assert contract.WRITE_TOOLS == [] and contract.LIST_TOOLS == []


def test_names_parameters_and_read_only():
    params = {t["name"]: set(t["input_schema"]["properties"]) for t in ex.TOOLS}
    patch = {"path_filter", "include_patches", "max_patch_chars"}
    assert params == {
        "code_get_pull_request": {"repo", "number"} | patch,
        "code_list_pull_requests": {"repo", "state", "limit"},
        "code_compare": {"repo", "base", "head"} | patch,
        "code_get_commit": {"repo", "ref"} | patch,
        "code_list_commits": {"repo", "ref", "path", "author", "since_days", "limit"},
        "code_get_file": {"repo", "path", "ref", "start_line", "end_line"},
        "code_list_files": {"repo", "ref", "path_prefix", "contains", "limit"},
        "code_search": {"query", "repo", "limit"},
        "code_get_repo": {"repo"},
    }
    for t in ex.TOOLS:
        assert "Read-only" in t["description"], t["name"]


def test_no_vendor_names_in_the_tool_surface():
    blob = json.dumps(contract.TOOLS + ex.TOOLS).lower()
    assert not [w for w in BANNED if re.search(r"\b" + re.escape(w) + r"\b", blob)]


def test_search_primer():
    assert contract.PRIMER_SLOT in contract.tool("code_search")["description"]
    a = next(t for t in ex.TOOLS if t["name"] == "code_search")["description"]
    assert contract.PRIMER_SLOT not in a and a.endswith(ex.SEARCH_PRIMER)
    with pytest.raises(KeyError):
        contract.with_primer(contract.TOOLS, "nope", "P")


def test_client_needs_origin_org_and_credentials():
    base = {"SOURCE_CODE_BASE_URL": "https://code-api.example.test", "SOURCE_CODE_API_TOKEN": "tok-123456"}
    assert ex.client_from_env(base) is None  # no organisation
    assert ex.client_from_env({**base, "SOURCE_CODE_ORG": "bad org/x"}) is None
    assert ex.client_from_env({"SOURCE_CODE_ORG": "acme", "SOURCE_CODE_API_TOKEN": "tok-123456"}) is None
    assert ex.client_from_env({**base, "SOURCE_CODE_ORG": "acme", "SOURCE_CODE_API_TOKEN": "",
                               "SOURCE_CODE_CLIENT_ID": "123"}) is None  # an app id needs its key
    c = ex.client_from_env({**base, "SOURCE_CODE_ORG": "acme"})
    assert c is not None and c.org == "acme" and "tok-123456" not in repr(c)


@pytest.mark.parametrize("repo,expected", [
    ("web-app", "acme/web-app"), ("acme/web-app", "acme/web-app"), ("ACME/web-app", "acme/web-app"),
    (f"{HOST}/acme/web-app", "acme/web-app"), (f"<{HOST}/acme/web-app/>", "acme/web-app"),
])
def test_repo_names_and_links_resolve_to_the_org(repo, expected):
    r = run("code_get_repo", {"repo": repo})
    assert r["status"] == "not_implemented" and r["validated"] == {"repo": expected}


@pytest.mark.parametrize("repo,status", [
    ("other-org/web-app", "refused"), (f"{HOST}/other-org/web-app", "refused"),
    ("https://elsewhere.example.test/acme/web-app", "refused"), ("", "invalid_input"),
    ("acme/../secrets", "refused"), ("acme/..", "invalid_input"), ("..", "invalid_input"),
    (f"{HOST}/acme/..", "invalid_input"), ("acme/web app", "invalid_input"), (f"{HOST}/acme", "invalid_input"),
])
def test_other_owners_and_bad_names_are_refused(repo, status):
    assert run("code_get_repo", {"repo": repo})["status"] == status


def test_links_fill_number_ref_and_path():
    r = run("code_get_pull_request", {"repo": f"{HOST}/acme/web-app/pull/42/files"})
    assert r["validated"]["number"] == 42 and r["validated"]["repo"] == "acme/web-app"
    r = run("code_get_pull_request", {"repo": f"{HOST}/acme/web-app/-/merge_requests/7"})
    assert r["validated"]["number"] == 7
    assert run("code_get_pull_request", {"repo": "web-app"})["status"] == "invalid_input"
    r = run("code_get_commit", {"repo": f"{HOST}/acme/web-app/commit/abc1234def"})
    assert r["validated"]["ref"] == "abc1234def"
    r = run("code_get_file", {"repo": f"{HOST}/acme/web-app/blob/main/app/models/user.rb"})
    assert r["validated"]["ref"] == "main" and r["validated"]["path"] == "app/models/user.rb"


@pytest.mark.parametrize("ref", ["../main", "-main", "/main", "main/", "a..b", "x.lock", "a@{1}", "a b"])
def test_bad_refs_refused(ref):
    assert run("code_compare", {"repo": "web-app", "base": ref, "head": "main"})["status"] == "invalid_input"


@pytest.mark.parametrize("path", ["../etc/passwd", "app/../../x", "a//b", "a\x00b"])
def test_bad_paths_refused(path):
    assert run("code_get_file", {"repo": "web-app", "path": path})["status"] == "invalid_input"


def test_line_range_and_caps():
    assert run("code_get_file", {"repo": "web-app", "path": "a.rb", "start_line": 20, "end_line": 10})["status"] \
        == "invalid_input"
    v = run("code_list_commits", {"repo": "web-app", "limit": 10**6, "since_days": 0})["validated"]
    assert v["limit"] == contract.MAX_COMMITS and v["since_days"] == 1
    v = run("code_get_pull_request", {"repo": "web-app", "number": 1, "max_patch_chars": 10**9,
                                      "path_filter": "Gemfile.lock, app/"})["validated"]
    assert v["max_patch_chars"] == contract.MAX_PATCH_CHARS and v["path_filter"] == ["gemfile.lock", "app/"]
    assert run("code_list_pull_requests", {"repo": "web-app", "state": "merged"})["status"] == "invalid_input"


def test_search_strips_owner_qualifiers():
    v = run("code_search", {"query": "org:other-org repo:other/x user:me rails-html-sanitizer filename:Gemfile.lock"})
    assert v["validated"]["query"] == "rails-html-sanitizer filename:Gemfile.lock"
    assert run("code_search", {"query": "org:other-org"})["status"] == "invalid_input"
    assert run("code_search", {"query": "x" * (contract.MAX_QUERY_CHARS + 1)})["status"] == "invalid_input"
    assert run("code_search", {"query": "eval(", "repo": "other-org/x"})["status"] == "refused"


def test_unconfigured_and_garbage_never_raise():
    assert run("code_get_repo", {"repo": "web-app"}, client=None)["status"] == "error"
    garbage = [None, "x", 1, [], {}, {"repo": None}, {"repo": ["a"]}, {"repo": "web-app", "number": "x"},
               {"repo": "web-app", "start_line": True}, {"query": {"a": 1}}, {"repo": "\x00" * 200}]
    for name in list(ex.TOOL_NAMES) + ["nope", None]:
        for args in garbage:
            for c in ("env", None):
                r = run(name, args, client=c)
                assert isinstance(r, dict) and isinstance(r.get("status"), str), (name, args)
                json.dumps(r)
