"""Cloud security: EXAMPLE read adapter (skeleton).

Implements the read interface from ``providers/__init__.py`` against ``contract.TOOLS``. Generic input validation is
real (enums, caps, id and CVE shapes, console links, the "needs at least one filter" rules, IP addresses) so the
contract tests exercise it; every vendor call is a stub returning ``status: not_implemented``. Copy this file to
``<your_product>.py``, replace each ``# TODO: call your vendor API``, register it in ``providers/__init__.py`` and make
the contract tests pass.

Settings read here: ``CLOUD_SECURITY_BASE_URL``, ``CLOUD_SECURITY_CONSOLE_URL`` (links, and console links accepted as
ids) and credentials ``CLOUD_SECURITY_CLIENT_ID`` + ``CLOUD_SECURITY_CLIENT_SECRET`` or ``CLOUD_SECURITY_API_TOKEN``.

Dependencies: ``org`` and the standard library. Target: Python 3.12.
"""

from __future__ import annotations

import ipaddress
import logging
import math
import re
from typing import Any, Callable, Mapping
from urllib.parse import parse_qs, urlsplit

import org
from providers.cloud_security import contract

log = logging.getLogger(__name__)

TOOLS = contract.TOOLS
TOOL_NAMES = contract.TOOL_NAMES

NOT_IMPLEMENTED_NEXT_STEP = "Say this lookup isn't implemented in this deployment; never invent results."
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


class ToolError(Exception):
    """Raised by input checks; ``result`` is the dict returned to the model."""

    def __init__(self, message: str, *, status: str = "error", next_step: str = "", **extra: Any):
        super().__init__(message)
        self.result = {"status": status, "message": message, **extra}
        if next_step:
            self.result["next_step"] = next_step


def invalid(message: str) -> ToolError:
    return ToolError(message, status="invalid_input", error_kind="INPUT",
                     next_step="Nothing was sent. Fix the input as described and call the tool again.")


def not_implemented(name: str, **echo: Any) -> dict:
    return {"status": "not_implemented", "tool": name,
            "message": f"{name} is not implemented by the example cloud security adapter.",
            "next_step": NOT_IMPLEMENTED_NEXT_STEP, **({"validated": echo} if echo else {})}


# --- client ----------------------------------------------------------------------------------------------------------

class ExampleClient:
    """Holds the API origin, console origin and credentials. A real adapter adds its HTTP client, its token cache and
    its read-only operation allowlist here."""

    def __init__(self, base_url: str, console_url: str, credentials: dict[str, str]):
        self.base_url = base_url
        self.console_url = console_url or base_url
        self.__credentials = dict(credentials)

    def __repr__(self) -> str:
        return f"{type(self).__name__}(base={self.base_url!r}, credentials=<redacted>)"

    __str__ = __repr__

    def _secrets_for_scrub(self) -> list[str]:
        return [v for v in self.__credentials.values() if v]

    # TODO: call your vendor API. Implement ONE `_send(operation, variables)` that accepts only this module's own named
    # read operations (fixed query texts or a GET-only path allowlist) with only their own parameter names, refuses
    # anything else BEFORE any network I/O (and refuses any operation text that isn't a single read), never follows
    # redirects, ignores proxy env, counts requests and time against contract.MAX_REQUESTS_PER_CALL /
    # contract.CALL_BUDGET_S per tool call, and retries a short 429 once.


def credentials_from_env(env: Mapping[str, str], prefix: str) -> dict[str, str] | None:
    """The configured credential set for a domain prefix, or None. A client id needs a secret or a private key."""
    get = lambda k: str(env.get(f"{prefix}_{k}", "") or "").strip()  # noqa: E731
    if get("CLIENT_ID") and (get("CLIENT_SECRET") or get("PRIVATE_KEY_B64")):
        return {"client_id": get("CLIENT_ID"), "client_secret": get("CLIENT_SECRET"),
                "key_id": get("KEY_ID"), "private_key_b64": get("PRIVATE_KEY_B64")}
    if get("API_TOKEN"):
        return {"api_token": get("API_TOKEN")}
    return None


def client_from_env(env: Mapping[str, str]) -> ExampleClient | None:
    """A client when CLOUD_SECURITY_BASE_URL and credentials are set, else None. Never raises."""
    try:
        base = org.base_url(f"{contract.PREFIX}_BASE_URL", env=env)
        console = org.base_url(f"{contract.PREFIX}_CONSOLE_URL", env=env)
    except ValueError:
        log.warning("%s_BASE_URL / %s_CONSOLE_URL is not a bare https origin", contract.PREFIX, contract.PREFIX)
        return None
    creds = credentials_from_env(env, contract.PREFIX)
    return ExampleClient(base, console, creds) if base and creds else None


# --- input checks ----------------------------------------------------------------------------------------------------

def text(args: dict, key: str, *, cap: int = contract.MAX_TEXT) -> str:
    """An optional free-text filter: "" when absent; refused when not a string, too long or with control chars."""
    v = args.get(key)
    if v is None or v == "":
        return ""
    if not isinstance(v, str):
        raise invalid(f"`{key}` must be text.")
    v = v.strip()
    if len(v) > cap or _CONTROL.search(v):
        raise invalid(f"`{key}` must be at most {cap} characters with no control characters.")
    return v


def flag(args: dict, key: str) -> bool | None:
    v = args.get(key)
    if v is None:
        return None
    if isinstance(v, bool):
        return v
    if isinstance(v, str) and v.strip().lower() in ("true", "false"):
        return v.strip().lower() == "true"
    raise invalid(f"`{key}` must be true or false.")


def integer(args: dict, key: str, default: int, lo: int, hi: int) -> int:
    v = args.get(key)
    if v is None or v == "":
        return default
    if isinstance(v, bool):
        raise invalid(f"`{key}` must be a number.")
    try:
        n = float(v)
    except (TypeError, ValueError):
        raise invalid(f"`{key}` must be a number (got {str(v)[:40]!r}).") from None
    if math.isnan(n) or math.isinf(n):
        raise invalid(f"`{key}` must be a finite number.")
    return int(max(lo, min(hi, n)))


def choices(args: dict, key: str, allowed: tuple[str, ...], *, allow_any: bool = False) -> list[str]:
    """A list of enum values (a single string is accepted), upper-cased; refused when any value is unknown."""
    v = args.get(key)
    if v is None or v == "" or v == []:
        return []
    items = v if isinstance(v, list) else [v]
    if len(items) > len(allowed) + 1 or not all(isinstance(i, str) for i in items):
        raise invalid(f"`{key}` must be a list of: {', '.join(allowed)}.")
    out = [i.strip().upper().replace(" ", "_") for i in items if i.strip()]
    if allow_any and [o.lower() for o in out] == ["any"]:
        return ["any"]
    bad = [o for o in out if o not in allowed]
    if bad:
        raise invalid(f"`{key}` has unknown value(s) {bad[:3]}; use {', '.join(allowed)}"
                      + (" or ['any']." if allow_any else "."))
    return list(dict.fromkeys(out))


def ip(args: dict, key: str) -> str:
    v = text(args, key, cap=64)
    if not v:
        return ""
    try:
        return str(ipaddress.ip_address(v))
    except ValueError:
        raise invalid(f"`{key}` must be one IP address (got {v[:40]!r}).") from None


def platform_id(c: ExampleClient | None, raw: Any, key: str) -> str:
    """An id, or the id in a console link on CLOUD_SECURITY_CONSOLE_URL (an `id` parameter, else the last path
    segment)."""
    if not isinstance(raw, str) or not raw.strip():
        raise invalid(f"`{key}` is required: the id or its console link.")
    s = raw.strip().strip("<>`\"'")
    if s.lower().startswith("https://"):
        parts = urlsplit(s)
        console = urlsplit(c.console_url).hostname if c is not None else None
        if console is None or (parts.hostname or "").lower() != console.lower():
            raise invalid(f"`{key}` link must be on this deployment's console; pass the id instead.")
        segments = [seg for seg in parts.path.split("/") if seg]
        candidates = parse_qs(parts.query).get("id", []) + segments[-1:]
        s = next((x for x in candidates if contract.ID_SHAPE.fullmatch(x)), "")
    if not contract.ID_SHAPE.fullmatch(s):
        raise invalid(f"`{key}` must be an id as the platform returns it, or its console link.")
    return s


def validate_search_issues(args: dict) -> dict:
    sort = (text(args, "sort", cap=20) or "newest").lower()
    if sort not in contract.ISSUE_SORTS:
        raise invalid(f"`sort` must be one of {', '.join(contract.ISSUE_SORTS)}.")
    return {"severity": choices(args, "severity", contract.SEVERITIES),
            "status": choices(args, "status", contract.ISSUE_STATUSES, allow_any=True)
            or list(contract.DEFAULT_ISSUE_STATUSES),
            "type": choices(args, "type", contract.ISSUE_TYPES),
            "search": text(args, "search"), "resource": text(args, "resource"),
            "cloud_account": text(args, "cloud_account", cap=128),
            "created_within_days": integer(args, "created_within_days", 0, 0, contract.MAX_CREATED_WITHIN_DAYS),
            "sort": sort,
            "limit": integer(args, "limit", contract.DEFAULT_ISSUES, 1, contract.MAX_ISSUES)}


def validate_search_vulnerabilities(args: dict) -> dict:
    cve = text(args, "cve", cap=40).upper()
    if cve and not contract.CVE_SHAPE.fullmatch(cve):
        raise invalid("`cve` must be one CVE id (CVE-2024-3094) or GHSA id.")
    v = {"cve": cve, "asset": text(args, "asset"), "package": text(args, "package", cap=128),
         "severity": choices(args, "severity", contract.SEVERITIES[:4]),
         "status": choices(args, "status", contract.VULN_STATUSES, allow_any=True) or ["OPEN"],
         "has_exploit": flag(args, "has_exploit"), "known_exploited": flag(args, "known_exploited"),
         "internet_exposed": flag(args, "internet_exposed"), "has_fix": flag(args, "has_fix"),
         "limit": integer(args, "limit", contract.DEFAULT_VULN_ASSETS, 1, contract.MAX_VULN_ASSETS)}
    if not (v["cve"] or v["asset"] or v["package"] or v["has_exploit"] or v["known_exploited"]):
        raise invalid("Give at least one of `cve`, `asset`, `package`, `has_exploit: true` or "
                      "`known_exploited: true`.")
    return v


def validate_find_resources(args: dict) -> dict:
    types = [t.strip().upper() for t in text(args, "type", cap=400).split(",") if t.strip()]
    bad = [t for t in types if t not in contract.RESOURCE_TYPES]
    if bad:
        raise invalid(f"`type` has unknown value(s) {bad[:3]}; use {', '.join(contract.RESOURCE_TYPES)}.")
    v = {"query": text(args, "query"), "type": types, "cloud_account_id": text(args, "cloud_account_id", cap=128),
         "tag_key": text(args, "tag_key", cap=128), "tag_value": text(args, "tag_value"),
         "include_deleted": bool(flag(args, "include_deleted")),
         "limit": integer(args, "limit", contract.DEFAULT_RESOURCES, 1, contract.MAX_RESOURCES)}
    if v["tag_value"] and not v["tag_key"]:
        raise invalid("`tag_value` needs `tag_key`.")
    if not (v["query"] or v["tag_key"] or v["cloud_account_id"]):
        raise invalid("Give `query`, a tag (`tag_key`), or `cloud_account_id`.")
    return v


def validate_search_detections(c: ExampleClient | None, args: dict) -> dict:
    issue = args.get("issue_id")
    return {"since_hours": integer(args, "since_hours", contract.DEFAULT_DETECTION_HOURS, 1,
                                   contract.MAX_DETECTION_HOURS),
            "severity": choices(args, "severity", contract.SEVERITIES), "search": text(args, "search"),
            "resource": text(args, "resource"), "actor_ip": ip(args, "actor_ip"), "rule": text(args, "rule"),
            "issue_id": platform_id(c, issue, "issue_id") if issue not in (None, "") else "",
            "limit": integer(args, "limit", contract.DEFAULT_DETECTIONS, 1, contract.MAX_DETECTIONS)}


def validate_search_events(args: dict) -> dict:
    v = {"since_hours": integer(args, "since_hours", contract.DEFAULT_EVENT_HOURS, 1, contract.MAX_EVENT_HOURS),
         "actor": text(args, "actor"), "actor_ip": ip(args, "actor_ip"), "resource": text(args, "resource"),
         "event_name": text(args, "event_name", cap=128), "origin": choices(args, "origin", contract.EVENT_ORIGINS),
         "limit": integer(args, "limit", contract.DEFAULT_EVENTS, 1, contract.MAX_EVENTS)}
    if not (v["actor"] or v["actor_ip"] or v["resource"] or v["event_name"]):
        raise invalid("Give at least one of `actor`, `actor_ip`, `resource` or `event_name`.")
    return v


# --- tools (stubs) ---------------------------------------------------------------------------------------------------

def _search_issues(c: ExampleClient, args: dict) -> dict:
    v = validate_search_issues(args)
    # TODO: call your vendor API: issues matching the filters, the total and counts by severity, `limit` rows mapped
    # to the contract's neutral fields (map the product's issue kinds onto contract.ISSUE_TYPES).
    return not_implemented("cloud_search_issues", **v)


def _get_issue(c: ExampleClient, args: dict) -> dict:
    iid = platform_id(c, args.get("issue_id"), "issue_id")
    # TODO: call your vendor API: one issue; unknown id -> not_found. For threat detections add the main detection and
    # up to contract.MAX_ISSUE_DETECTIONS detections. Redact secret-looking tag values.
    return not_implemented("cloud_get_issue", issue_id=iid)


def _search_vulnerabilities(c: ExampleClient, args: dict) -> dict:
    v = validate_search_vulnerabilities(args)
    # TODO: call your vendor API: read up to contract.MAX_VULN_FINDINGS findings (pages within the request budget),
    # group them by asset and by CVE, say `partial` when the budget ran out first.
    return not_implemented("cloud_search_vulnerabilities", **v)


def _find_resources(c: ExampleClient, args: dict) -> dict:
    v = validate_find_resources(args)
    # TODO: call your vendor API: the inventory text search / tag / account filters, `limit` rows.
    return not_implemented("cloud_find_resources", **v)


def _get_resource(c: ExampleClient, args: dict) -> dict:
    rid = platform_id(c, args.get("resource_id"), "resource_id")
    # TODO: call your vendor API: one resource with its properties (secret-looking values redacted) and its top
    # contract.MAX_RESOURCE_ISSUES open issues by severity; unknown id -> not_found.
    return not_implemented("cloud_get_resource", resource_id=rid)


def _list_accounts(c: ExampleClient, args: dict) -> dict:
    search = text(args, "search")
    # TODO: call your vendor API: the connected cloud accounts, filtered by `search` (contains) when given.
    return not_implemented("cloud_list_accounts", search=search)


def _search_detections(c: ExampleClient, args: dict) -> dict:
    v = validate_search_detections(c, args)
    # TODO: call your vendor API: detections in [now - since_hours, now] (server clock), newest first.
    return not_implemented("cloud_search_detections", **v)


def _search_events(c: ExampleClient, args: dict) -> dict:
    v = validate_search_events(args)
    # TODO: call your vendor API: audit-trail events in [now - since_hours, now] (server clock), newest first, plus
    # counts by event name, source IP and actor over everything read.
    return not_implemented("cloud_search_events", **v)


def _advisory_matches(c: ExampleClient, args: dict) -> dict:
    aid = platform_id(c, args.get("advisory_id"), "advisory_id")
    rows = integer(args, "rows", contract.DEFAULT_ADVISORY_ROWS, 1, contract.MAX_ADVISORY_ROWS)
    # TODO: call your vendor API: read the advisory's own match queries (never its prose), run each one as the platform
    # stored it (the model supplies no filter), and summarise: per-type counts and scan times, then per query its
    # total, window, top values and the newest `rows` rows (command lines masked) or matched entities.
    return not_implemented("cloud_get_advisory_matches", advisory_id=aid, rows=rows)


_DISPATCH: dict[str, Callable[[ExampleClient, dict], dict]] = {
    "cloud_search_issues": _search_issues,
    "cloud_get_issue": _get_issue,
    "cloud_search_vulnerabilities": _search_vulnerabilities,
    "cloud_find_resources": _find_resources,
    "cloud_get_resource": _get_resource,
    "cloud_list_accounts": _list_accounts,
    "cloud_search_detections": _search_detections,
    "cloud_search_events": _search_events,
    "cloud_get_advisory_matches": _advisory_matches,
}
assert frozenset(_DISPATCH) == TOOL_NAMES


def run_tool(client: ExampleClient | None, name: str, args: Any, **ctx: Any) -> dict:
    """Run one tool. Never raises; always returns a JSON-serialisable dict with `status`."""
    fn = _DISPATCH.get(name) if isinstance(name, str) else None
    try:
        if fn is None:
            result = {"status": "error", "error_kind": "UNKNOWN_TOOL",
                      "message": f"Unknown tool {str(name)[:80]!r}. Available: {', '.join(_DISPATCH)}."}
        elif not isinstance(args, dict):
            result = invalid("Tool input must be a JSON object.").result
        else:
            result = fn(client, args)
            if client is None:
                result = {"status": "error", "message": "Cloud security is not configured on this host.",
                          "next_step": "Say the cloud security lookup is unavailable; never invent results."}
    except ToolError as e:
        result = e.result
    except Exception as e:  # noqa: BLE001 - run_tool must never raise
        log.warning("cloud_security tool %s failed internally: %s", name, type(e).__name__)
        result = {"status": "error", "error_kind": "UNKNOWN", "message": f"Internal tool error ({type(e).__name__}).",
                  "next_step": "Say the lookup failed; a failure is not 'nothing found'."}
    return result
