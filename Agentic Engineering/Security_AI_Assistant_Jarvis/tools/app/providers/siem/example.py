"""SIEM / log analytics: EXAMPLE read adapter (skeleton).

Implements the read interface from ``providers/__init__.py`` against ``contract.TOOLS``. Generic input validation is
real (the query, time windows resolved on the server clock and clamped to the retention horizon, index, facet and
interval shapes, aggregation rules, caps, incident references) so the contract tests exercise it; every vendor call is
a stub returning ``status: not_implemented``. Copy this file to ``<your_product>.py``, replace each ``# TODO: call
your vendor API``, register it in ``providers/__init__.py`` and make the contract tests pass.

Settings read here: ``SIEM_BASE_URL``, ``SIEM_CONSOLE_URL`` (explorer links), ``SIEM_RETENTION_DAYS`` (optional) and
credentials ``SIEM_API_TOKEN`` or ``SIEM_CLIENT_ID`` + ``SIEM_CLIENT_SECRET``.

Dependencies: ``org`` and the standard library. Target: Python 3.12.
"""

from __future__ import annotations

import logging
import math
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Mapping

import org
from providers.siem import contract

log = logging.getLogger(__name__)

TOOLS = contract.TOOLS
TOOL_NAMES = contract.TOOL_NAMES

NOT_IMPLEMENTED_NEXT_STEP = "Say this lookup isn't implemented in this deployment; never invent results."
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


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
            "message": f"{name} is not implemented by the example SIEM adapter.",
            "next_step": NOT_IMPLEMENTED_NEXT_STEP, **({"validated": echo} if echo else {})}


# --- client ----------------------------------------------------------------------------------------------------------

class ExampleClient:
    """Holds the API origin, console origin, retention and credentials. A real adapter adds its HTTP client, its
    request allowlist, its per-call budgets and its hourly request ceiling here."""

    def __init__(self, base_url: str, console_url: str, credentials: dict[str, str],
                 retention_days: int = contract.DEFAULT_RETENTION_DAYS):
        self.base_url = base_url
        self.console_url = console_url or base_url
        self.retention_days = retention_days
        self.__credentials = dict(credentials)
        self.now: Callable[[], datetime] = lambda: datetime.now(timezone.utc)

    def __repr__(self) -> str:
        return f"{type(self).__name__}(base={self.base_url!r}, credentials=<redacted>)"

    __str__ = __repr__

    def _secrets_for_scrub(self) -> list[str]:
        return [v for v in self.__credentials.values() if v]

    # TODO: call your vendor API. Implement ONE `_request(method, path, body_or_query)` that accepts only this
    # module's own reads (an exact method + path allowlist, each with its own fixed body or query keys), refuses
    # anything else BEFORE any network I/O, never follows redirects, ignores proxy env, counts requests and time
    # against contract.MAX_REQUESTS_PER_CALL / contract.CALL_BUDGET_S per tool call and contract.MAX_REQUESTS_PER_HOUR
    # per process, and retries a 429 with a short reset once. Redact secret-looking attribute values
    # (contract.SENSITIVE_KEY) in every result.


def credentials_from_env(env: Mapping[str, str], prefix: str) -> dict[str, str] | None:
    """The configured credential set for a domain prefix, or None. A client id needs a secret."""
    get = lambda k: str(env.get(f"{prefix}_{k}", "") or "").strip()  # noqa: E731
    if get("CLIENT_ID") and get("CLIENT_SECRET"):
        return {"client_id": get("CLIENT_ID"), "client_secret": get("CLIENT_SECRET")}
    if get("API_TOKEN"):
        return {"api_token": get("API_TOKEN")}
    return None


def client_from_env(env: Mapping[str, str]) -> ExampleClient | None:
    """A client when SIEM_BASE_URL and credentials are set, else None. Never raises."""
    try:
        base = org.base_url(f"{contract.PREFIX}_BASE_URL", env=env)
        console = org.base_url(f"{contract.PREFIX}_CONSOLE_URL", env=env)
    except ValueError:
        log.warning("%s_BASE_URL / %s_CONSOLE_URL is not a bare https origin", contract.PREFIX, contract.PREFIX)
        return None
    raw_days = str(env.get(f"{contract.PREFIX}_RETENTION_DAYS", "") or "").strip()
    days = int(raw_days) if raw_days.isdigit() and 1 <= int(raw_days) <= 3650 else contract.DEFAULT_RETENTION_DAYS
    creds = credentials_from_env(env, contract.PREFIX)
    return ExampleClient(base, console, creds, days) if base and creds else None


# --- input checks ----------------------------------------------------------------------------------------------------

def text(args: dict, key: str, *, cap: int = contract.MAX_TEXT, required: bool = False) -> str:
    """A free-text value: "" when absent; refused when not a string, too long or with control characters."""
    v = args.get(key)
    if v is None or v == "":
        if required:
            raise invalid(f"`{key}` is required.")
        return ""
    if not isinstance(v, str):
        raise invalid(f"`{key}` must be text.")
    v = v.strip()
    if len(v) > cap or _CONTROL.search(v):
        raise invalid(f"`{key}` must be at most {cap} characters with no control characters.")
    if required and not v:
        raise invalid(f"`{key}` is required.")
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


def names(args: dict, key: str, shape: re.Pattern, cap: int) -> list[str]:
    """A list of facet or index names (a single string is accepted), each checked against ``shape``."""
    v = args.get(key)
    if v is None or v == "" or v == []:
        return []
    items = v if isinstance(v, list) else [v]
    if len(items) > cap or not all(isinstance(i, str) for i in items):
        raise invalid(f"`{key}` must be a list of at most {cap} names.")
    out = [i.strip() for i in items if i.strip()]
    bad = [i for i in out if not shape.fullmatch(i)]
    if bad:
        raise invalid(f"`{key}` has invalid name(s) {[b[:40] for b in bad[:3]]}.")
    return list(dict.fromkeys(out))


def parse_time(raw: str, now: datetime, key: str) -> datetime:
    """``now``, ``now-<N><unit>`` or an ISO-8601 time (no offset = UTC), resolved on the server clock."""
    s = raw.strip()
    m = contract.RELATIVE_TIME.fullmatch(s.lower())
    if m:
        return now - timedelta(seconds=int(m.group(1) or 0) * _UNITS.get(m.group(2) or "s", 1))
    try:
        dt = datetime.fromisoformat(s[:-1] + "+00:00" if s.endswith(("Z", "z")) else s)
    except ValueError:
        raise invalid(f"`{key}` must be now, now-<N><s|m|h|d|w> or an ISO 8601 time (got {s[:40]!r}).") from None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def window(c: ExampleClient | None, args: dict, default_from: str) -> dict:
    """The resolved window, clamped to the retention horizon. A window wholly older than it is refused."""
    now = c.now() if c is not None else datetime.now(timezone.utc)
    start = parse_time(text(args, "from", cap=64) or default_from, now, "from")
    end = parse_time(text(args, "to", cap=64) or "now", now, "to")
    if end > now:
        end = now
    if start >= end:
        raise invalid("`from` must be before `to`.")
    horizon = now - timedelta(days=c.retention_days if c is not None else contract.DEFAULT_RETENTION_DAYS)
    notes = []
    if end <= horizon:
        raise ToolError("The whole window is older than the searchable retention; older logs are in the archive, "
                        "which this tool can't search.", status="invalid_input", error_kind="RETENTION",
                        next_step="Tell the analyst those logs are only in the archive.")
    if start < horizon:
        start = horizon
        notes.append("Window start clamped to the retention horizon.")
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    return {"from": start.strftime(fmt), "to": end.strftime(fmt), **({"notes": notes} if notes else {})}


def validate_aggregate(c: ExampleClient | None, args: dict) -> dict:
    group_by = names(args, "group_by", contract.FACET_SHAPE, contract.MAX_GROUP_BY)
    aggregation = (text(args, "aggregation", cap=20) or "count").lower()
    if aggregation not in contract.AGGREGATIONS:
        raise invalid(f"`aggregation` must be one of {', '.join(contract.AGGREGATIONS)}.")
    measure = text(args, "measure", cap=160)
    if aggregation != "count" and not measure:
        raise invalid(f"`measure` is required for aggregation {aggregation}.")
    if measure and not contract.FACET_SHAPE.fullmatch(measure):
        raise invalid("`measure` must be one facet name.")
    interval = text(args, "interval", cap=8).lower()
    if interval and not contract.INTERVAL_SHAPE.fullmatch(interval):
        raise invalid("`interval` must look like 5m, 1h or 1d.")
    if interval and len(group_by) > 1:
        raise invalid("With `interval`, `group_by` takes at most one facet.")
    if interval:
        limit = integer(args, "limit", contract.DEFAULT_SERIES_BUCKETS, 1, contract.MAX_SERIES_BUCKETS)
    else:
        limit = integer(args, "limit", contract.DEFAULT_BUCKETS, 1, contract.MAX_BUCKETS.get(len(group_by), 100))
    return {"query": text(args, "query", cap=contract.MAX_QUERY_CHARS, required=True),
            **window(c, args, contract.DEFAULT_WINDOW),
            "indexes": names(args, "indexes", contract.INDEX_SHAPE, contract.MAX_INDEXES), "group_by": group_by,
            "aggregation": aggregation, "measure": measure, "interval": interval, "limit": limit,
            "include_missing": bool(flag(args, "include_missing"))}


def validate_search(c: ExampleClient | None, args: dict) -> dict:
    sort = (text(args, "sort", cap=10) or "newest").lower()
    if sort not in contract.SORTS:
        raise invalid(f"`sort` must be one of {', '.join(contract.SORTS)}.")
    return {"query": text(args, "query", cap=contract.MAX_QUERY_CHARS, required=True),
            **window(c, args, contract.DEFAULT_WINDOW),
            "indexes": names(args, "indexes", contract.INDEX_SHAPE, contract.MAX_INDEXES),
            "fields": names(args, "fields", contract.FACET_SHAPE, contract.MAX_FIELDS), "sort": sort,
            "limit": integer(args, "limit", contract.DEFAULT_EVENTS, 1, contract.MAX_EVENTS)}


def validate_audit(c: ExampleClient | None, args: dict) -> dict:
    return {"query": text(args, "query", cap=contract.MAX_QUERY_CHARS) or "*",
            **window(c, args, contract.DEFAULT_AUDIT_WINDOW),
            "include_system": bool(flag(args, "include_system")),
            "limit": integer(args, "limit", contract.DEFAULT_AUDIT_EVENTS, 1, contract.MAX_AUDIT_EVENTS)}


def _enum_list(args: dict, key: str, allowed: tuple[str, ...], *, upper: bool, allow_any: bool = False) -> list[str]:
    v = args.get(key)
    if v is None or v == "" or v == []:
        return []
    items = v if isinstance(v, list) else [v]
    if len(items) > len(allowed) + 1 or not all(isinstance(i, str) for i in items):
        raise invalid(f"`{key}` must be a list of: {', '.join(allowed)}.")
    out = [(i.strip().upper() if upper else i.strip().lower()) for i in items if i.strip()]
    if allow_any and [o.lower() for o in out] == ["any"]:
        return []
    bad = [o for o in out if o not in allowed]
    if bad:
        raise invalid(f"`{key}` has unknown value(s) {bad[:3]}; use {', '.join(allowed)}.")
    return list(dict.fromkeys(out))


def validate_incidents(args: dict) -> dict:
    return {"state": _enum_list(args, "state", contract.INCIDENT_STATES, upper=False, allow_any=True),
            "severity": _enum_list(args, "severity", contract.INCIDENT_SEVERITIES, upper=True),
            "customer_impacted": flag(args, "customer_impacted"),
            "title_contains": text(args, "title_contains"),
            "created_within_days": integer(args, "created_within_days", 0, 0, contract.MAX_CREATED_WITHIN_DAYS),
            "limit": integer(args, "limit", contract.DEFAULT_INCIDENTS, 1, contract.MAX_INCIDENTS)}


def incident_ref(args: dict) -> str:
    raw = text(args, "incident", cap=500, required=True)
    m = contract.INCIDENT_REF.fullmatch(raw.strip("<>`\"'"))
    if not m:
        raise invalid("`incident` must be an incident number (123 or IR-123), its id, or its console link.")
    return m.group(1).lower()


# --- tools (stubs) ---------------------------------------------------------------------------------------------------

def _aggregate(c: ExampleClient, args: dict) -> dict:
    v = validate_aggregate(c, args)
    # TODO: call your vendor API: one server-side aggregation (count / distinct / statistic, grouped or as a
    # timeseries) over the window; return total or buckets or series, plus `console_url` for the same query.
    return not_implemented("siem_aggregate_logs", **v)


def _search(c: ExampleClient, args: dict) -> dict:
    v = validate_search(c, args)
    # TODO: call your vendor API: up to `limit` events, projected to `fields` when given (else flattened plus
    # attribute_names_seen), secret-looking values redacted, plus `console_url`.
    return not_implemented("siem_search_logs", **v)


def _audit(c: ExampleClient, args: dict) -> dict:
    v = validate_audit(c, args)
    # TODO: call your vendor API: the platform's audit trail over the window, system events dropped unless asked,
    # changed-setting names only (never old/new values), plus counts by user, action and asset.
    return not_implemented("siem_search_audit", **v)


def _incidents(c: ExampleClient, args: dict) -> dict:
    v = validate_incidents(args)
    # TODO: call your vendor API: incidents newest first; filters the platform can't express are applied here over
    # the newest contract.MAX_INCIDENT_SCAN incidents (say how many were read).
    return not_implemented("siem_search_incidents", **v)


def _incident(c: ExampleClient, args: dict) -> dict:
    ref = incident_ref(args)
    # TODO: call your vendor API: one incident and the last contract.MAX_TIMELINE timeline entries; unknown -> not_found.
    return not_implemented("siem_get_incident", incident=ref)


def _indexes(c: ExampleClient, args: dict) -> dict:
    # TODO: call your vendor API: the index list (cache it a few minutes).
    return not_implemented("siem_list_indexes")


_DISPATCH: dict[str, Callable[[ExampleClient, dict], dict]] = {
    "siem_aggregate_logs": _aggregate,
    "siem_search_logs": _search,
    "siem_search_audit": _audit,
    "siem_search_incidents": _incidents,
    "siem_get_incident": _incident,
    "siem_list_indexes": _indexes,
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
                result = {"status": "error", "message": "The SIEM is not configured on this host.",
                          "next_step": "Say the SIEM lookup is unavailable; never invent results."}
    except ToolError as e:
        result = e.result
    except Exception as e:  # noqa: BLE001 - run_tool must never raise
        log.warning("siem tool %s failed internally: %s", name, type(e).__name__)
        result = {"status": "error", "error_kind": "UNKNOWN", "message": f"Internal tool error ({type(e).__name__}).",
                  "next_step": "Say the lookup failed; a failure is not 'nothing found'."}
    return result
