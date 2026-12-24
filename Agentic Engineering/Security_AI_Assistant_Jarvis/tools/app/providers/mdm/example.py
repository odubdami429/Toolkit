"""Device management (MDM): EXAMPLE read adapter (skeleton).

Implements the read interface from ``providers/__init__.py`` against ``contract.TOOLS``. Generic input validation is
real (device ids and serials, MAC, UDID, IP and OS-version shapes, the "needs a criterion" and "id or name" rules,
section and kind enums, filter-value character sets, caps) so the contract tests exercise it; every vendor call is a
stub returning ``status: not_implemented``. Copy this file to ``<your_product>.py``, replace each ``# TODO: call your
vendor API``, register it in ``providers/__init__.py`` and make the contract tests pass.

Settings read here: ``MDM_BASE_URL``, ``MDM_CONSOLE_URL`` (links) and credentials ``MDM_CLIENT_ID`` +
``MDM_CLIENT_SECRET`` or ``MDM_API_TOKEN``.

Dependencies: ``org`` and the standard library. Target: Python 3.12.
"""

from __future__ import annotations

import ipaddress
import logging
import math
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Mapping

import org
from providers.mdm import contract

log = logging.getLogger(__name__)

TOOLS = contract.TOOLS
TOOL_NAMES = contract.TOOL_NAMES

NOT_IMPLEMENTED_NEXT_STEP = "Say this lookup isn't implemented in this deployment; never invent results."
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_RELATIVE = re.compile(r"now(?:\s*-\s*(\d{1,4})\s*([hdw]))?", re.ASCII)
_UNITS = {"h": 3600, "d": 86400, "w": 604800}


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


def not_implemented(tool_name: str, **echo: Any) -> dict:
    return {"status": "not_implemented", "tool": tool_name,
            "message": f"{tool_name} is not implemented by the example device management adapter.",
            "next_step": NOT_IMPLEMENTED_NEXT_STEP, **({"validated": echo} if echo else {})}


# --- client ----------------------------------------------------------------------------------------------------------

class ExampleClient:
    """Holds the API origin, console origin and credentials. A real adapter adds its HTTP client, its token cache and
    its GET-only path allowlist (with the secret-serving endpoints never on it) here."""

    def __init__(self, base_url: str, console_url: str, credentials: dict[str, str]):
        self.base_url = base_url
        self.console_url = console_url or base_url
        self.__credentials = dict(credentials)
        self.now: Callable[[], datetime] = lambda: datetime.now(timezone.utc)

    def __repr__(self) -> str:
        return f"{type(self).__name__}(base={self.base_url!r}, credentials=<redacted>)"

    __str__ = __repr__

    def _secrets_for_scrub(self) -> list[str]:
        return [v for v in self.__credentials.values() if v]

    # TODO: call your vendor API. Implement ONE `_get(path, query)` that accepts only this module's own reads (an
    # exact GET path allowlist with only its own query keys, plus the credential mint), refuses anything else BEFORE
    # any network I/O (recovery keys, lock PINs, local admin passwords and the all-sections detail are never on the
    # list), never follows redirects, ignores proxy env, counts requests and time against
    # contract.MAX_REQUESTS_PER_CALL / contract.CALL_BUDGET_S per tool call and contract.MAX_REQUESTS_PER_HOUR per
    # process, retries a 429 or 503 once, and caps response bytes. Mask secrets in free-text strings.


def credentials_from_env(env: Mapping[str, str], prefix: str) -> dict[str, str] | None:
    """The configured credential set for a domain prefix, or None. A client id needs a secret."""
    get = lambda k: str(env.get(f"{prefix}_{k}", "") or "").strip()  # noqa: E731
    if get("CLIENT_ID") and get("CLIENT_SECRET"):
        return {"client_id": get("CLIENT_ID"), "client_secret": get("CLIENT_SECRET")}
    if get("API_TOKEN"):
        return {"api_token": get("API_TOKEN")}
    return None


def client_from_env(env: Mapping[str, str]) -> ExampleClient | None:
    """A client when MDM_BASE_URL and credentials are set, else None. Never raises."""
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
    """An optional free-text value: "" when absent; refused when not a string, too long or with control chars."""
    v = args.get(key)
    if v is None or v == "":
        return ""
    if not isinstance(v, str):
        raise invalid(f"`{key}` must be text.")
    v = v.strip()
    if len(v) > cap or _CONTROL.search(v):
        raise invalid(f"`{key}` must be at most {cap} characters with no control characters.")
    return v


def filter_value(args: dict, key: str) -> str:
    """A value the adapter will put into an MDM filter: only FILTER_VALUE_SHAPE characters."""
    v = text(args, key)
    if v and not contract.FILTER_VALUE_SHAPE.fullmatch(v):
        raise invalid(f"`{key}` may contain only letters, digits, spaces and . _ @ + ' ( ) & , * -")
    return v


def shaped(args: dict, key: str, shape: re.Pattern, what: str) -> str:
    v = text(args, key, cap=100)
    if v and not shape.fullmatch(v):
        raise invalid(f"`{key}` must be {what} (got {v[:40]!r}).")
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


def enum(args: dict, key: str, allowed: tuple[str, ...], default: str) -> str:
    v = (text(args, key, cap=40) or default).lower()
    if v not in allowed:
        raise invalid(f"`{key}` must be one of {', '.join(allowed)}.")
    return v


def device_ref(args: dict) -> dict:
    """Exactly one of device_id or serial."""
    did = shaped(args, "device_id", contract.DEVICE_ID_SHAPE, "the MDM's device id")
    serial = shaped(args, "serial", contract.SERIAL_SHAPE, "a serial number (8-20 letters and digits)").upper()
    if bool(did) == bool(serial):
        raise invalid("Give exactly one of `device_id` or `serial`.")
    return {"device_id": did} if did else {"serial": serial}


def object_ref(args: dict) -> dict:
    """Exactly one of id or exact name."""
    oid = shaped(args, "id", contract.OBJECT_ID_SHAPE, "an id")
    name = filter_value(args, "name")
    if bool(oid) == bool(name):
        raise invalid("Give exactly one of `id` or `name`.")
    return {"id": oid} if oid else {"name": name}


def when(raw: str, now: datetime, key: str) -> datetime:
    s = raw.strip()
    m = _RELATIVE.fullmatch(s.lower())
    if m:
        return now - timedelta(seconds=int(m.group(1) or 0) * _UNITS.get(m.group(2) or "h", 3600))
    try:
        dt = datetime.fromisoformat(s[:-1] + "+00:00" if s.endswith(("Z", "z")) else s)
    except ValueError:
        raise invalid(f"`{key}` must be now, now-<N><h|d|w>, an ISO 8601 time or a date (got {s[:40]!r}).") from None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def validate_find(args: dict) -> dict:
    ip = text(args, "ip", cap=64)
    if ip:
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError:
            raise invalid(f"`ip` must be one IP address (got {ip[:40]!r}).") from None
    v = {"user": filter_value(args, "user"), "name": filter_value(args, "name"),
         "serial": shaped(args, "serial", re.compile(r"[A-Za-z0-9*]{3,20}"), "a serial number").upper(),
         "ip": ip, "mac": shaped(args, "mac", contract.MAC_SHAPE, "a MAC address"),
         "udid": shaped(args, "udid", contract.UDID_SHAPE, "a UDID"),
         "os_version": shaped(args, "os_version", contract.OS_VERSION_SHAPE, "an OS version such as 15.7.2 or 15.*"),
         "not_seen_days": integer(args, "not_seen_days", 0, 0, contract.MAX_NOT_SEEN_DAYS),
         "limit": integer(args, "limit", contract.DEFAULT_DEVICES, 1, contract.MAX_DEVICES)}
    if not any(v[k] for k in ("user", "name", "serial", "ip", "mac", "udid", "os_version", "not_seen_days")):
        raise invalid("Give at least one of `user`, `serial`, `name`, `ip`, `mac`, `udid`, `os_version` or "
                      "`not_seen_days`.")
    return v


def validate_get_device(args: dict) -> dict:
    raw = args.get("sections")
    items = raw if isinstance(raw, list) else ([raw] if raw not in (None, "") else [])
    if len(items) > len(contract.SECTIONS) or not all(isinstance(i, str) for i in items):
        raise invalid(f"`sections` must be a list of: {', '.join(contract.SECTIONS)}.")
    sections = [i.strip().lower() for i in items if i.strip()] or list(contract.DEFAULT_SECTIONS)
    bad = [s for s in sections if s not in contract.SECTIONS]
    if bad:
        raise invalid(f"`sections` has unknown value(s) {bad[:3]}; use {', '.join(contract.SECTIONS)}.")
    return {**device_ref(args), "sections": list(dict.fromkeys(sections)),
            "attribute_name": text(args, "attribute_name"), "app_name": text(args, "app_name")}


def validate_history(c: ExampleClient | None, args: dict) -> dict:
    now = c.now() if c is not None else datetime.now(timezone.utc)
    since = when(text(args, "since", cap=64) or f"now-{contract.DEFAULT_HISTORY_DAYS}d", now, "since")
    until = min(when(text(args, "until", cap=64) or "now", now, "until"), now)
    if since >= until:
        raise invalid("`since` must be before `until`.")
    since = max(since, now - timedelta(days=contract.MAX_HISTORY_DAYS))
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    return {**device_ref(args), "kind": enum(args, "kind", contract.HISTORY_KINDS, "policy_logs"),
            "since": since.strftime(fmt), "until": until.strftime(fmt), "name_contains": text(args, "name_contains"),
            "status": enum(args, "status", contract.HISTORY_STATUSES, "all"),
            "include_routine": bool(flag(args, "include_routine")),
            "limit": integer(args, "limit", contract.DEFAULT_HISTORY_EVENTS, 1, contract.MAX_HISTORY_EVENTS)}


def validate_app_hosts(args: dict) -> dict:
    name = filter_value(args, "app_name")
    if not name or name.strip("*. ") == "":
        raise invalid("`app_name` is required: the app's bundle name, e.g. Example.app.")
    return {"app_name": name, "version": shaped(args, "version", re.compile(r"[A-Za-z0-9._ ()+-]{1,64}"),
                                                "a version string"),
            "limit": integer(args, "limit", contract.DEFAULT_APP_HOSTS, 1, contract.MAX_APP_HOSTS)}


def validate_search_objects(args: dict) -> dict:
    kind = text(args, "kind", cap=20).lower()
    if kind not in contract.OBJECT_KINDS:
        raise invalid(f"`kind` is required: one of {', '.join(contract.OBJECT_KINDS)}.")
    return {"kind": kind, "name_contains": text(args, "name_contains"),
            "limit": integer(args, "limit", contract.DEFAULT_OBJECTS, 1, contract.MAX_OBJECTS)}


def validate_restricted(args: dict) -> dict:
    raw = args.get("apps")
    items = raw if isinstance(raw, list) else ([raw] if raw not in (None, "") else [])
    if len(items) > contract.MAX_RESTRICTED_APPS or not all(isinstance(i, str) for i in items):
        raise invalid(f"`apps` must be a list of at most {contract.MAX_RESTRICTED_APPS} app names.")
    apps = []
    for i in items:
        s = i.strip()
        if not s:
            continue
        if len(s) > contract.MAX_TEXT or not contract.FILTER_VALUE_SHAPE.fullmatch(s):
            raise invalid(f"`apps` has an invalid name ({s[:40]!r}).")
        apps.append(s)
    return {"apps": list(dict.fromkeys(apps)), "name_contains": text(args, "name_contains")}


# --- tools (stubs) ---------------------------------------------------------------------------------------------------

def _find(c: ExampleClient, args: dict) -> dict:
    v = validate_find(args)
    # TODO: call your vendor API: the device inventory search, filter built from the validated values only.
    return not_implemented("mdm_find_devices", **v)


def _get_device(c: ExampleClient, args: dict) -> dict:
    v = validate_get_device(args)
    # TODO: call your vendor API: one device, only the requested sections (never the all-sections detail view);
    # unknown -> not_found. Never recovery keys, PINs or local admin passwords.
    return not_implemented("mdm_get_device", **v)


def _history(c: ExampleClient, args: dict) -> dict:
    v = validate_history(c, args)
    # TODO: call your vendor API: one history subset for the device in the window, counts by name plus events.
    return not_implemented("mdm_device_history", **v)


def _app_hosts(c: ExampleClient, args: dict) -> dict:
    v = validate_app_hosts(args)
    # TODO: call your vendor API: devices with the application installed, counts per version.
    return not_implemented("mdm_app_hosts", **v)


def _search_objects(c: ExampleClient, args: dict) -> dict:
    v = validate_search_objects(args)
    # TODO: call your vendor API: the policy / profile / group list (cache a few minutes), filtered by name.
    return not_implemented("mdm_search_objects", **v)


def _get_policy(c: ExampleClient, args: dict) -> dict:
    v = object_ref(args)
    # TODO: call your vendor API: one policy as the contract's curated view (no script parameters, secrets masked).
    return not_implemented("mdm_get_policy", **v)


def _get_profile(c: ExampleClient, args: dict) -> dict:
    v = object_ref(args)
    # TODO: call your vendor API: one profile as the contract's curated view (secret-looking and binary values masked).
    return not_implemented("mdm_get_profile", **v)


def _get_group(c: ExampleClient, args: dict) -> dict:
    v = {**object_ref(args),
         "limit": integer(args, "limit", contract.DEFAULT_GROUP_MEMBERS, 0, contract.MAX_GROUP_MEMBERS)}
    # TODO: call your vendor API: one group, its criteria and up to `limit` members.
    return not_implemented("mdm_get_group", **v)


def _restricted(c: ExampleClient, args: dict) -> dict:
    v = validate_restricted(args)
    # TODO: call your vendor API: the restricted-software entries (with their process names and scope), matched
    # against each app the way the MDM matches them.
    return not_implemented("mdm_restricted_software", **v)


_DISPATCH: dict[str, Callable[[ExampleClient, dict], dict]] = {
    "mdm_find_devices": _find,
    "mdm_get_device": _get_device,
    "mdm_device_history": _history,
    "mdm_app_hosts": _app_hosts,
    "mdm_search_objects": _search_objects,
    "mdm_get_policy": _get_policy,
    "mdm_get_profile": _get_profile,
    "mdm_get_group": _get_group,
    "mdm_restricted_software": _restricted,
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
                result = {"status": "error", "message": "Device management is not configured on this host.",
                          "next_step": "Say the device management lookup is unavailable; never invent results."}
    except ToolError as e:
        result = e.result
    except Exception as e:  # noqa: BLE001 - run_tool must never raise
        log.warning("mdm tool %s failed internally: %s", name, type(e).__name__)
        result = {"status": "error", "error_kind": "UNKNOWN", "message": f"Internal tool error ({type(e).__name__}).",
                  "next_step": "Say the lookup failed; a failure is not 'nothing found'."}
    return result
