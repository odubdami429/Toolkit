"""On-call paging: EXAMPLE adapter (skeleton).

Implements the read interface from ``providers/__init__.py`` for the one paging action (see ``contract.py``: the
server gates who may page and how often; this adapter only builds and sends the event). Generic input validation is
real (summary, reason, severity, details, the server-supplied requester and session) so the contract tests exercise
it; the send is a stub returning ``status: not_implemented``. Copy this file to ``<your_product>.py``, replace the
``# TODO: call your vendor API``, register it in ``providers/__init__.py`` and make the contract tests pass.

Settings read here: ``PAGING_BASE_URL`` (the platform's event-ingest origin) and ``PAGING_API_TOKEN`` (the dedicated
service's integration key); for the optional on-call lookup, ``PAGING_READ_URL``, ``PAGING_ONCALL_POLICY`` and
``PAGING_READ_TOKEN`` (a read-only REST key).

Dependencies: ``org`` and the standard library. Target: Python 3.12.
"""

from __future__ import annotations

import logging
import re
from datetime import datetime, timezone
from typing import Any, Callable, Mapping

import org
from providers.paging import contract

log = logging.getLogger(__name__)

TOOLS = contract.TOOLS
TOOL_NAMES = contract.TOOL_NAMES

_SPACE = re.compile(r"\s+")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class ExampleClient:
    """Holds the ingest origin and the integration key. A real adapter adds its HTTP client (POST of a trigger event
    to one fixed path, no redirects, proxy env ignored) here."""

    def __init__(self, base_url: str, integration_key: str):
        self.base_url = base_url
        self.__key = integration_key

    def __repr__(self) -> str:
        return f"{type(self).__name__}(base={self.base_url!r}, integration_key=<redacted>)"

    __str__ = __repr__

    def scrub(self, text: Any) -> str:
        return str(text).replace(self.__key, "[integration key]") if self.__key else str(text)


def client_from_env(env: Mapping[str, str]) -> ExampleClient | None:
    """A client when PAGING_BASE_URL and PAGING_API_TOKEN are set, else None. Never raises."""
    try:
        base = org.base_url(f"{contract.PREFIX}_BASE_URL", env=env)
    except ValueError:
        log.warning("%s_BASE_URL is not a bare https origin", contract.PREFIX)
        return None
    key = str(env.get(f"{contract.PREFIX}_API_TOKEN", "") or "").strip()
    if key and (len(key) < 16 or not key.isascii() or _CONTROL.search(key) or " " in key):
        log.info("paging integration key malformed; paging off")
        return None
    return ExampleClient(base, key) if base and key else None


def _one_line(value: Any, cap: int) -> str:
    text = _SPACE.sub(" ", value if isinstance(value, str) else "").strip()
    return text if len(text) <= cap else text[: cap - 1].rstrip() + "…"


def validate_page(args: dict) -> dict:
    """The model's part of the page, or an ``invalid_input`` result dict."""
    summary = _one_line(args.get("summary"), contract.MAX_SUMMARY - len(contract.STAMP))
    reason = _one_line(args.get("reason"), contract.MAX_REASON)
    details = args.get("details")
    details = details.strip()[: contract.MAX_DETAILS] if isinstance(details, str) else ""
    severity = args.get("severity") or "critical"
    severity = severity.strip().lower() if isinstance(severity, str) else ""
    if len(summary) < contract.MIN_SUMMARY:
        return {"status": "invalid_input", "message": f"summary must be at least {contract.MIN_SUMMARY} characters.",
                "next_step": "Call again with a one-line summary of what needs the on-call."}
    if len(reason) < contract.MIN_REASON or contract.PLACEHOLDER_REASON.match(reason):
        return {"status": "invalid_input",
                "message": f"reason must say why this needs the on-call now (at least {contract.MIN_REASON} "
                           "characters).",
                "next_step": "Call again with the real reason, starting with what the analyst asked."}
    if severity not in contract.SEVERITIES:
        return {"status": "invalid_input", "message": f"severity must be one of {', '.join(contract.SEVERITIES)}.",
                "next_step": "Call again with a valid severity (critical unless the analyst said otherwise)."}
    return {"summary": contract.STAMP + summary, "reason": reason, "details": details, "severity": severity}


def run_tool(client: ExampleClient | None, name: str, args: Any, *, requester: str = "", session_key: str = "",
             thread_link: str = "", **ctx: Any) -> dict:
    """Open (or update) this thread's alert. Never raises; always a JSON-serialisable dict with `status`."""
    try:
        if name not in TOOL_NAMES:
            return {"status": "error", "error_kind": "UNKNOWN_TOOL",
                    "message": f"Unknown tool {str(name)[:80]!r}. Available: {', '.join(sorted(TOOL_NAMES))}."}
        if client is None:
            return {"status": "error", "message": "On-call paging is not configured on this host.",
                    "next_step": "Tell the analyst to page the on-call from the on-call platform's app."}
        if not isinstance(args, dict):
            return {"status": "invalid_input", "message": "Tool input must be a JSON object.",
                    "next_step": "Call again with summary and reason."}
        v = validate_page(args)
        if v.get("status") == "invalid_input":
            return v
        if not (isinstance(requester, str) and requester.strip() and isinstance(session_key, str)
                and session_key.strip()):
            return {"status": "refused", "message": "No verified requester or session for this page; nothing sent.",
                    "next_step": "Tell the analyst to page from the on-call platform's app."}
        key = contract.dedup_key(session_key)
        custom = {"requested_by": requester, "reason": v["reason"], "slack_thread": thread_link or "(not available)"}
        if v["details"]:
            custom["details"] = v["details"]
        # TODO: call your vendor API: POST one `trigger` event to the platform's fixed ingest path with dedup_key=key,
        # summary=v["summary"], severity=v["severity"], custom details `custom` and a link to `thread_link`. One retry
        # only for 429 / 5xx / a transport error; both transport attempts failing is outcome_unknown. Scrub the key
        # from any platform error text (client.scrub). Accepted -> {"status": "ok", "dedup_key": ..., "severity": ...,
        # "summary": ..., "slack_thread": thread_link, "next_step": "Tell the thread the page went out ..."}.
        return {"status": "not_implemented", "tool": name,
                "message": "page_security_oncall is not implemented by the example paging adapter. Nothing was paged.",
                "next_step": "Tell the analyst paging isn't implemented here and to page from the on-call app.",
                "validated": {**v, "dedup_key": key, "custom_details": custom}}
    except Exception as e:  # noqa: BLE001 - run_tool must never raise
        log.warning("paging tool failed internally: %s", type(e).__name__)
        return {"status": "error", "outcome_unknown": True, "message": f"Paging failed partway ({type(e).__name__}).",
                "next_step": "Tell the analyst the page may not have gone out and to page from the on-call app."}


# --- on-call lookup (read-only) --------------------------------------------------------------------------------------

class ExampleOnCallReader:
    """Holds the REST origin, the one escalation policy id and the read-only key. A real adapter adds its HTTP client
    (one GET path for that one policy, no redirects, proxy env ignored) here."""

    def __init__(self, base_url: str, policy_id: str, read_token: str):
        self.base_url = base_url
        self.policy_id = policy_id
        self.__token = read_token
        self.now: Callable[[], datetime] = lambda: datetime.now(timezone.utc)

    def __repr__(self) -> str:
        return f"{type(self).__name__}(base={self.base_url!r}, policy={self.policy_id!r}, token=<redacted>)"

    __str__ = __repr__

    def scrub(self, text: Any) -> str:
        return str(text).replace(self.__token, "[api key]") if self.__token else str(text)


def oncall_reader_from_env(env: Mapping[str, str]) -> ExampleOnCallReader | None:
    """A reader when PAGING_READ_URL, PAGING_ONCALL_POLICY and PAGING_READ_TOKEN are set and well-formed, else None.
    Never raises."""
    try:
        base = org.base_url(f"{contract.PREFIX}_READ_URL", env=env)
    except ValueError:
        log.warning("%s_READ_URL is not a bare https origin", contract.PREFIX)
        return None
    policy = str(env.get(f"{contract.PREFIX}_ONCALL_POLICY", "") or "").strip()
    token = str(env.get(f"{contract.PREFIX}_READ_TOKEN", "") or "").strip()
    if not (base and policy and token):
        return None
    if not contract.POLICY_ID_SHAPE.fullmatch(policy) or len(token) < 16 or not token.isascii() \
            or _CONTROL.search(token) or " " in token:
        log.info("on-call lookup settings malformed; lookup off")
        return None
    return ExampleOnCallReader(base, policy, token)


def oncall_lookup(reader: ExampleOnCallReader | None, args: Any) -> dict:
    """Who is on call for the configured policy, now or at args["when"]. Never raises."""
    try:
        if reader is None:
            return {"status": "error", "message": "The on-call lookup is not configured on this host.",
                    "next_step": "Tell the analyst to check who's on call in the on-call platform's app."}
        a = args if isinstance(args, dict) else {}
        as_of, why = contract.parse_when(a.get("when"), reader.now())
        if as_of is None:
            return {"status": "invalid_input", "message": why,
                    "next_step": "Call again with a valid `when`, or omit it for right now."}
        # TODO: call your vendor API: GET the on-call listing for reader.policy_id (never another policy) at `as_of`,
        # with users included. One entry per level and user, sorted by level; flag deleted users (`warning`); scrub
        # the key from any platform error text (reader.scrub).
        return {"status": "not_implemented", "tool": contract.ONCALL_TOOL["name"],
                "message": "get_security_oncall is not implemented by the example paging adapter.",
                "next_step": "Tell the analyst to check who's on call in the on-call platform's app; never guess a "
                             "name.",
                "validated": {"policy": reader.policy_id, "as_of": as_of.strftime("%Y-%m-%dT%H:%M:%SZ")}}
    except Exception as e:  # noqa: BLE001 - must never raise
        log.warning("on-call lookup failed internally: %s", type(e).__name__)
        return {"status": "error", "message": f"On-call lookup failed ({type(e).__name__}).",
                "next_step": "Tell the analyst to check who's on call in the on-call platform's app."}
