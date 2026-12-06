"""On-call paging: EXAMPLE adapter (skeleton).

Implements the read interface from ``providers/__init__.py`` for the one paging action (see ``contract.py``: the
server gates who may page and how often; this adapter only builds and sends the event). Generic input validation is
real (summary, reason, severity, details, the server-supplied requester and session) so the contract tests exercise
it; the send is a stub returning ``status: not_implemented``. Copy this file to ``<your_product>.py``, replace the
``# TODO: call your vendor API``, register it in ``providers/__init__.py`` and make the contract tests pass.

Settings read here: ``PAGING_BASE_URL`` (the platform's event-ingest origin) and ``PAGING_API_TOKEN`` (the dedicated
service's integration key).

Dependencies: ``org`` and the standard library. Target: Python 3.12.
"""

from __future__ import annotations

import logging
import re
from typing import Any, Mapping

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
