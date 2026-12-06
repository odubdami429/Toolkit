"""On-call paging domain contract (tool prefix ``page_``, env prefix ``PAGING``).

Vendor-neutral specification of Jarvis's one paging action: ``page_security_oncall`` opens (or updates) one alert on
a dedicated service in the organisation's incident-management / on-call platform, whose escalation policy notifies
the security on-call engineer. Jarvis calls it directly (it is not a specialist tool). It is an ACTION, gated by the
server, not by the adapter: only Jarvis's authorized writers (``JARVIS_WRITERS``) may page, never a trigger bot; one
page per Slack thread per ``PAGE_THREAD_WINDOW_S``; at most ``MAX_PAGES_PER_HOUR`` across all threads; and an off
switch (secret key ``jarvis_paging_enabled=false``). An adapter for a real product implements this contract (see
``example.py``) and must pass ``tests/test_contracts.py`` and ``tests/test_contract_paging.py``.

Configuration (org.env / tools.env)
-----------------------------------
``PAGING_PROVIDER`` (adapter key), ``PAGING_BASE_URL`` (bare https origin of the platform's event-ingest API),
``PAGING_CONSOLE_URL`` (optional, links), credential ``PAGING_API_TOKEN``: the dedicated service's integration key
(routing key), which can open, update and resolve alerts on that ONE service and nothing else. Never a general API
token. Who gets notified, and how loudly, is the service's escalation policy and urgency rules in the platform, not
anything Jarvis sends: point the service at a test policy first. ``JARVIS_SLACK_WORKSPACE_URL`` (org.env, optional)
is the Slack workspace origin the server uses to build the thread link.

Interface
---------
``run_tool(client, "page_security_oncall", args, requester=..., session_key=..., thread_link=...)``: the read
interface's ``run_tool``, with server-supplied context the model can't influence:

* ``requester``: the verified ``"email (U…)"`` the server builds from the guard-signed Slack requester; any
  ``requested_by`` in ``args`` is ignored.
* ``session_key``: the guard-signed Hermes session key; the adapter derives ``dedup_key(session_key)`` from it, so a
  repeat in the same thread (or a retry after a timeout) updates the same alert instead of paging twice.
* ``thread_link``: the Slack thread link the server built (``thread_link(session_key, workspace_url)``), or "".

The model writes only ``summary`` (the one line on the on-call's phone: ``MIN_SUMMARY``-``MAX_SUMMARY``
characters, prefixed with ``STAMP``), ``reason`` (``MIN_REASON``-``MAX_REASON``; placeholders refused), optional
``details`` (up to ``MAX_DETAILS``) and ``severity`` (one of ``SEVERITIES``, default ``critical``).

Return envelope
---------------
``ok`` (accepted: ``dedup_key``, ``severity``, ``summary``, ``slack_thread``), ``invalid_input`` (nothing sent),
``refused`` (no verified requester or session: nothing sent), ``error`` (``message``; ``http_status`` when the
platform answered; ``outcome_unknown: true`` when it was never reached and the page may or may not exist),
``not_implemented`` (the example skeleton). The server adds ``already_paged``, ``rate_limited``, ``disabled`` and
``unavailable`` from its own gate.

Guardrails an implementation MUST enforce
-----------------------------------------
* One request shape only: a ``trigger`` event to the platform's fixed ingest path, carrying ``dedup_key``, the payload
  and the thread link. Never acknowledge, resolve or change anything else; no other endpoint. No redirects; proxy
  env ignored.
* The requester, the thread link and the dedup key come from the server context, never from ``args``.
* At most one retry, only for a rate limit, a 5xx or a transport error (safe: the dedup key makes a repeat update the
  same alert). A 4xx other than 429 is final. A transport failure on both attempts is ``outcome_unknown``.
* The integration key never appears in a result, message or log line (scrubbed from platform error text too).
"""

from __future__ import annotations

import copy
import hashlib
import re
from typing import Any
from urllib.parse import urlsplit

PREFIX = "PAGING"
TOOL_PREFIX = "page_"

SEVERITIES = ("critical", "error", "warning", "info")
STAMP = "[Jarvis] "
MIN_SUMMARY = 10
MAX_SUMMARY = 200  # the platform may allow more; this is the line on a lock screen
MIN_REASON = 20
MAX_REASON = 500
MAX_DETAILS = 2000
#: Server gate (jarvis-tools): one page per thread in this window, and at most this many across all threads.
PAGE_THREAD_WINDOW_S = 3600
MAX_PAGES_PER_HOUR = 3

#: Placeholder reasons refused outright.
PLACEHOLDER_REASON = re.compile(r"(?i)^(test|testing|asdf|because|reason|n/?a|none|tbd|todo|placeholder|page)\b")
_CHAT = re.compile(r"[CDG][A-Z0-9]{6,}", re.ASCII)
_THREAD_TS = re.compile(r"\d{9,}\.\d{1,9}", re.ASCII)

TOOLS: list[dict] = [
    {
        "name": "page_security_oncall",
        "description": (
            "Page the security on-call engineer: opens one alert on the dedicated Jarvis service in the on-call "
            "platform, which notifies the on-call under its escalation policy. Only when an authorized analyst "
            "explicitly asks you to page or escalate to on-call. `summary`: one generic line for the on-call's phone "
            f"({MIN_SUMMARY}-{MAX_SUMMARY} characters: what kind of problem, no names, emails or indicators). "
            f"`reason`: why it needs the on-call now, starting with what the analyst asked (at least {MIN_REASON} "
            "characters). `severity`: critical (default; phones the on-call), error, warning or info (low urgency). "
            "`details`: optional notes for the alert body. The Slack thread link and the requester are added for "
            "you. Asking again in the same thread only updates the same alert."),
        "input_schema": {"type": "object", "properties": {
            "summary": {"type": "string", "description": "One generic line for the on-call's phone."},
            "reason": {"type": "string", "description": "Why the on-call is needed now, starting with the ask."},
            "severity": {"type": "string", "enum": list(SEVERITIES), "description": "Default critical."},
            "details": {"type": "string", "description": f"Optional notes, up to {MAX_DETAILS} characters."}},
            "required": ["summary", "reason"]},
    },
]

WRITE_TOOLS: list[dict] = []
LIST_TOOLS: list[dict] = []

TOOL_NAMES = frozenset(t["name"] for t in TOOLS)
ALL_TOOL_NAMES = TOOL_NAMES


def tool(name: str) -> dict[str, Any] | None:
    """The schema for one tool of this domain, or None."""
    return next((copy.deepcopy(t) for t in TOOLS if t["name"] == name), None)


def thread_ref(session_key: str) -> tuple[str, str]:
    """(channel, thread_ts) from a Hermes Slack session key (<ns>:slack:<chat_type>:<team>:<chat>[:<thread_ts>]).
    Either part is "" when the key doesn't carry it."""
    parts = str(session_key).split(":")
    try:
        i = parts.index("slack")
    except ValueError:
        return "", ""
    chat = parts[i + 3] if len(parts) > i + 3 else ""
    thread = parts[i + 4] if len(parts) > i + 4 else ""
    if not _CHAT.fullmatch(chat):
        return "", ""
    return chat, thread if _THREAD_TS.fullmatch(thread) else ""


def dedup_key(session_key: str) -> str:
    """``jarvis-<channel>-<thread_ts>``, or a hash of the session key when it names no thread."""
    chat, thread = thread_ref(session_key)
    if chat and thread:
        return f"jarvis-{chat}-{thread}"
    return "jarvis-" + hashlib.sha256(str(session_key).encode()).hexdigest()[:24]


def thread_link(session_key: str, workspace_url: str) -> str:
    """The Slack thread (or channel) link, or "" without a usable workspace origin or channel."""
    base = str(workspace_url or "").strip().rstrip("/")
    p = urlsplit(base)
    if p.scheme != "https" or not p.hostname or p.path not in ("", "/") or p.query or p.username:
        return ""
    chat, thread = thread_ref(session_key)
    if not chat:
        return ""
    return f"{base}/archives/{chat}/p{thread.replace('.', '')}" if thread else f"{base}/archives/{chat}"
