"""SIEM / log analytics domain contract (tool prefix ``siem_``, env prefix ``SIEM``).

Vendor-neutral specification of what the SIEM specialist can read from the organisation's log platform: the product's
own logs (application, API, web server, WAF, edge and job logs), the log platform's own audit trail (who changed a
monitor, created an API key, changed log settings or exported logs, and from where), and the incidents declared in the
platform (outages and degradations with their timelines). Read-only: no write tools and no automatic actions. The
logs hold customer data, so the specialist reports counts, times, top values and links rather than raw events. An
adapter for a real product implements this contract (see ``example.py``) and must pass ``tests/test_contracts.py``
and ``tests/test_contract_siem.py``.

Configuration (org.env / tools.env)
-----------------------------------
``SIEM_PROVIDER`` (adapter key), ``SIEM_BASE_URL`` (bare https origin of the platform's API), ``SIEM_CONSOLE_URL``
(the web console origin, for the pinned explorer links every result carries), credentials as ``SIEM_API_TOKEN`` or
``SIEM_CLIENT_ID`` + ``SIEM_CLIENT_SECRET`` (an API key and an application key pair maps onto the second form). Optional
non-secret ``SIEM_RETENTION_DAYS`` (default ``DEFAULT_RETENTION_DAYS``): how far back the searchable indexes go;
anything older lives in an archive this domain can't search, and the tool says so.

Credential scope: read logs and log configuration, read the audit trail, read incidents. Nothing that writes (no
monitor, pipeline, index, key or incident changes); the adapter's own request allowlist is the second layer.

Time windows
------------
``from`` / ``to`` take ``now``, ``now-<N><s|m|h|d|w>`` (``now-15m``, ``now-7d``) or an ISO-8601 UTC time. They are
resolved on the server clock (the model never supplies "today"), ``to`` defaults to now, ``from`` to
``DEFAULT_WINDOW`` (the audit trail: ``DEFAULT_AUDIT_WINDOW``). A window that starts before the retention horizon is
clamped to it and says so in ``notes``; one that ends before it is refused with a pointer to the archive.

Common envelope
---------------
Every tool returns a JSON object with ``status``: ``ok`` (an empty list or a zero count is a real "nothing matched"),
``found`` / ``not_found`` (one incident), ``invalid_input`` (nothing sent; fix the input named in ``message``),
``error`` (``message``; a failure is NOT an empty result: ``timeout`` and ``rate_limited`` say so in ``error_kind``),
``not_implemented`` (the example skeleton). Every log result carries ``window {from, to}`` as resolved and
``console_url``, a link that opens the same query and window in the platform's explorer. Results cut to fit carry
``truncated: true``.

``siem_aggregate_logs(query, from?, to?, indexes?, group_by?, aggregation?, measure?, interval?, limit?,
include_missing?)``
    Server-side counting: ``total`` (or the aggregation's value), ``buckets [{by {facet: value}, value}]`` for
    ``group_by`` (top N per facet), or ``series [{time, value}]`` for ``interval``. ``aggregation`` in
    ``AGGREGATIONS`` (``cardinality`` and the statistics need ``measure``). Use it first for "how many / who / which /
    when".

``siem_search_logs(query, from?, to?, indexes?, fields?, sort?, limit?)``
    ``events [{time, service, host, status, message, attributes {...}}]`` newest first (``sort: oldest`` for when
    something first appeared). With ``fields`` only those attributes are returned per event; without, attributes are
    flattened and ``attribute_names_seen`` lists the real facet names for the next query.

``siem_search_audit(query?, from?, to?, include_system?, limit?)``
    The platform's own audit trail: ``events [{time, user {email, name}, action, asset {type, name, id},
    source_ip, location, auth_method, changed_settings [names]}]`` plus ``counts {by_user, by_action, by_asset}``.
    The platform's own system events are left out unless ``include_system``. Changed-setting names only, never their
    old and new values.

``siem_search_incidents(state?, severity?, customer_impacted?, title_contains?, created_within_days?, limit?)``
    ``incidents [{number, title, severity, state, customer_impacted, detected, created, resolved,
    minutes_to_resolve, console_url}]`` newest first. ``state`` in ``INCIDENT_STATES`` (or ``any``), ``severity`` in
    ``INCIDENT_SEVERITIES``. A filter the platform's search can't express is applied by the adapter over the newest
    ``MAX_INCIDENT_SCAN`` incidents, and the result says how many it read.

``siem_get_incident(incident)``
    ``incident {number, title, summary, root_cause, severity, state, services, teams, customer_impact {start, end,
    scope}, detected, declared_by, commander, time_to_detect_min, time_to_repair_min, time_to_resolve_min,
    timeline [{time, kind, text}] (last MAX_TIMELINE), console_url}``. ``incident``: the number (``123``, ``IR-123``),
    the platform id, or a console link.

``siem_list_indexes()``
    ``indexes [{name, retention_days, archive_retention_days?, filter}]``: which index holds which logs.

Guardrails an implementation MUST enforce
-----------------------------------------
* Read-only by construction: the client sends only its own fixed reads (an exact method + path allowlist, each with
  its own fixed body or query keys); anything else is refused before any network I/O. No redirects; proxy env
  ignored. Base URL fixed at startup, never taken from model input.
* Facet, index and interval values from the model are validated against strict shapes (``FACET_SHAPE``,
  ``INDEX_SHAPE``, ``INTERVAL_SHAPE``) before they reach a request; the free-text ``query`` is passed only as the
  platform's search-query parameter.
* Windows are resolved on the server clock and clamped to the retention horizon (above).
* Each tool call has a request budget (``MAX_REQUESTS_PER_CALL``) and a time budget (``CALL_BUDGET_S``); a 429 with a
  short reset is retried once, never more; the client also caps its own requests per hour
  (``MAX_REQUESTS_PER_HOUR``), because log platforms rate-limit per organisation and the specialist must not starve
  everyone else's queries. A long scan that times out tells the model to name an index or split the window.
* Logs hold customer data and sometimes secrets: attribute values whose name looks like a password, secret, token,
  cookie, authorization header, session or API key become ``<redacted, N chars>`` (values of ``MAX_MASKED_PREFIX``
  characters or fewer pass: masked key prefixes); ``token=``-style URL parameters and ``Bearer`` / ``Basic`` values
  inside strings are masked. The credentials never appear in a result, exception message or log line.
* Results are capped (~40 kB) by dropping events from the end first (``truncated: true``).
"""

from __future__ import annotations

import copy
import re
from typing import Any

PREFIX = "SIEM"
TOOL_PREFIX = "siem_"

AGGREGATIONS = ("count", "cardinality", "sum", "min", "max", "avg", "median", "pc75", "pc90", "pc95", "pc98", "pc99")
SORTS = ("newest", "oldest")
INCIDENT_STATES = ("active", "stable", "resolved")
INCIDENT_SEVERITIES = ("SEV-1", "SEV-2", "SEV-3", "SEV-4", "SEV-5", "UNKNOWN")

DEFAULT_RETENTION_DAYS = 90
DEFAULT_WINDOW = "now-24h"
DEFAULT_AUDIT_WINDOW = "now-7d"
MAX_GROUP_BY = 3
#: Top values per facet: by number of facets (1, 2, 3), and with a timeseries interval.
MAX_BUCKETS = {1: 100, 2: 25, 3: 10}
DEFAULT_BUCKETS, DEFAULT_SERIES_BUCKETS, MAX_SERIES_BUCKETS = 25, 10, 25
MAX_FIELDS = 20
MAX_INDEXES = 10
DEFAULT_EVENTS, MAX_EVENTS = 25, 200
DEFAULT_AUDIT_EVENTS, MAX_AUDIT_EVENTS = 50, 100
DEFAULT_INCIDENTS, MAX_INCIDENTS = 20, 50
MAX_INCIDENT_SCAN = 300
MAX_TIMELINE = 40
MAX_CREATED_WITHIN_DAYS = 3650
MAX_QUERY_CHARS = 2000
MAX_TEXT = 200
MAX_MASKED_PREFIX = 8
MAX_REQUESTS_PER_CALL = 4
CALL_BUDGET_S = 330
MAX_REQUESTS_PER_HOUR = 150

#: A facet or attribute name (``@network.client.ip``, ``service``, ``@http.status_code``).
FACET_SHAPE = re.compile(r"@?[A-Za-z_][A-Za-z0-9_.\-]{0,150}", re.ASCII)
#: An index name, or ``*`` for all.
INDEX_SHAPE = re.compile(r"[a-z0-9][a-z0-9_\-]{0,99}|\*", re.ASCII)
#: A timeseries bucket size: 5m, 1h, 1d.
INTERVAL_SHAPE = re.compile(r"(\d{1,4})([smhd])", re.ASCII)
#: ``now`` or ``now-<N><unit>``.
RELATIVE_TIME = re.compile(r"now(?:\s*-\s*(\d{1,6})\s*([smhdw]))?", re.ASCII)
#: An incident reference: a number (optionally IR-/INC-/#-prefixed) or a UUID, optionally at the end of a link.
INCIDENT_REF = re.compile(r"(?i)(?:.*?/incidents/)?(?:ir-|inc-|#)?(\d{1,9}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
                          r"[0-9a-f]{4}-[0-9a-f]{12})/?(?:[?#].*)?", re.ASCII)
#: Attribute names whose values are redacted.
SENSITIVE_KEY = re.compile(r"(?i)pass(word|wd)?|pwd|secret|token|cookie|authorization|session|api[_-]?key|"
                           r"private[_-]?key|credential|signature")

_QUERY_DESC = ("The log platform's search syntax over the product's logs: free text, `service:<name>`, attribute "
               "filters such as `@network.client.ip:1.2.3.4` or `@http.status_code:>=500`, AND / OR / NOT. "
               "Use `*` for everything in the window.")
_TIME_DESC = (f"Window start: {DEFAULT_WINDOW} (default), now-7d, now-90d, or an ISO 8601 UTC time "
              "(2026-12-01T14:00:00Z). Resolved on the server clock; never pass today's date from memory.")
_INDEX_DESC = "Index names to search (default all). Naming the right index is faster and more precise."

TOOLS: list[dict] = [
    {
        "name": "siem_aggregate_logs",
        "description": (
            "Count the organisation's logs server-side without downloading them: a total, the top values of up to "
            f"{MAX_GROUP_BY} facets (top IPs, accounts, paths, status codes, users), a distinct count (aggregation "
            "cardinality with a measure), or a timeseries (interval) to find when activity started or spiked. "
            "Returns buckets plus a pinned explorer link. Use this FIRST for any 'how many / who / which / when' "
            "question; it's cheap and exact. Then siem_search_logs to read a few representative events. Long "
            "windows over all indexes may time out: name the index, or split the window. Read-only."),
        "input_schema": {"type": "object", "properties": {
            "query": {"type": "string", "description": _QUERY_DESC},
            "from": {"type": "string", "description": _TIME_DESC},
            "to": {"type": "string", "description": "Window end: now (default), or a time like `from`."},
            "indexes": {"type": "array", "items": {"type": "string"}, "description": _INDEX_DESC},
            "group_by": {"type": "array", "items": {"type": "string"},
                         "description": f"Up to {MAX_GROUP_BY} facets to break down by, e.g. "
                                        "['@network.client.ip'] or ['service', '@http.status_code']. One at most "
                                        "with `interval`."},
            "aggregation": {"type": "string", "enum": list(AGGREGATIONS),
                            "description": "count (default), cardinality (distinct values of `measure`), or a "
                                           "statistic of a numeric `measure`."},
            "measure": {"type": "string", "description": "The facet for any aggregation other than count."},
            "interval": {"type": "string", "description": "Timeseries bucket size (5m, 1h, 1d). Omit for a total."},
            "limit": {"type": "integer", "description": "Top N values per facet: up to 100 with one facet, 25 with "
                                                        "two, 10 with three (default 25); up to 25 with interval "
                                                        "(default 10)."},
            "include_missing": {"type": "boolean",
                                "description": "Add a '(missing)' bucket for logs that lack the facet."}},
            "required": ["query"]},
    },
    {
        "name": "siem_search_logs",
        "description": (
            f"Read log events (newest first by default, up to {MAX_EVENTS}). With `fields`, returns just those "
            "attributes per event (best: compact and readable); without, returns each event's attributes flattened "
            "plus `attribute_names_seen`, which tells you the real facet names to use next. Always returns a pinned "
            "explorer link. Use sort=oldest with limit=1 to find when something first appeared. Don't use this to "
            "count; use siem_aggregate_logs. Read-only."),
        "input_schema": {"type": "object", "properties": {
            "query": {"type": "string", "description": _QUERY_DESC},
            "from": {"type": "string", "description": _TIME_DESC},
            "to": {"type": "string", "description": "Window end: now (default), or a time like `from`."},
            "indexes": {"type": "array", "items": {"type": "string"}, "description": _INDEX_DESC},
            "fields": {"type": "array", "items": {"type": "string"},
                       "description": f"Attributes to return per event (max {MAX_FIELDS}), e.g. "
                                      "['@network.client.ip', '@http.method', '@http.url_details.path', "
                                      "'@http.status_code']."},
            "sort": {"type": "string", "enum": list(SORTS), "description": "Default newest."},
            "limit": {"type": "integer", "description": f"Events to return, 1-{MAX_EVENTS} (default "
                                                        f"{DEFAULT_EVENTS})."}},
            "required": ["query"]},
    },
    {
        "name": "siem_search_audit",
        "description": (
            "The log platform's own audit trail: who did what in the platform itself (monitors, dashboards, log "
            "pipelines and indexes, API and application keys, users and roles, log queries and exports, org "
            "settings) with the user's email, IP and location, auth method and which settings changed (names only). "
            "The platform's own system events are excluded unless include_system is true. Use it for 'who changed "
            "or deleted monitor X', 'who created an API key', 'what did <person> do in the log platform', 'any "
            f"logins from <IP>'. Query syntax is the log syntax over audit attributes. Default window "
            f"{DEFAULT_AUDIT_WINDOW[4:]}. Read-only."),
        "input_schema": {"type": "object", "properties": {
            "query": {"type": "string", "description": "Audit trail query (default `*`)."},
            "from": {"type": "string", "description": f"Window start (default {DEFAULT_AUDIT_WINDOW})."},
            "to": {"type": "string", "description": "Window end (default now)."},
            "include_system": {"type": "boolean", "description": "Include the platform's system events (default "
                                                                 "false)."},
            "limit": {"type": "integer", "description": f"Events to return, 1-{MAX_AUDIT_EVENTS} (default "
                                                        f"{DEFAULT_AUDIT_EVENTS})."}}},
    },
    {
        "name": "siem_search_incidents",
        "description": (
            "Incidents declared in the log platform (outages and service degradations), newest first: number, "
            "title, severity, state, customer impact, detected/created/resolved times, minutes to resolve and a "
            "link. Use it for 'was there an incident or outage around <time>', 'open incidents', 'SEV-1s this "
            "quarter', or to explain an error spike. Read-only."),
        "input_schema": {"type": "object", "properties": {
            "state": {"type": "array", "items": {"type": "string"},
                      "description": ", ".join(INCIDENT_STATES) + ", or any (default any)."},
            "severity": {"type": "array", "items": {"type": "string"},
                         "description": ", ".join(INCIDENT_SEVERITIES) + "."},
            "customer_impacted": {"type": "boolean"},
            "title_contains": {"type": "string", "description": "Case-insensitive text in the title."},
            "created_within_days": {"type": "integer", "description": "Only incidents created in the last N days."},
            "limit": {"type": "integer", "description": f"Incidents to return, 1-{MAX_INCIDENTS} (default "
                                                        f"{DEFAULT_INCIDENTS})."}}},
    },
    {
        "name": "siem_get_incident",
        "description": (
            "One incident in full: summary, root cause, services and teams, customer impact window, detection, time "
            "to detect / repair / resolve, who declared it and the commander, plus its timeline (status and severity "
            f"changes and notes, last {MAX_TIMELINE}). Input the incident number (123 or IR-123), its id or its "
            "console link. Read-only."),
        "input_schema": {"type": "object", "properties": {
            "incident": {"type": "string", "description": "Incident number, id or console link."}},
            "required": ["incident"]},
    },
    {
        "name": "siem_list_indexes",
        "description": (
            "The log indexes: name, retention and the filter that routes logs into each. Use it when you're unsure "
            "which index holds a service's logs. Read-only."),
        "input_schema": {"type": "object", "properties": {}},
    },
]

WRITE_TOOLS: list[dict] = []
LIST_TOOLS: list[dict] = []

TOOL_NAMES = frozenset(t["name"] for t in TOOLS)
ALL_TOOL_NAMES = TOOL_NAMES


def tool(name: str) -> dict[str, Any] | None:
    """The schema for one tool of this domain, or None."""
    return next((copy.deepcopy(t) for t in TOOLS if t["name"] == name), None)
