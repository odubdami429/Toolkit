"""Cloud security domain contract (tool prefix ``cloud_``, env prefix ``CLOUD_SECURITY``).

Vendor-neutral specification of what the cloud security specialist can read from a cloud security platform (CNAPP /
CSPM / cloud detection and response): issues (risk paths, threat detections, misconfigurations, attack surface),
vulnerability findings, the cloud inventory, the connected cloud accounts, runtime and cloud-log detections, the
cloud audit trail the platform ingests, and what a threat-intel advisory the platform publishes matched in the tenant
(the advisory's own match queries). Read-only: no write tools and no automatic actions (an issue status change or
note is recommended to a person, who makes it in the platform's console). An adapter for a real product implements
this contract (see ``example.py``) and must pass ``tests/test_contracts.py`` and
``tests/test_contract_cloud_security.py``.

Configuration (org.env / tools.env)
-----------------------------------
``CLOUD_SECURITY_PROVIDER`` (adapter key), ``CLOUD_SECURITY_BASE_URL`` (bare https origin of the platform's API),
``CLOUD_SECURITY_CONSOLE_URL`` (the console origin, for ``console_url`` links and for console links the model is
given as an issue or resource id), credentials as ``CLOUD_SECURITY_CLIENT_ID`` + ``CLOUD_SECURITY_CLIENT_SECRET``
(OAuth client credentials) or ``CLOUD_SECURITY_API_TOKEN``. A product whose token endpoint is on another origin reads
it from an extra non-secret setting the adapter documents (for example ``CLOUD_SECURITY_AUTH_URL``, a bare https
origin validated like the others).

Credential scope: a read-only service account. The platform may grant it more than reads; the adapter's own query
allowlist (below) is what keeps jarvis-tools read-only, whatever the credential holds.

Common envelope
---------------
Every tool returns a JSON object with ``status``: ``ok`` (searches and lists; an empty list is a real "nothing
matched"), ``found`` / ``not_found`` (one issue or resource), ``invalid_input`` (nothing sent; fix the input named in
``message``), ``error`` (``message``; a failure is NOT an empty result), ``not_implemented`` (the example skeleton).
Results that were cut to fit carry ``truncated: true``; a search that read only part of what matched (a request or
time budget ran out, or a page cap) carries ``partial: true`` and says so in ``notes``. Times are ISO-8601 UTC; the
model never supplies "today" (look-back windows are resolved on the server clock).

``cloud_search_issues(severity?, status?, type?, search?, resource?, cloud_account?, created_within_days?, sort?,
limit?)``
    ``total``, ``by_severity {CRITICAL: n, ...}``, ``issues [{id, severity, type, status, created_at, rules [names],
    resource {id, name, type, cloud_id, cloud_account {id, name}, region}, projects, console_url}]``. Defaults to
    ``OPEN`` and ``IN_PROGRESS``, newest first. ``status: ["any"]`` lifts the status filter.

``cloud_get_issue(issue_id)``
    ``issue {id, severity, type, status, description, rules, resource {..., tags, console_url}, projects,
    resolution, notes [{author, created_at, text}], detections [...] (threat detections: the main detection and up to
    ``MAX_ISSUE_DETECTIONS``, each with actors and resources)}``. ``issue_id``: the id or a console link.

``cloud_search_vulnerabilities(cve?, asset?, package?, severity?, status?, has_exploit?, known_exploited?,
internet_exposed?, has_fix?, limit?)``
    Needs at least one of ``cve``, ``asset``, ``package``, ``has_exploit``, ``known_exploited``. Reads up to
    ``MAX_VULN_FINDINGS`` findings and groups them: ``total_findings``, ``read``, ``partial``, ``assets [{id, name,
    type, cloud_account {id, name}, os, internet_exposed, findings, cves [...], packages [{name, version,
    fixed_versions}]}]`` and ``cves [{id, severity, has_exploit, known_exploited, epss?, affected_assets,
    fixed_versions}]``.

``cloud_find_resources(query?, type?, cloud_account_id?, tag_key?, tag_value?, include_deleted?, limit?)``
    Needs ``query``, a tag, or ``cloud_account_id``. ``resources [{id, name, type, cloud_id, cloud_account {id,
    name}, region, status, first_seen, last_seen, internet_exposed, has_admin_privileges?, open_issues,
    vulnerabilities, projects, tags, console_url}]``.

``cloud_get_resource(resource_id)``
    ``resource {..., properties {…} (OS, IPs, instance type and the like), open_issues [top MAX_RESOURCE_ISSUES by
    severity]}``. ``resource_id``: the platform id or a console link.

``cloud_list_accounts(search?)``
    ``accounts [{id, name, cloud_id, provider, resources, last_scanned, projects}]``: the cloud accounts (AWS
    accounts, Azure subscriptions, GCP projects, ...) the platform is connected to.

``cloud_search_detections(since_hours?, severity?, search?, resource?, actor_ip?, rule?, issue_id?, limit?)``
    Runtime and cloud-log detections in the last ``since_hours`` (default ``DEFAULT_DETECTION_HOURS``, max
    ``MAX_DETECTION_HOURS``), newest first: ``detections [{id, created_at, title, severity, rule, actor {name, type,
    ip}, resource {id, name, type}, cloud_account, origin, issue_id}]``.

``cloud_search_events(since_hours?, actor?, actor_ip?, resource?, event_name?, origin?, limit?)``
    The cloud audit trail the platform ingests (cloud provider audit logs, threat-detection services, runtime
    sensors) in the last ``since_hours`` (default ``DEFAULT_EVENT_HOURS``, max ``MAX_EVENT_HOURS``), newest first.
    Needs at least one of ``actor``, ``actor_ip``, ``resource``, ``event_name``. ``events [{time, name, status,
    origin, actor {name, email, type, user_agent, mfa, access_key_id, assumed_role}, source_ip, source_ip_foreign?,
    resource {name, type, cloud_id}, cloud_account}]`` plus ``counts {by_event, by_ip, by_actor}``.

``cloud_get_advisory_matches(advisory_id, rows?)``
    Re-runs a platform threat-intel advisory's OWN match queries (the ones behind the counts an advisory feed posts)
    and lists what they matched: ``advisory {id, title, published}``, ``counts {<ADVISORY_MATCH_TYPES>: {queries,
    total, scanned_at}}`` (the platform's own counts and scan times), and ``matches [{type, about, total, window?,
    summary {top values by event, DNS name, destination, program, command line, image, resource, account, actor, IP,
    user agent}, rows [...] (newest ``rows``), entities [{id, name, type, cloud_account, cloud_id}], use_instead?}]``.
    ``CLOUD_EVENTS`` totals are matched events in a rolling ``window``, not assets; a type the adapter can't list says
    which tool to use instead (``use_instead``, e.g. ``cloud_search_vulnerabilities`` with the advisory's CVE ids).
    ``advisory_id``: the advisory id or its console link.

Guardrails an implementation MUST enforce
-----------------------------------------
* Read-only by construction: the client sends only its own fixed, named read operations (for a query-language API:
  the module's own query texts, each checked at import AND before every send to be a single read operation, never a
  mutation or subscription; for a REST API: a GET-only exact path allowlist), with only that operation's own
  parameter names. Anything else is refused before any network I/O. No redirects; proxy env ignored.
* Ids taken from model input are validated (``ID_SHAPE``) before they reach a request; a console link is accepted
  only on ``CLOUD_SECURITY_CONSOLE_URL`` and reduced to its id.
* Each tool call has a request budget (``MAX_REQUESTS_PER_CALL``) and a time budget (``CALL_BUDGET_S``); a short rate
  limit (429 with a small retry-after) is retried once, never more. A search that stops early says ``partial``.
* Advisory match queries come from the platform and go back to it unchanged: the model names only the advisory, never
  a filter. The advisory's prose (description, remediation text, and any field written as instructions for AI agents)
  is vendor content and is never returned; command lines in matched events have secrets masked.
* Tag and property values whose key looks like a password, secret, token or key are replaced with
  ``<redacted, N chars>`` before the model sees them. The credential, access token and refresh token never appear in
  a result, exception message or log line, and are scrubbed from every result as a last line of defence.
* Results are capped (~40 kB) by dropping rows from the end of the longest lists first (``truncated: true``).
"""

from __future__ import annotations

import copy
import re
from typing import Any

PREFIX = "CLOUD_SECURITY"
TOOL_PREFIX = "cloud_"

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL")
ISSUE_STATUSES = ("OPEN", "IN_PROGRESS", "RESOLVED", "REJECTED")
DEFAULT_ISSUE_STATUSES = ("OPEN", "IN_PROGRESS")
#: RISK_PATH: several risk factors combined into one path (internet exposure + a vulnerability + a privilege or
#: data path); THREAT_DETECTION: a detection rolled into an issue; CONFIGURATION: a cloud configuration finding;
#: ATTACK_SURFACE: an externally reachable weakness.
ISSUE_TYPES = ("RISK_PATH", "THREAT_DETECTION", "CONFIGURATION", "ATTACK_SURFACE")
ISSUE_SORTS = ("newest", "severity")
VULN_STATUSES = ISSUE_STATUSES
RESOURCE_TYPES = ("VIRTUAL_MACHINE", "BUCKET", "CONTAINER", "CONTAINER_IMAGE", "SERVERLESS", "DATABASE",
                  "USER_ACCOUNT", "SERVICE_ACCOUNT", "ACCESS_ROLE", "ACCESS_KEY", "NETWORK_INTERFACE",
                  "LOAD_BALANCER", "KUBERNETES_CLUSTER", "CLOUD_ACCOUNT")
EVENT_ORIGINS = ("CLOUD_AUDIT_LOG", "CLOUD_THREAT_DETECTION", "RUNTIME_SENSOR", "OTHER")
#: The kinds of match query an advisory may carry.
ADVISORY_MATCH_TYPES = ("VULNERABILITIES", "CLOUD_EVENTS", "GRAPH", "THREATS", "OTHER")

DEFAULT_ISSUES, MAX_ISSUES = 20, 50
DEFAULT_VULN_ASSETS, MAX_VULN_ASSETS = 25, 50
MAX_VULN_FINDINGS = 300
DEFAULT_RESOURCES, MAX_RESOURCES = 10, 25
DEFAULT_DETECTIONS, MAX_DETECTIONS = 20, 30
DEFAULT_EVENTS, MAX_EVENTS = 25, 50
DEFAULT_DETECTION_HOURS, MAX_DETECTION_HOURS = 24, 720
DEFAULT_EVENT_HOURS, MAX_EVENT_HOURS = 24, 2160
MAX_CREATED_WITHIN_DAYS = 365
MAX_ISSUE_DETECTIONS = 10
MAX_RESOURCE_ISSUES = 10
DEFAULT_ADVISORY_ROWS, MAX_ADVISORY_ROWS = 10, 25
MAX_TEXT = 300
MAX_REQUESTS_PER_CALL = 6
CALL_BUDGET_S = 225

#: An issue, resource or detection id as the platform returns it (UUIDs and most opaque ids). An adapter may narrow it.
ID_SHAPE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{2,127}", re.ASCII)
#: A CVE id or a GHSA advisory id.
CVE_SHAPE = re.compile(r"CVE-\d{4}-\d{4,7}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}", re.ASCII | re.IGNORECASE)

_SEV_DESC = ", ".join(SEVERITIES)

TOOLS: list[dict] = [
    {
        "name": "cloud_search_issues",
        "description": (
            "Search the cloud security platform's issues: risk paths (internet exposure + vulnerability + privilege "
            "or data paths combined), threat detections, cloud configuration and attack-surface findings. Returns "
            "the total, counts by severity and up to `limit` rows (id, severity, type, status, created, rule names, "
            "affected resource with its cloud account and region, projects, console link). Defaults to OPEN and "
            "IN_PROGRESS issues, newest first. Use it for 'what critical issues are open', 'any issues on "
            "<resource>', 'threat detection issues this week'; then cloud_get_issue for one issue. Read-only."),
        "input_schema": {"type": "object", "properties": {
            "severity": {"type": "array", "items": {"type": "string"}, "description": _SEV_DESC},
            "status": {"type": "array", "items": {"type": "string"},
                       "description": ", ".join(ISSUE_STATUSES) + ", or ['any']. Default OPEN + IN_PROGRESS."},
            "type": {"type": "array", "items": {"type": "string"}, "description": ", ".join(ISSUE_TYPES) + "."},
            "search": {"type": "string", "description": "Free text over the issue (rule name, resource, CVE)."},
            "resource": {"type": "string", "description": "Affected resource: its name, cloud id or ARN (text "
                         "search), or its platform id."},
            "cloud_account": {"type": "string", "description": "Cloud account name or id (e.g. an AWS account "
                              "number)."},
            "created_within_days": {"type": "integer", "description": "Only issues created in the last N days "
                                    f"(max {MAX_CREATED_WITHIN_DAYS})."},
            "sort": {"type": "string", "enum": list(ISSUE_SORTS), "description": "Default newest."},
            "limit": {"type": "integer", "description": f"Rows to return, 1-{MAX_ISSUES} (default "
                      f"{DEFAULT_ISSUES})."}}},
    },
    {
        "name": "cloud_get_issue",
        "description": (
            "One issue in full: description, rules, the affected resource (cloud ids, account, region, tags, console "
            "link), projects, resolution, analyst notes, and for threat detections the main detection and up to "
            f"{MAX_ISSUE_DETECTIONS} detections with their actors and resources. Input the issue id or its console "
            "link. Read-only."),
        "input_schema": {"type": "object", "properties": {
            "issue_id": {"type": "string", "description": "The issue id or its console link."}},
            "required": ["issue_id"]},
    },
    {
        "name": "cloud_search_vulnerabilities",
        "description": (
            "Vulnerability findings, aggregated. Answers 'are we exposed to CVE-X?' (which assets have it, their "
            "accounts, OS and internet exposure, fixed versions) and 'what vulnerabilities does <asset> have?'. "
            f"Reads up to {MAX_VULN_FINDINGS} open findings and groups them by asset and by CVE; says `partial` when "
            "it read only part. Needs at least one of cve, asset, package, has_exploit or known_exploited. "
            "Read-only."),
        "input_schema": {"type": "object", "properties": {
            "cve": {"type": "string", "description": "A CVE id (CVE-2024-3094) or a GHSA advisory id."},
            "asset": {"type": "string", "description": "Asset name (contains) or its platform id."},
            "package": {"type": "string", "description": "Package or library name (contains), e.g. openssl."},
            "severity": {"type": "array", "items": {"type": "string"}, "description": "CRITICAL, HIGH, MEDIUM, LOW."},
            "status": {"type": "array", "items": {"type": "string"},
                       "description": "OPEN (default), IN_PROGRESS, RESOLVED, REJECTED, or ['any']."},
            "has_exploit": {"type": "boolean", "description": "Only findings with a known public exploit."},
            "known_exploited": {"type": "boolean", "description": "Only CVEs known to be exploited in the wild (the "
                                "CISA KEV catalog)."},
            "internet_exposed": {"type": "boolean", "description": "Only assets reachable from the internet."},
            "has_fix": {"type": "boolean", "description": "Only findings with a fixed version available."},
            "limit": {"type": "integer", "description": f"Asset rows to return, 1-{MAX_VULN_ASSETS} (default "
                      f"{DEFAULT_VULN_ASSETS})."}}},
    },
    {
        "name": "cloud_find_resources",
        "description": (
            "Find cloud resources in the platform's inventory by name, IP, instance id, ARN, hostname or bucket name "
            "(`query`, a text search), by tag, or by cloud account. Returns each match's platform id, type, cloud "
            "ids, account, region, status, first/last seen, internet exposure and privilege flags, open issue and "
            "vulnerability counts, projects and tags. Use it for 'what is this IP / instance / bucket and who owns "
            "it'; then cloud_get_resource for one resource. Read-only."),
        "input_schema": {"type": "object", "properties": {
            "query": {"type": "string", "description": "Name, IP, instance id, ARN, hostname or other id."},
            "type": {"type": "string", "description": "Optional resource type(s), comma-separated: "
                     + ", ".join(RESOURCE_TYPES) + "."},
            "cloud_account_id": {"type": "string", "description": "Cloud account id, e.g. an AWS account number."},
            "tag_key": {"type": "string", "description": "Tag key to match (exact)."},
            "tag_value": {"type": "string", "description": "Tag value to match (with tag_key)."},
            "include_deleted": {"type": "boolean", "description": "Also match deleted resources."},
            "limit": {"type": "integer", "description": f"1-{MAX_RESOURCES} (default {DEFAULT_RESOURCES})."}}},
    },
    {
        "name": "cloud_get_resource",
        "description": (
            "One cloud resource in full by its platform id (from cloud_find_resources or an issue) or console link: "
            "cloud ids, account, region, status, dates, exposure and privilege flags, tags, properties (OS, IPs, "
            "instance type and the like; secret-looking values redacted), issue and vulnerability counts, and its "
            f"top {MAX_RESOURCE_ISSUES} open issues by severity. Read-only."),
        "input_schema": {"type": "object", "properties": {
            "resource_id": {"type": "string", "description": "The resource's platform id or its console link."}},
            "required": ["resource_id"]},
    },
    {
        "name": "cloud_list_accounts",
        "description": (
            "The cloud accounts the platform is connected to (AWS accounts, Azure subscriptions, GCP projects): "
            "name, cloud account id, provider, resource counts, last scan, linked projects. `search` filters by "
            "name, account id or project (contains). Use it to name an account number or to check the platform "
            "covers one. Read-only."),
        "input_schema": {"type": "object", "properties": {
            "search": {"type": "string", "description": "Optional: part of a name, account id or project name."}}},
    },
    {
        "name": "cloud_search_detections",
        "description": (
            "Runtime and cloud-log threat detections (the signals behind threat-detection issues) in the last "
            f"`since_hours` (default {DEFAULT_DETECTION_HOURS}, max {MAX_DETECTION_HOURS}), newest first: title, "
            "severity, rule, primary actor and resource, cloud account, origin (cloud audit log, the cloud's threat "
            "detection service, runtime sensor), and the issue it rolled into. Filter by severity, free text, "
            "resource name, the actor's IP, rule name, or an issue id. Read-only."),
        "input_schema": {"type": "object", "properties": {
            "since_hours": {"type": "integer", "description": f"Look back this many hours, 1-{MAX_DETECTION_HOURS} "
                            f"(default {DEFAULT_DETECTION_HOURS})."},
            "severity": {"type": "array", "items": {"type": "string"}, "description": _SEV_DESC},
            "search": {"type": "string", "description": "Free text over the detection."},
            "resource": {"type": "string", "description": "Resource name (contains)."},
            "actor_ip": {"type": "string", "description": "IP address of the actor (exact)."},
            "rule": {"type": "string", "description": "Detection rule name (contains)."},
            "issue_id": {"type": "string", "description": "Only detections grouped into this issue."},
            "limit": {"type": "integer", "description": f"1-{MAX_DETECTIONS} (default {DEFAULT_DETECTIONS})."}}},
    },
    {
        "name": "cloud_search_events",
        "description": (
            "Cloud audit-trail events the platform ingests (cloud provider audit logs, the cloud's threat detection "
            f"service, runtime sensor events) in the last `since_hours` (default {DEFAULT_EVENT_HOURS}, max "
            f"{MAX_EVENT_HOURS}), newest first: time, event name, status, origin, actor (name, email, type, user "
            "agent, MFA, access key id, assumed role), source IP, target resource and cloud account, plus counts by "
            "event, IP and actor. Answers 'what did this person / role / key do in the cloud', 'who touched this "
            "bucket', 'what came from this IP'. Needs at least one of actor, actor_ip, resource or event_name. "
            "Read-only."),
        "input_schema": {"type": "object", "properties": {
            "since_hours": {"type": "integer", "description": f"Look back this many hours, 1-{MAX_EVENT_HOURS} "
                            f"(default {DEFAULT_EVENT_HOURS})."},
            "actor": {"type": "string", "description": "Actor email, user or role name (contains)."},
            "actor_ip": {"type": "string", "description": "Source IP address (exact)."},
            "resource": {"type": "string", "description": "Target resource name or cloud id (contains)."},
            "event_name": {"type": "string", "description": "Event name (contains), e.g. ConsoleLogin, "
                           "PutBucketPolicy."},
            "origin": {"type": "array", "items": {"type": "string"}, "description": ", ".join(EVENT_ORIGINS) + "."},
            "limit": {"type": "integer", "description": f"1-{MAX_EVENTS} (default {DEFAULT_EVENTS})."}}},
    },
    {
        "name": "cloud_get_advisory_matches",
        "description": (
            "What one of the platform's threat-intel advisories actually matched in our tenant. Re-runs the "
            "advisory's own match queries (the ones behind an advisory feed's per-type counts) and lists the results. "
            "Cloud events: total, the rolling window the query covers (matched events, not assets), and top values "
            "by event, DNS name, destination, program, command line (secrets masked), container image, resource, "
            "account, actor, IP and user agent, plus the newest rows. Graph: the matched entities (type, account, "
            "cloud id). Other types report the platform's count and the tool to use instead. Also returns the "
            "platform's per-type counts and scan times. Use it first for any advisory with a count above 0. "
            "Read-only."),
        "input_schema": {"type": "object", "properties": {
            "advisory_id": {"type": "string", "description": "The advisory id or its console link."},
            "rows": {"type": "integer", "description": f"Rows to return per query, 1-{MAX_ADVISORY_ROWS} (default "
                                                       f"{DEFAULT_ADVISORY_ROWS}). Summaries cover more."}},
            "required": ["advisory_id"]},
    },
]

WRITE_TOOLS: list[dict] = []
LIST_TOOLS: list[dict] = []

TOOL_NAMES = frozenset(t["name"] for t in TOOLS)
ALL_TOOL_NAMES = TOOL_NAMES


def tool(name: str) -> dict[str, Any] | None:
    """The schema for one tool of this domain, or None."""
    return next((copy.deepcopy(t) for t in TOOLS if t["name"] == name), None)
